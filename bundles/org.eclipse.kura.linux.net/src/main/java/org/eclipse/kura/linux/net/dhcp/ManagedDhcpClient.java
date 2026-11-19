/*******************************************************************************
 * Copyright (c) 2026 YOFC and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0, available at
 * https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.linux.net.dhcp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.dhcp.DhcpServerConfigIP4;

public final class ManagedDhcpClient {

    private static final String CLIENT = "/opt/eclipse/kura/bin/kura_dhcp_service.py";
    private static final Path COHORT = Path.of("/usr/libexec/kura-dhcp-service/cohort.json");
    private final CommandExecutorService executor;
    private UUID unresolved;
    private String unresolvedScope;

    public ManagedDhcpClient(CommandExecutorService executor) {
        this.executor = executor;
    }

    public static boolean available() {
        return Files.isRegularFile(COHORT, LinkOption.NOFOLLOW_LINKS);
    }

    public record InterfaceConfiguration(IP4Address address, DhcpServerConfigIP4 config) {

        private String toModel() {
            IP4Address router = this.config.getRouterAddress();
            return String.join(",", this.config.getInterfaceName(), this.address.getHostAddress(),
                    Short.toString(this.config.getPrefix()), this.config.getRangeStart().getHostAddress(),
                    this.config.getRangeEnd().getHostAddress(), router == null ? "" : router.getHostAddress(),
                    Integer.toString(this.config.getDefaultLeaseTime()), this.config.isPassDns() && router != null ? "1" : "0");
        }
    }

    public synchronized void reconcile(List<InterfaceConfiguration> configurations) throws KuraException {
        if (this.unresolved != null) {
            throw commandError("DHCP outcome UNKNOWN (" + this.unresolved + ", " + this.unresolvedScope + ")");
        }
        String model = configurations.stream().map(InterfaceConfiguration::toModel).collect(Collectors.joining(";"));
        UUID id = UUID.randomUUID();
        int status = execute("compare:" + model, id, null);
        if (status == 0) {
            return;
        }
        if (status != 3) {
            throw commandError("Cannot establish the current paired DHCP state");
        }

        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        int scoped = execute("scope", id, reply);
        String scope = proof(reply);
        if (scoped != 0 || scope == null) {
            throw commandError("Unpaired DHCP operation scope");
        }
        this.unresolved = id;
        this.unresolvedScope = scope;
        reply.reset();
        int applied = execute("apply:" + scope + ":" + model, id, reply);
        String token = proof(reply);
        if (applied == 1) {
            this.unresolved = null;
            this.unresolvedScope = null;
            throw commandError("DHCP configuration refused (" + id + ")");
        }
        if (applied != 0 || token == null || execute("acknowledge:" + scope + ":" + token, id, null) != 0) {
            throw commandError("DHCP outcome UNKNOWN (" + id + ", " + scope + ")");
        }
        this.unresolved = null;
        this.unresolvedScope = null;
    }

    private int execute(String action, UUID id, ByteArrayOutputStream output) {
        Command command = new Command(new String[] { "/usr/bin/python3", "-I", "-B", CLIENT, "client", action,
                id.toString() });
        command.setTimeout(60);
        if (output != null) {
            command.setOutputStream(output);
        }
        return this.executor.execute(command).getExitStatus().getExitCode();
    }

    private static String proof(ByteArrayOutputStream output) {
        String value = output.toString(StandardCharsets.US_ASCII).strip();
        return value.matches("[0-9a-f]{64}") ? value : null;
    }

    private static KuraException commandError(String message) {
        return new KuraException(KuraErrorCode.OS_COMMAND_ERROR, message);
    }
}
