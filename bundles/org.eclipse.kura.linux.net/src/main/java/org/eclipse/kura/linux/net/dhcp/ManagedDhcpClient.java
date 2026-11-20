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
import java.io.IOException;
import java.nio.channels.OverlappingFileLockException;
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
import org.eclipse.kura.linux.net.util.PendingNetworkOperation;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.dhcp.DhcpServerConfigIP4;

public final class ManagedDhcpClient {

    private static final String CLIENT = "/opt/eclipse/kura/bin/kura_dhcp_service.py";
    private static final Path COHORT = Path.of("/usr/libexec/kura-dhcp-service/cohort.json");
    private final CommandExecutorService executor;
    private final Path directory;

    private record Operation(UUID id, String scope, String model) {

        private byte[] encode() {
            return String.join("\n", "1", this.id.toString(), this.scope, this.model, "")
                    .getBytes(StandardCharsets.US_ASCII);
        }

        private static Operation decode(byte[] raw) throws IOException {
            String[] fields = new String(raw, StandardCharsets.US_ASCII).split("\n", -1);
            if (fields.length != 5 || !fields[0].equals("1") || !fields[4].isEmpty()
                    || !fields[1].matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
                    || !fields[2].matches("[0-9a-f]{64}") || !fields[3].matches("[a-zA-Z0-9.,_;-]*")) {
                throw new IOException("Invalid pending DHCP operation");
            }
            return new Operation(UUID.fromString(fields[1]), fields[2], fields[3]);
        }

        private KuraException unknown() {
            return commandError("DHCP outcome UNKNOWN (" + this.id + ", " + this.scope + ")");
        }
    }

    public ManagedDhcpClient(CommandExecutorService executor) {
        this(executor, Path.of("/opt/eclipse/kura/data/dhcp-control"));
    }

    ManagedDhcpClient(CommandExecutorService executor, Path directory) {
        this.executor = executor;
        this.directory = directory;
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
        String model = configurations.stream().map(InterfaceConfiguration::toModel).collect(Collectors.joining(";"));
        try (var sender = new PendingNetworkOperation(this.directory, 16384)) {
            reconcile(model, sender);
        } catch (IOException | OverlappingFileLockException e) {
            throw new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "Cannot establish the original DHCP operation", e);
        }
    }

    private void reconcile(String model, PendingNetworkOperation sender) throws KuraException, IOException {
        byte[] pending = sender.pending();
        if (pending != null) {
            Operation original = Operation.decode(pending);
            if (!original.scope().equals(readProof("scope", original.id()))) {
                throw original.unknown();
            }
            String query = "paired-outcome:apply:" + original.scope() + ":" + original.model();
            acknowledge(original, readProof(query, original.id()), sender);
            if (original.model().equals(model)) {
                return;
            }
        }
        UUID id = UUID.randomUUID();
        int status = execute("compare:" + model, id, null);
        if (status == 0) {
            return;
        }
        if (status != 3) {
            throw commandError("Cannot establish the current paired DHCP state");
        }

        String scope = readProof("scope", id);
        if (scope == null) {
            throw commandError("Unpaired DHCP operation scope");
        }
        Operation operation = new Operation(id, scope, model);
        sender.begin(operation.encode());
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        int applied = execute("apply:" + scope + ":" + model, id, reply);
        if (applied == 1) {
            sender.finish(operation.encode());
            throw commandError("DHCP configuration refused (" + id + ")");
        }
        acknowledge(operation, applied == 0 ? proof(reply) : null, sender);
    }

    private String readProof(String action, UUID id) {
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        return execute(action, id, reply) == 0 ? proof(reply) : null;
    }

    private void acknowledge(Operation operation, String token, PendingNetworkOperation sender) throws KuraException, IOException {
        if (token == null || execute("acknowledge:" + operation.scope() + ":" + token, operation.id(), null) != 0) {
            throw operation.unknown();
        }
        sender.finish(operation.encode());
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
