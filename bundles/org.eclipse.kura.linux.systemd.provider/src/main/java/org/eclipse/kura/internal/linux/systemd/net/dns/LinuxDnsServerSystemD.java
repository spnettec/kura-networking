/*******************************************************************************
 * Copyright (c) 2018, 2020 Eurotech and/or its affiliates and others
 * 
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 * 
 * SPDX-License-Identifier: EPL-2.0
 * 
 * Contributors:
 *  Eurotech
 *******************************************************************************/
package org.eclipse.kura.internal.linux.systemd.net.dns;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandStatus;
import org.eclipse.kura.linux.net.dns.DnsResolver;
import org.eclipse.kura.linux.net.dns.DnsServerConfigurationApplier;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration;
import org.eclipse.kura.linux.net.dns.LinuxDnsServer;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.dns.DnsServerConfig;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;
import org.eclipse.kura.net.dns.DnsServerService;

public class LinuxDnsServerSystemD extends LinuxDnsServer implements DnsServerService, DnsServerConfigurationApplier {

    private static final String BIND9_COMMAND = "bind9";
    private static final String NAMED_COMMAND = "named";
    private static final String BIND9_SERVICE_UNIT_LOC = "/lib/systemd/system/bind9.service";
    private static final String NAMED_SERVICE_UNIT_LOC = "/lib/systemd/system/named.service";

    private static final Path BIND_CLIENT = Path.of("/opt/eclipse/kura/bin/kura_bind_service.py");

    private static final Path BIND_COHORT = Path.of("/usr/libexec/kura-bind-service/cohort.json");

    private static final Path BIND_CONFIGURATION = BIND_COHORT.resolveSibling("kura_bind_config.py");

    private static final Path BIND_OUTCOME_PROTOCOL = BIND_COHORT.resolveSibling("kura_bind_outcomes.py");

    private static final Path BIND_LAN_LISTENER = BIND_COHORT.resolveSibling("lan-listener-v1");

    private static final Path BIND_DUAL_STACK = BIND_COHORT.resolveSibling("lan-dual-stack-v1");
    private static final Path BIND_SCOPED_RESOLVERS = BIND_COHORT.resolveSibling("lan-scoped-forwarders-v1");

    private final String dnsCommand;
    private final boolean useBindBroker;
    private final boolean useConfigurationBroker;
    private final boolean useOutcomeProtocol;
    private record BindRequest(UUID id, String scope, String action, DnsServerConfigIP4 ipv4,
            DualStackDnsConfiguration dualStack) {
    }

    private BindRequest unresolvedBindRequest;
    private String observedDeliveryToken;
    private DualStackDnsConfiguration dualStackLanConfiguration;

    public LinuxDnsServerSystemD() throws KuraException {

        if (new File(NAMED_SERVICE_UNIT_LOC).exists()) {
            dnsCommand = NAMED_COMMAND;
        } else if (new File(BIND9_SERVICE_UNIT_LOC).exists()) {
            dnsCommand = BIND9_COMMAND;
        } else {
            throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "bind9 or named");
        }
        // Select the installed protocol once. A failed request must never fall
        // back to the legacy systemctl path on the same installation.
        this.useBindBroker = Files.exists(BIND_COHORT, LinkOption.NOFOLLOW_LINKS);
        this.useConfigurationBroker = Files.exists(BIND_CONFIGURATION, LinkOption.NOFOLLOW_LINKS);
        this.useOutcomeProtocol = Files.exists(BIND_OUTCOME_PROTOCOL, LinkOption.NOFOLLOW_LINKS);
    }

    @Override
    protected void activate() {
        if (!supportsDualStackLan()) {
            super.activate();
        }
        // The broker owns the dual-stack file and its publication history.
        // Only an acknowledged write populates this provider's runtime model.
    }

    @Override
    public boolean isRunning() {
        if (!this.useBindBroker) {
            return super.isRunning();
        }
        return bindCommand("status", UUID.randomUUID()).getExitStatus().isSuccessful();
    }

    @Override
    public void start() throws KuraException {
        if (this.useBindBroker) {
            // A single broker operation replaces the two-step stop/start path.
            changeBindService("restart");
        } else {
            super.start();
        }
    }

    @Override
    public void stop() throws KuraException {
        if (this.useBindBroker) {
            changeBindService("stop");
        } else {
            super.stop();
        }
    }

    @Override
    public void restart() throws KuraException {
        if (this.useBindBroker) {
            changeBindService("restart");
        } else {
            super.restart();
        }
    }

    @Override
    public void setConfig(DnsServerConfig config) {
        if (!this.useConfigurationBroker) {
            super.setConfig(config);
            return;
        }
        if (!(config instanceof DnsServerConfigIP4 ipv4)) {
            throw new IllegalArgumentException("BIND requires an IPv4 resolver configuration");
        }
        try {
            configure(ipv4, "keep");
        } catch (KuraException e) {
            throw new IllegalStateException(e.getMessage(), e);
        }
    }

    @Override
    public void applyConfiguration(DnsServerConfigIP4 config, boolean enabled) throws KuraException {
        if (this.useConfigurationBroker) {
            configure(config, enabled ? "enable" : "disable");
            return;
        }
        stop();
        super.setConfig(config);
        if (enabled) {
            start();
        }
    }

    @Override
    public boolean supportsLanListener() {
        return this.useConfigurationBroker && this.useOutcomeProtocol
                && Files.isRegularFile(BIND_LAN_LISTENER, LinkOption.NOFOLLOW_LINKS);
    }

    @Override
    public void applyLanConfiguration(DnsServerConfigIP4 config, boolean enabled) throws KuraException {
        if (enabled && supportsLanListener()) {
            configure(config, "enable-lan");
            return;
        }
        if (enabled && config.getForwarders().stream().anyMatch(IP4Address::isLoopbackAddress)) {
            throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "Paired BIND LAN listener");
        }
        applyConfiguration(config, enabled);
    }

    @Override
    public boolean supportsDualStackLan() {
        return supportsLanListener() && Files.isRegularFile(BIND_DUAL_STACK, LinkOption.NOFOLLOW_LINKS);
    }

    @Override
    public boolean supportsScopedResolvers() {
        return supportsDualStackLan() && Files.isRegularFile(BIND_SCOPED_RESOLVERS, LinkOption.NOFOLLOW_LINKS);
    }

    @Override
    public synchronized boolean hasUnresolvedWrite() {
        return this.unresolvedBindRequest != null;
    }

    @Override
    public synchronized DualStackDnsConfiguration getDualStackLanConfiguration() {
        return this.dualStackLanConfiguration;
    }

    @Override
    public synchronized void applyDualStackLanConfiguration(DualStackDnsConfiguration config) throws KuraException {
        if (!supportsDualStackLan()) {
            throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "Paired dual-stack BIND LAN listener");
        }
        String action;
        if (config.enabled()) {
            boolean scoped = config.forwarders().stream().anyMatch(DnsResolver::hasZone);
            if (scoped && !supportsScopedResolvers()) {
                throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "Paired scoped BIND forwarders");
            }
            String forwarders = config.forwarders().stream().map(LinuxDnsServerSystemD::wireResolver).sorted()
                    .collect(Collectors.joining(","));
            String networks = config.allowedNetworks().stream()
                    .map(prefix -> wireAddress(prefix.address()) + "/" + prefix.length()).sorted()
                    .collect(Collectors.joining(","));
            String mode = scoped ? "enable-lan-scoped" : "enable-lan-dual";
            action = "configure:" + mode + ":" + forwarders + ":" + networks;
        } else {
            action = "configure:disable::";
        }
        var v4Forwarders = config.forwarders().stream().map(DnsResolver::address)
                .filter(IP4Address.class::isInstance).map(IP4Address.class::cast)
                .collect(Collectors.toUnmodifiableSet());
        var v4Networks = config.allowedNetworks().stream().filter(prefix -> prefix.address() instanceof IP4Address)
                .map(prefix -> new NetworkPair<>((IP4Address) prefix.address(), prefix.length()))
                .collect(Collectors.toUnmodifiableSet());
        changeBindService(action, new DnsServerConfigIP4(v4Forwarders, v4Networks), config);
    }

    private static String wireAddress(IPAddress address) {
        return address instanceof IP4Address ? address.getHostAddress() : HexFormat.of().formatHex(address.getAddress());
    }

    private static String wireResolver(DnsResolver resolver) {
        String address = wireAddress(resolver.address());
        return resolver.hasZone() ? address + "%" + resolver.interfaceName() + "@" + resolver.interfaceIndex() : address;
    }

    private synchronized void configure(DnsServerConfigIP4 config, String mode) throws KuraException {
        Set<IP4Address> forwarders = Set.copyOf(config.getForwarders());
        Set<NetworkPair<IP4Address>> networks = config.getAllowedNetworks().stream().map(LinuxDnsServer::canonicalNetwork)
                .collect(Collectors.toUnmodifiableSet());
        String addresses = forwarders.stream().map(IP4Address::getHostAddress).sorted().collect(Collectors.joining(","));
        String prefixes = networks.stream().map(NetworkPair::toString).sorted().collect(Collectors.joining(","));
        changeBindService("configure:" + mode + ":" + addresses + ":" + prefixes,
                new DnsServerConfigIP4(forwarders, networks), null);
    }

    private void changeBindService(String action) throws KuraException {
        changeBindService(action, null, null);
    }

    private synchronized void changeBindService(String action, DnsServerConfigIP4 ipv4,
            DualStackDnsConfiguration dualStack) throws KuraException {
        BindRequest original = this.unresolvedBindRequest;
        if (original != null) {
            confirmPendingDelivery();
            if (this.unresolvedBindRequest != null) {
                throw new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "Unresolved BIND operation " + original.id());
            }
            if (original.action().equals(action)) {
                publishConfiguration(ipv4, dualStack);
                return;
            }
        }
        UUID id = UUID.randomUUID();
        String scope = this.useOutcomeProtocol ? readScope(id) : null;
        this.unresolvedBindRequest = new BindRequest(id, scope, action, ipv4, dualStack);
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        String request = scope == null ? action : "scoped:" + scope + ":" + action;
        CommandStatus status = bindCommand(request, id, reply);
        if (status.getExitStatus().isSuccessful()) {
            if (scope != null) {
                String token = reply.toString(StandardCharsets.US_ASCII).strip();
                if (!isProof(token)) {
                    throw deliveryUnknown(this.unresolvedBindRequest);
                }
                this.observedDeliveryToken = token;
                acknowledge(this.unresolvedBindRequest);
            } else {
                finish(this.unresolvedBindRequest);
            }
            return;
        }

        int exitCode = status.getExitStatus().getExitCode();
        if (exitCode == 1) {
            this.unresolvedBindRequest = null;
        }
        String outcome = exitCode == 1 ? "REFUSED" : "UNKNOWN";
        String verb = action.startsWith("configure:") ? "configure" : action;
        String reference = scope == null ? id.toString() : id + ", " + scope;
        throw new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "BIND " + verb + " " + outcome + " (" + reference + ")");
    }

    @Override
    public synchronized void confirmPendingDelivery() throws KuraException {
        BindRequest pending = this.unresolvedBindRequest;
        if (pending == null || this.observedDeliveryToken == null) {
            return;
        }
        if (!pending.scope().equals(readScope(pending.id()))) {
            throw deliveryUnknown(pending);
        }
        acknowledge(pending);
    }

    private void acknowledge(BindRequest pending) throws KuraException {
        // The actor verifies the original Root, operation, committed result and its delivery token.
        String action = "acknowledge:" + pending.scope() + ":" + this.observedDeliveryToken;
        if (!bindCommand(action, pending.id()).getExitStatus().isSuccessful()) {
            throw deliveryUnknown(pending);
        }
        finish(pending);
    }

    private void finish(BindRequest pending) {
        publishConfiguration(pending.ipv4(), pending.dualStack());
        this.observedDeliveryToken = null;
        this.unresolvedBindRequest = null;
    }

    private void publishConfiguration(DnsServerConfigIP4 ipv4, DualStackDnsConfiguration dualStack) {
        if (ipv4 != null) {
            rememberConfiguration(ipv4);
            this.dualStackLanConfiguration = dualStack;
        }
    }

    private static KuraException deliveryUnknown(BindRequest pending) {
        return new KuraException(KuraErrorCode.OS_COMMAND_ERROR,
                "BIND acknowledgment UNKNOWN (" + pending.id() + ", " + pending.scope() + ")");
    }

    private String readScope(UUID id) throws KuraException {
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        CommandStatus status = bindCommand("scope", id, reply);
        String scope = reply.toString(StandardCharsets.US_ASCII).strip();
        if (!status.getExitStatus().isSuccessful() || !isProof(scope)) {
            throw new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "Unpaired BIND operation scope");
        }
        return scope;
    }

    private static boolean isProof(String value) {
        return value.matches("[0-9a-f]{64}");
    }

    private CommandStatus bindCommand(String action, UUID id) {
        return bindCommand(action, id, null);
    }

    private CommandStatus bindCommand(String action, UUID id, ByteArrayOutputStream output) {
        Command command = new Command(new String[] { "/usr/bin/python3", "-I", "-B", BIND_CLIENT.toString(),
                "client", action, id.toString() });
        command.setTimeout(action.contains("configure:") ? 65 : 48);
        if (output != null) {
            command.setOutputStream(output);
        }
        return getCommandExecutorService().execute(command);
    }

    @Override
    public String getDnsConfigFileName() {
        return "/etc/bind/named.conf";
    }

    @Override
    public String getDnsRfcZonesFileName() {
        return "/etc/named.rfc1912.zones";
    }

    @Override
    public String getDnsServiceName() {
        return "/usr/sbin/named";
    }

    @Override
    public String[] getDnsStartCommand() {
        return new String[] { SYSTEMCTL_COMMAND, "start", dnsCommand };
    }

    @Override
    public String[] getDnsRestartCommand() {
        return new String[] { SYSTEMCTL_COMMAND, "restart", dnsCommand };
    }

    @Override
    public String[] getDnsStopCommand() {
        return new String[] { SYSTEMCTL_COMMAND, "stop", dnsCommand };
    }

}
