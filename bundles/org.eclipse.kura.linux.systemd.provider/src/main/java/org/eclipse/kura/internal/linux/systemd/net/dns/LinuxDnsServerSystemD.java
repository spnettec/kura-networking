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
import java.io.IOException;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandStatus;
import org.eclipse.kura.linux.net.dns.DnsServerConfigurationApplier;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration;
import org.eclipse.kura.linux.net.dns.LinuxDnsServer;
import org.eclipse.kura.linux.net.util.PendingNetworkOperation;
import org.eclipse.kura.net.IP4Address;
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
    private static final Path SENDER = Path.of("/opt/eclipse/kura/data/bind-control");
    private BindRequest unresolvedLegacyRequest;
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
            requireNoPendingLegacyWrite();
            super.start();
        }
    }

    @Override
    public void stop() throws KuraException {
        if (this.useBindBroker) {
            changeBindService("stop");
        } else {
            requireNoPendingLegacyWrite();
            super.stop();
        }
    }

    @Override
    public void restart() throws KuraException {
        if (this.useBindBroker) {
            changeBindService("restart");
        } else {
            requireNoPendingLegacyWrite();
            super.restart();
        }
    }

    @Override
    public void setConfig(DnsServerConfig config) {
        if (!this.useConfigurationBroker) {
            try {
                requireNoPendingLegacyWrite();
            } catch (KuraException e) {
                throw new IllegalStateException(e.getMessage(), e);
            }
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
        return this.unresolvedLegacyRequest != null || !Files.notExists(SENDER.resolve("pending"), LinkOption.NOFOLLOW_LINKS);
    }

    @Override
    public synchronized DualStackDnsConfiguration getDualStackLanConfiguration() {
        return this.dualStackLanConfiguration;
    }

    @Override
    public synchronized boolean restoreDualStackLanConfiguration(DualStackDnsConfiguration desired) throws KuraException {
        if (!supportsDualStackLan()) {
            return false;
        }
        try (var sender = new PendingNetworkOperation(SENDER, 32768)) {
            recover(sender);
            if (desired.equals(this.dualStackLanConfiguration)) {
                return true;
            }
            // The all-zero ID is reserved here for an observation. No mutation is allocated or dispatched.
            UUID observation = new UUID(0, 0);
            String scope = readScope(observation);
            var request = new BindRequest(observation, scope, BindRequest.dualMode(desired),
                    BindRequest.ipv4Projection(desired), desired);
            int status = bindCommand("compare-config:" + scope + ":" + request.action(), observation)
                    .getExitStatus().getExitCode();
            if (status == 5) {
                return false;
            }
            if (status != 0) {
                throw new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "Cannot compare the original BIND configuration");
            }
            publishConfiguration(request.ipv4(), desired);
            return true;
        } catch (IOException | OverlappingFileLockException e) {
            throw senderFailure(e);
        }
    }

    @Override
    public synchronized void applyDualStackLanConfiguration(DualStackDnsConfiguration config) throws KuraException {
        if (!supportsDualStackLan()) {
            throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "Paired dual-stack BIND LAN listener");
        }
        String mode = BindRequest.dualMode(config);
        if (mode.equals("enable-lan-scoped") && !supportsScopedResolvers()) {
            throw new KuraException(KuraErrorCode.SERVICE_UNAVAILABLE, "Paired scoped BIND forwarders");
        }
        changeBindService(mode, BindRequest.ipv4Projection(config), config);
    }

    private synchronized void configure(DnsServerConfigIP4 config, String mode) throws KuraException {
        Set<IP4Address> forwarders = Set.copyOf(config.getForwarders());
        Set<NetworkPair<IP4Address>> networks = config.getAllowedNetworks().stream().map(LinuxDnsServer::canonicalNetwork)
                .collect(Collectors.toUnmodifiableSet());
        changeBindService(mode, new DnsServerConfigIP4(forwarders, networks), null);
    }

    private void changeBindService(String action) throws KuraException {
        changeBindService(action, null, null);
    }

    private synchronized void changeBindService(String mode, DnsServerConfigIP4 ipv4,
            DualStackDnsConfiguration dualStack) throws KuraException {
        if (!this.useOutcomeProtocol) {
            requireNoPendingLegacyWrite();
            var request = new BindRequest(UUID.randomUUID(), null, mode, ipv4, dualStack);
            this.unresolvedLegacyRequest = request;
            var status = bindCommand(request.action(), request.id());
            if (!status.getExitStatus().isSuccessful()) {
                boolean refused = status.getExitStatus().getExitCode() == 1;
                if (refused) {
                    this.unresolvedLegacyRequest = null;
                }
                throw writeFailure(request, refused);
            }
            this.unresolvedLegacyRequest = null;
            publishConfiguration(ipv4, dualStack);
            return;
        }

        try (var sender = new PendingNetworkOperation(SENDER, 32768)) {
            BindRequest prior = recover(sender);
            if (prior != null) {
                var desired = new BindRequest(prior.id(), prior.scope(), mode, ipv4, dualStack);
                if (prior.action().equals(desired.action())) {
                    publishConfiguration(ipv4, dualStack);
                    return;
                }
            }
            UUID id = UUID.randomUUID();
            var request = new BindRequest(id, readScope(id), mode, ipv4, dualStack);
            sender.begin(request.encode());
            ByteArrayOutputStream reply = new ByteArrayOutputStream();
            var status = bindCommand("scoped:" + request.scope() + ":" + request.action(), request.id(), reply);
            if (!status.getExitStatus().isSuccessful()) {
                boolean refused = status.getExitStatus().getExitCode() == 1;
                if (refused) {
                    sender.finish(request.encode());
                }
                throw writeFailure(request, refused);
            }
            acknowledge(sender, request, reply.toString(StandardCharsets.US_ASCII).strip());
        } catch (IOException | OverlappingFileLockException e) {
            throw senderFailure(e);
        }
    }

    private static KuraException writeFailure(BindRequest request, boolean refused) {
        String outcome = refused ? "REFUSED" : "UNKNOWN";
        String reference = request.scope() == null ? request.id().toString() : request.id() + ", " + request.scope();
        String verb = request.ipv4() == null ? request.mode() : "configure";
        return new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "BIND " + verb + " " + outcome + " (" + reference + ")");
    }

    private void requireNoPendingLegacyWrite() throws KuraException {
        if (hasUnresolvedWrite()) {
            throw new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "Unresolved BIND delivery requires the original provider");
        }
    }

    @Override
    public synchronized void confirmPendingDelivery() throws KuraException {
        if (!this.useOutcomeProtocol) {
            requireNoPendingLegacyWrite();
            return;
        }
        try (var sender = new PendingNetworkOperation(SENDER, 32768)) {
            recover(sender);
        } catch (IOException | OverlappingFileLockException e) {
            throw senderFailure(e);
        }
    }

    private static KuraException senderFailure(Exception cause) {
        return new KuraException(KuraErrorCode.OS_COMMAND_ERROR, "Cannot establish the original BIND operation", cause);
    }

    private BindRequest recover(PendingNetworkOperation sender) throws IOException, KuraException {
        byte[] pending = sender.pending();
        if (pending == null) {
            return null;
        }
        BindRequest request = BindRequest.decode(pending);
        if (!request.scope().equals(readScope(request.id()))) {
            throw deliveryUnknown(request);
        }
        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        String query = "paired-outcome:scoped:" + request.scope() + ":" + request.action();
        if (!bindCommand(query, request.id(), reply).getExitStatus().isSuccessful()) {
            throw deliveryUnknown(request);
        }
        acknowledge(sender, request, reply.toString(StandardCharsets.US_ASCII).strip());
        return request;
    }

    private void acknowledge(PendingNetworkOperation sender, BindRequest request, String token)
            throws KuraException, IOException {
        if (!isProof(token) || !bindCommand("acknowledge:" + request.scope() + ":" + token, request.id())
                .getExitStatus().isSuccessful()) {
            throw deliveryUnknown(request);
        }
        sender.finish(request.encode());
        publishConfiguration(request.ipv4(), request.dualStack());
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
