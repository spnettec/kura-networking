/*******************************************************************************
 * Copyright (c) 2023 Eurotech and/or its affiliates and others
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
package org.eclipse.kura.linux.net.iptables;

import java.io.IOException;
import java.io.OutputStream;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.KuraIOException;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.firewall.RuleType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public abstract class AbstractLinuxFirewall {

    private static final Logger logger = LoggerFactory.getLogger(AbstractLinuxFirewall.class);

    protected static Object lock = new Object();

    protected Set<LocalRule> localRules = new LinkedHashSet<>();
    protected Set<PortForwardRule> portForwardRules = new LinkedHashSet<>();
    protected Set<NATRule> autoNatRules = new LinkedHashSet<>();
    protected Set<NATRule> natRules = new LinkedHashSet<>();
    protected boolean allowIcmp = false;
    private final String modelInstanceId=java.util.UUID.randomUUID().toString();
    private volatile boolean legacyModelAvailable;
    private Boolean pendingAllowIcmp;
    protected final Set<String> additionalFilterRules = new LinkedHashSet<>();
    protected final Set<String> additionalNatRules = new LinkedHashSet<>();
    protected final Set<String> additionalMangleRules = new LinkedHashSet<>();
    protected IptablesConfig iptables;
    protected CommandExecutorService executorService;

    public void initialize() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                logger.debug("initialize() :: initializing firewall ...");
                this.legacyModelAvailable = false;
                this.iptables.restore();
                this.localRules = this.iptables.getLocalRules();
                this.portForwardRules = this.iptables.getPortForwardRules();
                this.autoNatRules = this.iptables.getAutoNatRules();
                this.natRules = this.iptables.getNatRules();
                this.allowIcmp = this.iptables.allowIcmp();
                replaceContents(this.additionalFilterRules, this.iptables.getAdditionalFilterRules());
                replaceContents(this.additionalNatRules, this.iptables.getAdditionalNatRules());
                replaceContents(this.additionalMangleRules, this.iptables.getAdditionalMangleRules());
                logger.debug("initialize() :: Parsing current firewall configuration");
                this.pendingAllowIcmp = null;
                this.legacyModelAvailable = true;
            }
        }
    }

    final org.eclipse.kura.net.transaction.NetworkWriterStateService.LegacyFirewallFamily observeModel(String family) {
        synchronized(lock) {
            if(!this.legacyModelAvailable)throw new UnsupportedOperationException("UNSUPPORTED: legacy model was not initialized");
            Set<LocalRule> locals=new LinkedHashSet<>(java.util.Objects.requireNonNull(this.localRules));
            Set<PortForwardRule> forwards=new LinkedHashSet<>(java.util.Objects.requireNonNull(this.portForwardRules));
            Set<NATRule> automatic=new LinkedHashSet<>(java.util.Objects.requireNonNull(this.autoNatRules));
            Set<NATRule> manual=new LinkedHashSet<>(java.util.Objects.requireNonNull(this.natRules));
            IptablesConfig copy="ipv6".equals(family)?new IptablesConfigIPv6(locals,forwards,automatic,manual,this.allowIcmp,null)
                    :new IptablesConfig(locals,forwards,automatic,manual,this.allowIcmp,null);
            String managed=copy.renderKuraChains();
            copy.setAdditionalFilterRules(new LinkedHashSet<>(this.additionalFilterRules));
            copy.setAdditionalNatRules(new LinkedHashSet<>(this.additionalNatRules));
            copy.setAdditionalMangleRules(new LinkedHashSet<>(this.additionalMangleRules));
            var nat=automatic.stream().map(row->new org.eclipse.kura.net.transaction.NetworkWriterStateService.AutomaticNat(
                    row.getSourceInterface(),row.getDestinationInterface(),row.isMasquerade())).toList();
            return new org.eclipse.kura.net.transaction.NetworkWriterStateService.LegacyFirewallFamily(family,this.modelInstanceId,
                    this.allowIcmp,copy.renderKuraChains(),managed,LegacyFirewallModel.properties("ipv6".equals(family),locals,forwards,manual),nat,java.util.Map.of("filter",List.copyOf(copy.effectiveAdditionalFilterRules()),
                    "nat",List.copyOf(this.additionalNatRules),"mangle",List.copyOf(this.additionalMangleRules)),
                    manual.stream().map(row->row.getRuleType()==null?RuleType.GENERIC.name():row.getRuleType().name()).toList(),
                    forwards.stream().map(PortForwardRule::originalDestinationPrefix).toList());
        }
    }

    protected void setExecutorService(CommandExecutorService executorService) {
        this.executorService = executorService;
    }

    protected abstract IPAddress getDefaultAddress() throws UnknownHostException;

    protected abstract String getIpForwardFileName();

    /*
     * Add a Local rule to the firewall.
     * 
     * @deprecated since 1.2. Use {@link addLocalRules(List<LocalRule>
     * newLocalRules)}
     */
    @Deprecated
    @SuppressWarnings("checkstyle:parameterNumber")
    public void addLocalRule(int port, String protocol, String permittedNetwork, String permittedNetworkPrefix,
            String permittedInterfaceName, String unpermittedInterfaceName, String permittedMAC, String sourcePortRange)
            throws KuraException {
        try {
            LocalRule newLocalRule;
            if (permittedNetwork != null && permittedNetworkPrefix != null) {
                logger.debug("permittedNetwork: {}", permittedNetwork);
                logger.debug("permittedNetworkPrefix: {}", permittedNetworkPrefix);

                newLocalRule = new LocalRule(port, protocol,
                        new NetworkPair<>(IPAddress.parseHostAddress(permittedNetwork),
                                Short.parseShort(permittedNetworkPrefix)),
                        permittedInterfaceName, unpermittedInterfaceName, permittedMAC, sourcePortRange);
            } else {
                newLocalRule = new LocalRule(port, protocol, new NetworkPair<>(getDefaultAddress(), (short) 0),
                        permittedInterfaceName, unpermittedInterfaceName, permittedMAC, sourcePortRange);
            }

            ArrayList<LocalRule> locRules = new ArrayList<>();
            locRules.add(newLocalRule);
            addLocalRules(locRules);
        } catch (UnknownHostException e) {
            throw new KuraException(KuraErrorCode.INVALID_PARAMETER, e, "Failed to parse host address");
        }
    }

    public void addLocalRules(List<LocalRule> newLocalRules) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                var next = new LinkedHashSet<>(this.localRules);
                if (next.addAll(newLocalRules)) {
                    publishCandidate(next, this.portForwardRules, this.autoNatRules, this.natRules);
                }
            }
        }
    }

    /*
     * Add a Port Forward rule to the firewall.
     * 
     * @deprecated since 1.2. Use {@link addPortForwardRules(List<PortForwardRule>
     * newPortForwardRules)}
     */
    @Deprecated
    @SuppressWarnings("checkstyle:parameterNumber")
    public void addPortForwardRule(String inboundIface, String outboundIface, String address, String protocol,
            int inPort, int outPort, boolean masquerade, String permittedNetwork, String permittedNetworkPrefix,
            String permittedMAC, String sourcePortRange) throws KuraException {

        short mask = permittedNetworkPrefix == null ? (short) -1 : Short.parseShort(permittedNetworkPrefix);
        PortForwardRule newPortForwardRule = new PortForwardRule().inboundIface(inboundIface)
                .outboundIface(outboundIface).address(address).protocol(protocol).inPort(inPort).outPort(outPort)
                .masquerade(masquerade).permittedNetwork(permittedNetwork).permittedNetworkMask(mask)
                .permittedMAC(permittedMAC).sourcePortRange(sourcePortRange);

        ArrayList<PortForwardRule> portFwdRules = new ArrayList<>();
        portFwdRules.add(newPortForwardRule);
        addPortForwardRules(portFwdRules);
    }

    public void addPortForwardRules(List<PortForwardRule> newPortForwardRules) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                var next = new LinkedHashSet<>(this.portForwardRules);
                if (next.addAll(newPortForwardRules)) {
                    publishCandidate(this.localRules, next, this.autoNatRules, this.natRules);
                }
            }
        }
    }

    /*
     * Add a Nat rule to the firewall.
     * 
     * @deprecated since 1.2. Use {@link addNatRules(List<NATRule> newNatRules))}
     */
    @Deprecated
    public void addNatRule(String sourceInterface, String destinationInterface, boolean masquerade, RuleType type)
            throws KuraException {
        if (sourceInterface == null || sourceInterface.isEmpty()) {
            logger.warn("Can't add auto NAT rule - source interface not specified");
            return;
        } else if (destinationInterface == null || destinationInterface.isEmpty()) {
            logger.warn("Can't add auto NAT rule - destination interface not specified");
            return;
        }

        NATRule newNatRule = new NATRule(sourceInterface, destinationInterface, masquerade, type);
        ArrayList<NATRule> natRuleList = new ArrayList<>();
        natRuleList.add(newNatRule);
        addAutoNatRules(natRuleList);
    }

    /*
     * Add a Nat Forward rule to the firewall.
     * 
     * @deprecated since 1.2. Use {@link addNatRules(List<NATRule> newNatRules)}
     */
    @Deprecated
    public void addNatRule(String sourceInterface, String destinationInterface, String protocol, String source,
            String destination, boolean masquerade, RuleType type) throws KuraException {

        if (sourceInterface == null || sourceInterface.isEmpty()) {
            logger.warn("Can't add NAT rule - source interface not specified");
            return;
        } else if (destinationInterface == null || destinationInterface.isEmpty()) {
            logger.warn("Can't add NAT rule - destination interface not specified");
            return;
        }

        NATRule newNatRule = new NATRule(sourceInterface, destinationInterface, protocol, source, destination,
                masquerade, type);

        ArrayList<NATRule> natRuleList = new ArrayList<>();
        natRuleList.add(newNatRule);
        addNatRules(natRuleList);
    }

    public void addAutoNatRules(List<NATRule> newNatRules) throws KuraException {
        addNatRules(newNatRules, true);
    }

    public void addNatRules(List<NATRule> newNatRules) throws KuraException {
        addNatRules(newNatRules, false);
    }

    private void addNatRules(List<NATRule> newNatRules, boolean automatic) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                Set<NATRule> rules = automatic ? this.autoNatRules : this.natRules;
                var next = new LinkedHashSet<>(rules);
                if (next.addAll(newNatRules)) {
                    publishCandidate(this.localRules, this.portForwardRules, automatic ? next : this.autoNatRules,
                            automatic ? this.natRules : next);
                }
            }
        }
    }

    public Set<LocalRule> getLocalRules() {
        return this.localRules;
    }

    public Set<PortForwardRule> getPortForwardRules() {
        return this.portForwardRules;
    }

    public Set<NATRule> getAutoNatRules() {
        return this.autoNatRules;
    }

    public Set<NATRule> getNatRules() {
        return this.natRules;
    }

    public void deleteLocalRule(LocalRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                var next = new LinkedHashSet<>(this.localRules);
                next.remove(rule);
                publishCandidate(next, this.portForwardRules, this.autoNatRules, this.natRules);
            }
        }
    }

    public void deletePortForwardRule(PortForwardRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                if (this.portForwardRules == null) {
                    return;
                }
                var next = new LinkedHashSet<>(this.portForwardRules);
                next.remove(rule);
                publishCandidate(this.localRules, next, this.autoNatRules, this.natRules);
            }
        }
    }

    public void deleteAutoNatRule(NATRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                if (this.autoNatRules == null) {
                    return;
                }
                var next = new LinkedHashSet<>(this.autoNatRules);
                next.remove(rule);
                publishCandidate(this.localRules, this.portForwardRules, next, this.natRules);
            }
        }
    }

    public void deleteNatRule(NATRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                if (this.natRules == null) {
                    return;
                }
                var next = new LinkedHashSet<>(this.natRules);
                next.remove(rule);
                publishCandidate(this.localRules, this.portForwardRules, this.autoNatRules, next);
            }
        }
    }

    public void deleteAllLocalRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(new LinkedHashSet<>(), this.portForwardRules, this.autoNatRules, this.natRules);
            }
        }
    }

    public void deleteAllPortForwardRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(this.localRules, new LinkedHashSet<>(), this.autoNatRules, this.natRules);
            }
        }
    }

    public void replaceAllNatRules(Set<NATRule> newNatRules) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(this.localRules, this.portForwardRules,
                        newNatRules == null ? null : new LinkedHashSet<>(newNatRules), this.natRules);
            }
        }
    }

    public void deleteAllAutoNatRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(this.localRules, this.portForwardRules, new LinkedHashSet<>(), this.natRules);
            }
        }
    }

    public void deleteAllNatRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(this.localRules, this.portForwardRules, this.autoNatRules, new LinkedHashSet<>());
            }
        }
    }

    public void blockAllPorts() throws KuraException {
        deleteAllRules();
    }

    public void unblockAllPorts() throws KuraException {
        deleteAllRules();
    }

    private void deleteAllRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(new LinkedHashSet<>(), emptyIfPresent(this.portForwardRules),
                        emptyIfPresent(this.autoNatRules), emptyIfPresent(this.natRules));
            }
        }
    }

    private static <T> Set<T> emptyIfPresent(Set<T> rules) {
        return rules == null ? null : new LinkedHashSet<>();
    }

    private void replaceKernelRules(PreparedFirewallRules rules) throws KuraException {
        this.iptables.checkCandidate(rules);
        this.legacyModelAvailable = false;
        this.iptables.applyKuraChains(true);
    }

    private void applyRules(PreparedFirewallRules rules, boolean requiresForwarding) throws KuraException {
        if (!requiresForwarding) {
            replaceKernelRules(rules);
            return;
        }

        Path forwarding = Path.of(getIpForwardFileName());
        // Acquire write access before replacing any chains. Enable forwarding only once the rules are installed.
        try (OutputStream control = "1".equals(Files.readString(forwarding).strip())
                ? null : Files.newOutputStream(forwarding, StandardOpenOption.WRITE)) {
            replaceKernelRules(rules);
            if (control != null) {
                control.write('1');
            } else if (!"1".equals(Files.readString(forwarding).strip())) {
                // Forwarding was already enabled at admission but changed during publication.
                Files.writeString(forwarding, "1", StandardOpenOption.WRITE);
            }
        } catch (IOException e) {
            throw new KuraIOException(e, "Failed to enable ip forwarding");
        }
    }

    public void enable() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                publishCandidate(this.localRules, this.portForwardRules, this.autoNatRules, this.natRules);
            }
        }
    }

    public void disable() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                this.legacyModelAvailable = false;
                this.iptables.clearAllChains();
            }
        }
    }

    public void allowIcmp() {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                this.pendingAllowIcmp = true;
            }
        }
    }

    public void disableIcmp() {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                this.pendingAllowIcmp = false;
            }
        }
    }

    public void setAdditionalRules(Set<String> filterRules, Set<String> natRules, Set<String> mangleRules)
            throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                String previous = previousManagedModel();
                var nextFilter = new LinkedHashSet<>(filterRules);
                var nextNat = new LinkedHashSet<>(natRules);
                var nextMangle = new LinkedHashSet<>(mangleRules);
                setIptablesRuleCategories(this.localRules, this.portForwardRules, this.autoNatRules, this.natRules);
                setAdditionalCategories(nextFilter, nextNat, nextMangle);
                try {
                    publishRules(this.portForwardRules, this.autoNatRules, this.natRules, previous);
                } catch (KuraException | RuntimeException failure) {
                    setAdditionalCategories(this.additionalFilterRules, this.additionalNatRules, this.additionalMangleRules);
                    throw failure;
                }
                replaceContents(this.additionalFilterRules, nextFilter);
                replaceContents(this.additionalNatRules, nextNat);
                replaceContents(this.additionalMangleRules, nextMangle);
            }
        }
    }

    /**
     * Publish the configured categories together. A null category keeps its current rules,
     * while an empty list explicitly clears it. Automatic NAT is managed independently.
     * @since 1.6.0
     */
    public void replaceConfiguredRules(List<LocalRule> locals, List<PortForwardRule> forwards, List<NATRule> nat)
            throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                var nextLocals = locals == null ? this.localRules : new LinkedHashSet<>(locals);
                var nextForwards = forwards == null ? this.portForwardRules : new LinkedHashSet<>(forwards);
                var nextNat = nat == null ? this.natRules : new LinkedHashSet<>(nat);
                publishCandidate(nextLocals, nextForwards, this.autoNatRules, nextNat);
            }
        }
    }

    final void recoverManagedPublication() throws KuraException {
        try {
            if (ManagedFirewallPublication.enabled()) {
                new ManagedFirewallPublication(this.iptables).recover();
            }
        } catch (IOException failure) {
            throw new KuraIOException(failure, "Could not reconcile the original firewall publication");
        }
    }

    private String previousManagedModel() throws KuraException {
        try {
            return ManagedFirewallPublication.enabled() ? this.iptables.renderKuraChains() : null;
        } catch (IOException failure) {
            throw new KuraIOException(failure, "Invalid firewall publication setting");
        }
    }

    // Called under the ownership lease and model monitor. Only acknowledge a
    // new model once both kernel dispatch and durable file publication succeed.
    private void publishCandidate(Set<LocalRule> locals, Set<PortForwardRule> forwards,
            Set<NATRule> automatic, Set<NATRule> nat) throws KuraException {
        String previous = previousManagedModel();
        setIptablesRuleCategories(locals, forwards, automatic, nat);
        setAdditionalCategories(this.additionalFilterRules, this.additionalNatRules, this.additionalMangleRules);
        try {
            publishRules(forwards, automatic, nat, previous);
        } catch (KuraException | RuntimeException failure) {
            setIptablesRuleCategories(this.localRules, this.portForwardRules, this.autoNatRules, this.natRules);
            throw failure;
        }
        this.localRules = locals;
        this.portForwardRules = forwards;
        this.autoNatRules = automatic;
        this.natRules = nat;
    }

    private void publishRules(Set<PortForwardRule> forwards, Set<NATRule> automatic, Set<NATRule> nat, String previous)
            throws KuraException {
        boolean requiresForwarding = forwards != null && !forwards.isEmpty() || nat != null && !nat.isEmpty()
                || automatic != null && !automatic.isEmpty();
        try (var rules = this.iptables.prepareKuraChains()) {
            if (previous == null) {
                applyRules(rules, requiresForwarding);
                rules.publish();
            } else {
                new ManagedFirewallPublication(this.iptables).publish(rules, previous,
                        requiresForwarding ? Path.of(getIpForwardFileName()) : null,
                        () -> this.legacyModelAvailable = false);
            }
        } catch (IOException e) {
            throw new KuraIOException(e, "Could not stage or publish firewall rules at "
                    + this.iptables.getFirewallConfigFileName());
        }
        if (this.pendingAllowIcmp != null) {
            this.allowIcmp = this.pendingAllowIcmp;
            this.pendingAllowIcmp = null;
        }
        this.legacyModelAvailable = true;
    }

    private void setIptablesRuleCategories(Set<LocalRule> locals, Set<PortForwardRule> forwards,
            Set<NATRule> automatic, Set<NATRule> nat) {
        this.iptables.setLocalRules(locals);
        this.iptables.setPortForwardRules(forwards);
        this.iptables.setNatRules(nat);
        this.iptables.setAutoNatRules(automatic);
        this.iptables.setAllowIcmp(this.pendingAllowIcmp == null ? this.allowIcmp : this.pendingAllowIcmp);
    }

    private void setAdditionalCategories(Set<String> filter, Set<String> nat, Set<String> mangle) {
        this.iptables.setAdditionalFilterRules(filter);
        this.iptables.setAdditionalNatRules(nat);
        this.iptables.setAdditionalMangleRules(mangle);
    }

    private static void replaceContents(Set<String> current, Set<String> next) {
        if (current != next) {
            current.clear();
            current.addAll(next);
        }
    }
}
