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
    protected final Set<String> additionalFilterRules = new LinkedHashSet<>();
    protected final Set<String> additionalNatRules = new LinkedHashSet<>();
    protected final Set<String> additionalMangleRules = new LinkedHashSet<>();
    protected IptablesConfig iptables;
    protected CommandExecutorService executorService;

    public void initialize() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            logger.debug("initialize() :: initializing firewall ...");
            this.iptables.restore();
            this.localRules = this.iptables.getLocalRules();
            this.portForwardRules = this.iptables.getPortForwardRules();
            this.autoNatRules = this.iptables.getAutoNatRules();
            this.natRules = this.iptables.getNatRules();
            this.allowIcmp = true;
            logger.debug("initialize() :: Parsing current firewall configuration");
            this.legacyModelAvailable=true;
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
            boolean doUpdate = false;
            for (LocalRule newLocalRule : newLocalRules) {
                // make sure it is not already present
                boolean addRule = true;
                for (LocalRule localRule : this.localRules) {
                    if (newLocalRule.equals(localRule)) {
                        addRule = false;
                        break;
                    }
                }
                if (addRule) {
                    logger.info("Adding local rule to firewall configuration: {}", newLocalRule);
                    this.localRules.add(newLocalRule);
                    doUpdate = true;
                } else {
                    logger.warn("Not adding local rule that is already present: {}", newLocalRule);
                }
            }
            if (doUpdate) {
                update();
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
            boolean doUpdate = false;
            for (PortForwardRule newPortForwardRule : newPortForwardRules) {
                // make sure it is not already present
                boolean addRule = true;
                for (PortForwardRule portForwardRule : this.portForwardRules) {
                    if (newPortForwardRule.equals(portForwardRule)) {
                        addRule = false;
                        break;
                    }
                }
                if (addRule) {
                    logger.info("Adding port forward rule to firewall configuration: {}", newPortForwardRule);
                    this.portForwardRules.add(newPortForwardRule);
                    doUpdate = true;
                } else {
                    logger.warn("Not adding port forward rule that is already present: {}", newPortForwardRule);
                }
            }
            if (doUpdate) {
                update();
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
        addNatRules(newNatRules, this.autoNatRules);
    }

    public void addNatRules(List<NATRule> newNatRules) throws KuraException {
        addNatRules(newNatRules, this.natRules);
    }

    private void addNatRules(List<NATRule> newNatRules, Set<NATRule> rules) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            boolean doUpdate = false;
            for (NATRule newNatRule : newNatRules) {
                // make sure it is not already present
                boolean addRule = true;
                for (NATRule natRule : rules) {
                    if (newNatRule.equals(natRule)) {
                        addRule = false;
                        break;
                    }
                }
                if (addRule) {
                    logger.info("Adding auto NAT rule to firewall configuration: {}", newNatRule);
                    rules.add(newNatRule);
                    doUpdate = true;
                } else {
                    logger.warn("Not adding auto nat rule that is already present: {}", newNatRule);
                }
            }
            if (doUpdate) {
                update();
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
            this.localRules.remove(rule);
            update();
        }
    }

    public void deletePortForwardRule(PortForwardRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            if (this.portForwardRules == null) {
                return;
            }
            this.portForwardRules.remove(rule);
            update();
        }
    }

    public void deleteAutoNatRule(NATRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            if (this.autoNatRules == null) {
                return;
            }
            this.autoNatRules.remove(rule);
            update();
        }
    }

    public void deleteNatRule(NATRule rule) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            if (this.natRules == null) {
                return;
            }
            this.natRules.remove(rule);
            update();
        }
    }

    public void deleteAllLocalRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.localRules.clear();
            update();
        }
    }

    public void deleteAllPortForwardRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.portForwardRules.clear();
            update();
        }
    }

    public void replaceAllNatRules(Set<NATRule> newNatRules) throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.autoNatRules = newNatRules;
            update();
        }
    }

    public void deleteAllAutoNatRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.autoNatRules.clear();
            update();
        }
    }

    public void deleteAllNatRules() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.natRules.clear();
            update();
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
                this.localRules.clear();
                if (this.portForwardRules != null) {
                    this.portForwardRules.clear();
                }
                if (this.autoNatRules != null) {
                    this.autoNatRules.clear();
                }
                if (this.natRules != null) {
                    this.natRules.clear();
                }
                update();
            }
        }
    }

    private void applyRules() throws KuraException {
        boolean requiresForwarding = this.portForwardRules != null && !this.portForwardRules.isEmpty()
                || this.autoNatRules != null && !this.autoNatRules.isEmpty()
                || this.natRules != null && !this.natRules.isEmpty();
        if (!requiresForwarding) {
            this.iptables.applyCheckedKuraChains(true);
            return;
        }

        Path forwarding = Path.of(getIpForwardFileName());
        // Acquire write access before replacing any chains. Enable forwarding only once the rules are installed.
        try (OutputStream control = "1".equals(Files.readString(forwarding).strip())
                ? null : Files.newOutputStream(forwarding, StandardOpenOption.WRITE)) {
            this.iptables.applyCheckedKuraChains(true);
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
        update();
    }

    public void disable() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.iptables.clearAllChains();
        }
    }

    public void allowIcmp() {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.allowIcmp = true;
        }
    }

    public void disableIcmp() {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.allowIcmp = false;
        }
    }

    public void setAdditionalRules(Set<String> filterRules, Set<String> natRules, Set<String> mangleRules)
            throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            this.additionalFilterRules.clear();
            this.additionalFilterRules.addAll(filterRules);
            this.additionalNatRules.clear();
            this.additionalNatRules.addAll(natRules);
            this.additionalMangleRules.clear();
            this.additionalMangleRules.addAll(mangleRules);
            update();
        }
    }

    private void update() throws KuraException {
        try (var legacyLease = FirewallOwnership.enterLegacy()) {
            synchronized (lock) {
                this.legacyModelAvailable = false;
                updateIptablesConfig();
                try (var rules = this.iptables.prepareKuraChains()) {
                    applyRules();
                    rules.publish();
                    this.legacyModelAvailable = true;
                } catch (IOException e) {
                    throw new KuraIOException(e, "Could not stage or publish firewall rules at "
                            + this.iptables.getFirewallConfigFileName());
                }
            }
        }
    }

    private void updateIptablesConfig() {
        this.iptables.setLocalRules(this.localRules);
        this.iptables.setPortForwardRules(this.portForwardRules);
        this.iptables.setNatRules(this.natRules);
        this.iptables.setAutoNatRules(this.autoNatRules);
        this.iptables.setAdditionalFilterRules(this.additionalFilterRules);
        this.iptables.setAdditionalNatRules(this.additionalNatRules);
        this.iptables.setAdditionalMangleRules(this.additionalMangleRules);
        this.iptables.setAllowIcmp(this.allowIcmp);
    }
}
