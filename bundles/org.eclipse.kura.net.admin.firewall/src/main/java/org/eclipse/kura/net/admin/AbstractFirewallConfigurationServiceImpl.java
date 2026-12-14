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
package org.eclipse.kura.net.admin;

import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.core.configuration.metatype.Tocd;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.iptables.AbstractLinuxFirewall;
import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.eclipse.kura.linux.net.iptables.LocalRule;
import org.eclipse.kura.linux.net.iptables.NATRule;
import org.eclipse.kura.linux.net.iptables.PortForwardRule;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetProtocol;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.admin.event.FirewallConfigurationChangeEvent;
import org.eclipse.kura.net.firewall.FirewallAutoNatConfig;
import org.eclipse.kura.net.firewall.FirewallConfiguration;
import org.eclipse.kura.net.firewall.FirewallNatConfig;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP.FirewallOpenPortConfigIPBuilder;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP.FirewallPortForwardConfigIPBuilder;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.event.EventAdmin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public abstract class AbstractFirewallConfigurationServiceImpl<U extends IPAddress, T extends FirewallOpenPortConfigIPBuilder<U, T>,
 Z extends FirewallPortForwardConfigIPBuilder<U, Z>> {

    private static final Logger logger = LoggerFactory.getLogger(AbstractFirewallConfigurationServiceImpl.class);

    private EventAdmin eventAdmin;
    protected AbstractLinuxFirewall firewall;
    protected CommandExecutorService executorService;

    public void setEventAdmin(EventAdmin eventAdmin) {
        this.eventAdmin = eventAdmin;
    }

    public void setExecutorService(CommandExecutorService executorService) {
        this.executorService = executorService;
    }

    protected void activate(ComponentContext componentContext, Map<String, Object> properties) {
        FirewallOwnership.requireLegacyWriter();
        logger.info("Activating FirewallConfigurationService...");

        this.firewall = getLinuxFirewall();
        updated(properties);

        logger.info("Activating FirewallConfigurationService... Done.");
    }

    protected void deactivate(ComponentContext componentContext) {
        logger.info("Deactivating FirewallConfigurationService...");
        logger.info("Deactivating FirewallConfigurationService... Done.");
    }

    protected abstract List<String> getFirewallPropertyNames();

    public synchronized void updated(Map<String, Object> properties) {
        FirewallOwnership.requireLegacyWriter();
        if (properties == null || getFirewallPropertyNames().stream().noneMatch(properties::containsKey)) {
            logger.warn("No firewall properties for {}. Keeping the current rules.", getClass().getSimpleName());
            return;
        }
        if (logger.isDebugEnabled()) {
            logger.debug("updated()");
            for (Entry<String, Object> entry : properties.entrySet()) {
                logger.debug("updated() :: Props... {}={}", entry.getKey(), entry.getValue());
            }
        }

        // The legacy parsers skip every row they cannot read. Applying such a property would
        // silently replace its rules with nothing. A property with an unreadable row keeps the
        // rules that are in effect for it (or the default, if none ever were); the other
        // properties of the batch still apply, so the management ports are never closed by it.
        Map<String, Object> effective = new HashMap<>(properties);
        for (String property : malformedRuleProperties(properties)) {
            Object previous = this.appliedRuleProperties.get(property);
            if (previous != null) {
                effective.put(property, previous);
                logger.error("Firewall property {} contains a row the parser cannot read; the rules already in "
                        + "effect for it stay unchanged.", property);
            } else {
                effective.remove(property);
                logger.error("Firewall property {} contains a row the parser cannot read and no rules were in "
                        + "effect for it; the default applies to it.", property);
            }
        }

        FirewallConfiguration firewallConfiguration = buildFirewallConfigurationFromProperties(effective);
        try {
            this.firewall.replaceConfiguredRules(localRules(firewallConfiguration.getOpenPortConfigs()),
                    portForwardRules(firewallConfiguration.getPortForwardConfigs()),
                    natRules(firewallConfiguration.getNatConfigs()));
        } catch (KuraException e) {
            logger.error("Failed to apply firewall configuration", e);
            return;
        }
        for (Entry<String, Object> entry : effective.entrySet()) {
            if (isRuleProperty(entry.getKey())) {
                this.appliedRuleProperties.put(entry.getKey(), entry.getValue());
            }
        }
        this.eventAdmin.postEvent(new FirewallConfigurationChangeEvent(properties));
    }

    private final Map<String, Object> appliedRuleProperties = new HashMap<>();

    private static boolean isRuleProperty(String property) {
        return property.endsWith(".nat") || property.endsWith(".port.forwarding") || property.endsWith(".open.ports");
    }

    /**
     * The rule properties whose submitted rows do not all survive the parser. This runs
     * wherever the service is asked to apply a configuration, so no entry can replace the
     * rules in effect for a property with nothing.
     */
    protected List<String> malformedRuleProperties(Map<String, Object> properties) {
        List<String> result = new ArrayList<>();
        for (Entry<String, Object> entry : properties.entrySet()) {
            String property = entry.getKey();
            if (!isRuleProperty(property) || !(entry.getValue() instanceof String rules)) {
                continue;
            }
            if (!rowsParseLosslessly(property, rules)) {
                result.add(property);
            }
        }
        return result;
    }

    private boolean rowsParseLosslessly(String property, String rules) {
        boolean nat = property.endsWith(".nat");
        boolean forwarding = property.endsWith(".port.forwarding");
        int submitted = 0;
        int masqueradeIndex = nat ? 5 : forwarding ? 6 : -1;
        for (String row : rules.split(";")) {
            if (row.isEmpty()) {
                continue;
            }
            submitted++;
            if (masqueradeIndex >= 0) {
                String[] fields = row.split(",");
                String token = fields.length > masqueradeIndex ? fields[masqueradeIndex] : "";
                // An unreadable masquerade token would otherwise be stored as false.
                if (!token.equalsIgnoreCase("true") && !token.equalsIgnoreCase("false")) {
                    return false;
                }
            }
        }
        // Only the property under test is parsed. The IPv4 implementation reports an absent firewall.open.ports as
        // "safety default applied"; for another property that report would be wrong (R380 saw it twice per update
        // on a gateway whose ports were configured), so the probe carries the list explicitly empty.
        Map<String, Object> probe = new HashMap<>();
        probe.put(property, rules);
        probe.putIfAbsent(FirewallConfiguration.OPEN_PORTS_PROP_NAME, "");
        FirewallConfiguration parsed = buildFirewallConfigurationFromProperties(probe);
        int accepted = property.endsWith(".open.ports") ? parsed.getOpenPortConfigs().size()
                : forwarding ? parsed.getPortForwardConfigs().size() : parsed.getNatConfigs().size();
        // The parsers tolerate an optional trailing rule separator; nothing else may vanish.
        return submitted == accepted;
    }

    protected abstract FirewallConfiguration buildFirewallConfigurationFromProperties(Map<String, Object> properties);

    protected abstract FirewallConfiguration buildFirewallConfiguration();

    protected abstract FirewallOpenPortConfigIPBuilder<U, T> getOpenPortConfigIPBuilder();

    protected abstract FirewallPortForwardConfigIPBuilder<U, Z> getPortForwardConfigIPBuilder();

    protected abstract U getDefaultAddress() throws UnknownHostException;

    protected abstract U getIPAddress(String address) throws UnknownHostException;

    protected abstract AbstractLinuxFirewall getLinuxFirewall();

    protected abstract Tocd getDefinition();

    public synchronized FirewallConfiguration getFirewallConfiguration() throws KuraException {
        FirewallOwnership.requireLegacyWriter();
        logger.debug("getting the firewall configuration");

        FirewallConfiguration firewallConfiguration = buildFirewallConfiguration();

        Iterator<LocalRule> localRules = getLocalRules().iterator();
        while (localRules.hasNext()) {
            LocalRule localRule = localRules.next();
            FirewallOpenPortConfigIPBuilder<U, T> builder = getOpenPortConfigIPBuilder();
            try {
                if (localRule.getPortRange() != null) {
                    logger.debug("getFirewallConfiguration() :: Adding local rule for {}", localRule.getPortRange());
                    builder.withPortRange(localRule.getPortRange())
                            .withProtocol(NetProtocol.valueOf(localRule.getProtocol()))
                            .withPermittedNetwork(convertNetworkPair(localRule.getPermittedNetworkString()))
                            .withPermittedInterfaceName(localRule.getPermittedInterfaceName())
                            .withUnpermittedInterfaceName(localRule.getUnpermittedInterfaceName())
                            .withPermittedMac(localRule.getPermittedMAC())
                            .withSourcePortRange(localRule.getSourcePortRange());
                    firewallConfiguration.addConfig(builder.build());
                } else {
                    logger.debug("getFirewallConfiguration() :: Adding local rule for {}", localRule.getPort());
                    builder.withPort(localRule.getPort()).withProtocol(NetProtocol.valueOf(localRule.getProtocol()))
                            .withPermittedNetwork(convertNetworkPair(localRule.getPermittedNetworkString()))
                            .withPermittedInterfaceName(localRule.getPermittedInterfaceName())
                            .withUnpermittedInterfaceName(localRule.getUnpermittedInterfaceName())
                            .withPermittedMac(localRule.getPermittedMAC())
                            .withSourcePortRange(localRule.getSourcePortRange());
                    firewallConfiguration.addConfig(builder.build());
                }
            } catch (UnknownHostException e) {
                throw new KuraException(KuraErrorCode.INVALID_PARAMETER, e);
            }
        }

        Iterator<PortForwardRule> portForwardRules = getPortForwardRules().iterator();
        while (portForwardRules.hasNext()) {
            PortForwardRule portForwardRule = portForwardRules.next();
            try {
                logger.debug("getFirewallConfiguration() :: Adding port forwarding - inbound iface is {}",
                        portForwardRule.getInboundIface());
                FirewallPortForwardConfigIPBuilder<U, Z> builder = getPortForwardConfigIPBuilder();
                builder.withInboundIface(portForwardRule.getInboundIface())
                        .withOutboundIface(portForwardRule.getOutboundIface())
                        .withAddress(getIPAddress(portForwardRule.getAddress()))
                        .withProtocol(NetProtocol.valueOf(portForwardRule.getProtocol()))
                        .withInPort(portForwardRule.getInPort()).withOutPort(portForwardRule.getOutPort())
                        .withMasquerade(portForwardRule.isMasquerade())
                        .withPermittedNetwork(convertNetworkPair(portForwardRule.getPermittedNetwork() + "/"
                                + portForwardRule.getPermittedNetworkMask()))
                        .withPermittedMac(portForwardRule.getPermittedMAC())
                        .withSourcePortRange(portForwardRule.getSourcePortRange());
                firewallConfiguration.addConfig(builder.build());
            } catch (UnknownHostException e) {
                throw new KuraException(KuraErrorCode.INVALID_PARAMETER, e);
            }
        }
        Iterator<NATRule> autoNatRules = getAutoNatRules().iterator();
        while (autoNatRules.hasNext()) {
            NATRule autoNatRule = autoNatRules.next();
            logger.debug("getFirewallConfiguration() :: Adding auto NAT rules {}", autoNatRule.getSourceInterface());
            firewallConfiguration.addConfig(new FirewallAutoNatConfig(autoNatRule.getSourceInterface(),
                    autoNatRule.getDestinationInterface(), autoNatRule.isMasquerade()));
        }

        Iterator<NATRule> natRules = getNatRules().iterator();
        while (natRules.hasNext()) {
            NATRule natRule = natRules.next();
            logger.debug("getFirewallConfiguration() :: Adding NAT rules {}", natRule.getSourceInterface());
            firewallConfiguration.addConfig(new FirewallNatConfig(natRule.getSourceInterface(),
                    natRule.getDestinationInterface(), natRule.getProtocol(), natRule.getSource(),
                    natRule.getDestination(), natRule.isMasquerade(), natRule.getRuleType()));
        }

        return firewallConfiguration;
    }

    private NetworkPair<U> convertNetworkPair(String permittedNetwork) throws UnknownHostException {
        if (permittedNetwork == null || permittedNetwork.isEmpty()) {
            return new NetworkPair<>(getDefaultAddress(), (short) 0);
        } else {
            String[] split = permittedNetwork.split("/");
            return new NetworkPair<>(getIPAddress(split[0]), Short.parseShort(split[1]));
        }
    }

    public synchronized void setFirewallOpenPortConfiguration(
            List<FirewallOpenPortConfigIP<? extends IPAddress>> firewallConfiguration) throws KuraException {
        FirewallOwnership.requireLegacyWriter();
        this.firewall.replaceConfiguredRules(localRules(firewallConfiguration), null, null);
    }

    private List<LocalRule> localRules(List<FirewallOpenPortConfigIP<? extends IPAddress>> firewallConfiguration) throws KuraException {
        ArrayList<LocalRule> localRules = new ArrayList<>();
        for (FirewallOpenPortConfigIP<? extends IPAddress> openPortEntry : firewallConfiguration) {
            try {
                LocalRule localRule;
                if (openPortEntry.getPortRange() != null) {
                    logger.debug("setFirewallOpenPortConfiguration() :: Adding local rule for: {}",
                            openPortEntry.getPortRange());
                    localRule = new LocalRule(openPortEntry.getPortRange(), openPortEntry.getProtocol().name(),
                            convertNetworkPair(openPortEntry.getPermittedNetworkString()),
                            openPortEntry.getPermittedInterfaceName(), openPortEntry.getUnpermittedInterfaceName(),
                            openPortEntry.getPermittedMac(), openPortEntry.getSourcePortRange());
                } else {
                    logger.debug("setFirewallOpenPortConfiguration() :: Adding local rule for: {}",
                            openPortEntry.getPort());
                    localRule = new LocalRule(openPortEntry.getPort(), openPortEntry.getProtocol().name(),
                            convertNetworkPair(openPortEntry.getPermittedNetworkString()),
                            openPortEntry.getPermittedInterfaceName(), openPortEntry.getUnpermittedInterfaceName(),
                            openPortEntry.getPermittedMac(), openPortEntry.getSourcePortRange());
                }
                localRules.add(localRule);
            } catch (Exception e) {
                throw new KuraException(KuraErrorCode.INVALID_PARAMETER, e);
            }
        }

        return localRules;
    }

    public synchronized void setFirewallPortForwardingConfiguration(
            List<FirewallPortForwardConfigIP<? extends IPAddress>> firewallConfiguration) throws KuraException {
        FirewallOwnership.requireLegacyWriter();
        this.firewall.replaceConfiguredRules(null, portForwardRules(firewallConfiguration), null);
    }

    private List<PortForwardRule> portForwardRules(List<FirewallPortForwardConfigIP<? extends IPAddress>> firewallConfiguration) throws KuraException {
        ArrayList<PortForwardRule> portForwardRules = new ArrayList<>();
        for (FirewallPortForwardConfigIP<? extends IPAddress> portForwardEntry : firewallConfiguration) {
            logger.debug("setFirewallPortForwardingConfiguration() :: Adding port forward rule for: {}",
                    portForwardEntry.getInPort());

            try {
                PortForwardRule portForwardRule = new PortForwardRule()
                        .inboundIface(portForwardEntry.getInboundInterface())
                        .outboundIface(portForwardEntry.getOutboundInterface())
                        .address(portForwardEntry.getIPAddress().getHostAddress())
                        .addressMask(portForwardEntry.getIPAddressNetmask())
                        .protocol(portForwardEntry.getProtocol().name()).inPort(portForwardEntry.getInPort())
                        .outPort(portForwardEntry.getOutPort()).masquerade(portForwardEntry.isMasquerade())
                        .permittedNetwork(convertNetworkPairToString(portForwardEntry.getPermittedNetwork()))
                        .permittedNetworkMask(portForwardEntry.getPermittedNetwork().getPrefix())
                        .permittedMAC(portForwardEntry.getPermittedMac())
                        .sourcePortRange(portForwardEntry.getSourcePortRange());
                portForwardRules.add(portForwardRule);
            } catch (Exception e) {
                throw new KuraException(KuraErrorCode.INVALID_PARAMETER, e);
            }
        }

        return portForwardRules;
    }

    private String convertNetworkPairToString(NetworkPair<? extends IPAddress> permittedNetwork)
            throws UnknownHostException {
        if (permittedNetwork == null || permittedNetwork.getIpAddress() == null) {
            return new NetworkPair<>(getDefaultAddress(), (short) 0).getIpAddress().getHostAddress();
        } else {
            return new NetworkPair<>(IPAddress.parseHostAddress(permittedNetwork.getIpAddress().getHostAddress()),
                    permittedNetwork.getPrefix()).getIpAddress().getHostAddress();
        }
    }

    public synchronized void setFirewallNatConfiguration(List<FirewallNatConfig> natConfigs) throws KuraException {
        FirewallOwnership.requireLegacyWriter();
        this.firewall.replaceConfiguredRules(null, null, natRules(natConfigs));
    }

    private List<NATRule> natRules(List<FirewallNatConfig> natConfigs) throws KuraException {
        ArrayList<NATRule> natRules = new ArrayList<>();
        for (FirewallNatConfig natConfig : natConfigs) {
            NATRule natRule = new NATRule(natConfig.getSourceInterface(), natConfig.getDestinationInterface(),
                    natConfig.getProtocol(), natConfig.getSource(), natConfig.getDestination(),
                    natConfig.isMasquerade(), natConfig.getRuleType());
            natRules.add(natRule);
        }

        return natRules;
    }

    protected void addLocalRules(ArrayList<LocalRule> localRules) throws KuraException {
        this.firewall.addLocalRules(localRules);
    }

    protected void addNatRules(ArrayList<NATRule> natRules) throws KuraException {
        this.firewall.addNatRules(natRules);
    }

    protected void addPortForwardRules(ArrayList<PortForwardRule> portForwardRules) throws KuraException {
        this.firewall.addPortForwardRules(portForwardRules);
    }

    protected void deleteAllLocalRules() throws KuraException {
        this.firewall.deleteAllLocalRules();
    }

    protected void deleteAllNatRules() throws KuraException {
        this.firewall.deleteAllNatRules();
    }

    protected void deleteAllPortForwardRules() throws KuraException {
        this.firewall.deleteAllPortForwardRules();
    }

    /**
     * @throws KuraException
     *             Overriding classes may throw this exception
     */
    protected Set<NATRule> getAutoNatRules() throws KuraException {
        return this.firewall.getAutoNatRules();
    }

    /**
     * @throws KuraException
     *             Overriding classes may throw this exception
     */
    protected Set<LocalRule> getLocalRules() throws KuraException {
        return this.firewall.getLocalRules();
    }

    /**
     * @throws KuraException
     *             Overriding classes may throw this exception
     */
    protected Set<NATRule> getNatRules() throws KuraException {
        return this.firewall.getNatRules();
    }

    /**
     * @throws KuraException
     *             Overriding classes may throw this exception
     */
    protected Set<PortForwardRule> getPortForwardRules() throws KuraException {
        return this.firewall.getPortForwardRules();
    }

    public void addFloodingProtectionRules(Set<String> floodingRules) {
        // The flooding protection rules are applied only to the mangle table.
        addFloodingProtectionRules(new LinkedHashSet<>(), new LinkedHashSet<>(), floodingRules);
    }

    public void addFloodingProtectionRules(Set<String> filterFloodingRules, Set<String> natFloodingRules,
            Set<String> mangleFloodingRules) {
        FirewallOwnership.requireLegacyWriter();
        try {
            this.firewall.setAdditionalRules(filterFloodingRules, natFloodingRules, mangleFloodingRules);
        } catch (KuraException e) {
            logger.error("Failed to set Firewall Flooding Protection Configuration", e);
        }
    }
}
