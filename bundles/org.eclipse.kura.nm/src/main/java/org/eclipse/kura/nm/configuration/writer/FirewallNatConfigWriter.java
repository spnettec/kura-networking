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
 ******************************************************************************/
package org.eclipse.kura.nm.configuration.writer;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.iptables.LinuxFirewall;
import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.eclipse.kura.linux.net.iptables.NATRule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class FirewallNatConfigWriter {

    private static final Logger logger = LoggerFactory.getLogger(FirewallNatConfigWriter.class);

    private final CommandExecutorService executorService;
    private final LinuxFirewall firewall;
    private final List<String> wanInterfaceNames;
    private final List<String> natInterfaceNames;

    public FirewallNatConfigWriter(CommandExecutorService executorService, List<String> wanInterfaceNames,
            List<String> natInterfaceNames) {
        this.executorService = executorService;
        this.wanInterfaceNames = wanInterfaceNames;
        this.natInterfaceNames = natInterfaceNames;
        this.firewall = FirewallOwnership.isAgentOwned()
                ? null : LinuxFirewall.getInstance(this.executorService);
    }

    /**
     * Check ownership without constructing a legacy firewall or changing network state.
     * Both the previous and proposed NAT inputs must pass this before NM applies a change.
     */
    public static void preflightOwnership(List<String> wanInterfaceNames, List<String> natInterfaceNames)
            throws KuraException {
        if (FirewallOwnership.isAgentOwned()) {
            requireNoAutomaticNat(wanInterfaceNames, natInterfaceNames);
        }
    }

    private static void requireNoAutomaticNat(List<String> wanInterfaceNames, List<String> natInterfaceNames)
            throws KuraException {
        if (natInterfaceNames.stream().anyMatch(source -> wanInterfaceNames.stream()
                .anyMatch(destination -> !source.equalsIgnoreCase(destination)))) {
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,
                    "FIREWALL_OWNED_BY_AGENT: NAT changes require an explicit firewall transaction");
        }
    }

    public void writeConfiguration() throws KuraException {
        if (FirewallOwnership.isAgentOwned()) {
            requireNoAutomaticNat(this.wanInterfaceNames, this.natInterfaceNames);
            logger.debug("Agent owns the firewall; NetworkManager performs no legacy NAT write");
            return;
        }
        try {
            Set<NATRule> natRules = new HashSet<>();

            for (String source : this.natInterfaceNames) {
                for (String destination : this.wanInterfaceNames) {
                    if (!source.equalsIgnoreCase(destination)) {
                        natRules.add(createNATRule(source, destination));
                    }
                }
            }

            this.firewall.replaceAllNatRules(natRules);
        } catch (Exception e) {
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,
                    "Failed to replace all NAT rules with new ones for interfaces: " + this.natInterfaceNames, e);
        }
    }

    private NATRule createNATRule(String source, String destination) {
        NATRule natRule = new NATRule();
        natRule.setSourceInterface(source);
        natRule.setDestinationInterface(destination);
        natRule.setMasquerade(true);

        logger.info("Applying NAT rule {} -> {}: {}", source, destination, natRule);

        return natRule;
    }

}
