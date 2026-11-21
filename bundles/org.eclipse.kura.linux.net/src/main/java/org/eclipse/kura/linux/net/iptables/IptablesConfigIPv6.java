/*******************************************************************************
 * Copyright (c) 2023, 2025 Eurotech and/or its affiliates and others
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

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import org.eclipse.kura.core.net.firewall.FloodingProtectionRules;
import org.eclipse.kura.executor.CommandExecutorService;

public class IptablesConfigIPv6 extends IptablesConfig {

    static final String FIREWALL_IPV6_CONFIG_FILE_NAME = "/etc/sysconfig/ip6tables";
    private static final String FIREWALL_IPV6_TMP_CONFIG_FILE_NAME = "/tmp/ip6tables";
    private static final String IPTABLES_IPV6_COMMAND = "ip6tables";
    private static final String[] ALLOW_ICMP_IPV6 = FloodingProtectionRules.IPV6.filterRules().toArray(String[]::new);
    private static final String[] DO_NOT_ALLOW_ICMP_IPV6 = {}; // The INPUT and FORWARD chains are dropped by default

    public IptablesConfigIPv6() {
        super();
    }

    public IptablesConfigIPv6(CommandExecutorService executorService) {
        super(executorService);
    }

    IptablesConfigIPv6(CommandExecutorService executorService, Path installedRulesFile) {
        super(executorService, installedRulesFile);
    }

    public IptablesConfigIPv6(Set<LocalRule> localRules, Set<PortForwardRule> portForwardRules,
            Set<NATRule> autoNatRules, Set<NATRule> natRules, boolean allowIcmp,
            CommandExecutorService executorService) {
        super(localRules, portForwardRules, autoNatRules, natRules, allowIcmp, executorService);
    }

    @Override
    protected String getLegacyRulesFileName() {
        return FIREWALL_IPV6_CONFIG_FILE_NAME;
    }

    @Override
    public String getFirewallConfigTmpFileName() {
        return FIREWALL_IPV6_TMP_CONFIG_FILE_NAME;
    }

    @Override
    protected String getIptablesCommand() {
        return IPTABLES_IPV6_COMMAND;
    }

    @Override
    protected String[] getAllowIcmp() {
        return ALLOW_ICMP_IPV6;
    }

    @Override
    Set<String> effectiveAdditionalFilterRules() {
        Set<String> rules = super.effectiveAdditionalFilterRules();
        if (allowIcmp()) {
            // The IPv6 threat provider supplies the same terminal accepts. The
            // built-in rules are emitted first, so those exact copies are unreachable.
            rules.removeAll(List.of(getAllowIcmp()));
        }
        return rules;
    }

    @Override
    protected String[] getNotAllowIcmp() {
        return DO_NOT_ALLOW_ICMP_IPV6;
    }
}
