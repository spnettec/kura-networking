/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.firewall.agent;
import org.eclipse.kura.net.firewall.FirewallConfigurationServiceIPv6;
public final class AgentFirewallIPv6 extends ConfirmedFirewall implements FirewallConfigurationServiceIPv6 {
    public AgentFirewallIPv6() { super(true); }
}
