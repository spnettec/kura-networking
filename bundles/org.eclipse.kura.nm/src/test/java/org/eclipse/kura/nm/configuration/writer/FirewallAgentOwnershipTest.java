/* Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.nm.configuration.writer;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verifyNoInteractions;

import java.util.List;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.eclipse.kura.linux.net.iptables.LinuxFirewall;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;

@ResourceLock("system-properties")
class FirewallAgentOwnershipTest {
    @Test
    void ordinaryNmUpdatesRemainIndependentButNatNeverSilentlyDisappears() throws Exception {
        String prior = System.getProperty(FirewallOwnership.PROVIDER_PROPERTY);
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        CommandExecutorService executor = mock(CommandExecutorService.class);
        try (var linux = mockStatic(LinuxFirewall.class)) {
            new FirewallNatConfigWriter(executor, List.of("wan0"), List.of()).writeConfiguration();
            new FirewallNatConfigWriter(executor, List.of("wan0"), List.of("wan0")).writeConfiguration();
            KuraException refused = assertThrows(KuraException.class,
                    () -> new FirewallNatConfigWriter(executor, List.of("wan0"), List.of("lan0"))
                            .writeConfiguration());
            assertTrue(refused.getMessage().contains("FIREWALL_OWNED_BY_AGENT"));
            linux.verifyNoInteractions();
            verifyNoInteractions(executor);
        } finally {
            if (prior == null) {
                System.clearProperty(FirewallOwnership.PROVIDER_PROPERTY);
            } else {
                System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, prior);
            }
        }
    }
}
