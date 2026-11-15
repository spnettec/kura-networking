/* Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.net.admin;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.eclipse.kura.KuraException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.parallel.ResourceLock;

@ResourceLock("system-properties")
class FirewallAgentOwnershipTest {
    @Test
    void activationCmUpdatesOldApiAndRawThreatRulesCannotReactivateTheLegacyWriter() {
        String prior = System.getProperty(FirewallOwnership.PROVIDER_PROPERTY);
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        try {
            FirewallConfigurationServiceImpl service = new FirewallConfigurationServiceImpl();
            for (Executable operation : List.<Executable>of(() -> service.activate(null, Map.of()),
                    () -> service.updated(Map.of()), service::getFirewallConfiguration,
                    () -> service.setFirewallOpenPortConfiguration(List.of()),
                    () -> service.setFirewallPortForwardingConfiguration(List.of()),
                    () -> service.setFirewallNatConfiguration(List.of()),
                    () -> service.addFloodingProtectionRules(Set.of("arbitrary raw rule"), Set.of(), Set.of()))) {
                assertThrows(IllegalStateException.class, operation);
            }
            KuraException configured = assertThrows(KuraException.class, service::getConfiguration);
            assertInstanceOf(IllegalStateException.class, configured.getCause());
        } finally {
            if (prior == null) {
                System.clearProperty(FirewallOwnership.PROVIDER_PROPERTY);
            } else {
                System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, prior);
            }
        }
    }
}
