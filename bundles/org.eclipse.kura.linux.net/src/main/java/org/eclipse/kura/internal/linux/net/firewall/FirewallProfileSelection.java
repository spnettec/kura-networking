/*
 * Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.internal.linux.net.firewall;

import java.util.Hashtable;

import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.condition.Condition;

/** Selects which local firewall DS providers may publish services at startup. */
public final class FirewallProfileSelection {

    public static final String LEGACY = "org.eclipse.kura.firewall.profile.legacy";
    public static final String AGENT = "org.eclipse.kura.firewall.profile.agent";

    private ServiceRegistration<Condition> registration;

    public void activate(BundleContext context) {
        if (this.registration != null) {
            throw new IllegalStateException("Firewall profile selection is already active");
        }
        // Validate through the same local ownership rules used by every legacy
        // writer. A retained fence with a legacy/missing provider selects neither
        // provider; it must never silently fall back after interrupted recovery.
        boolean inhibited = FirewallOwnership.isAgentOwned();
        String provider = context.getProperty(FirewallOwnership.PROVIDER_PROPERTY);
        String selected = "agent".equals(provider) ? AGENT : inhibited ? null : LEGACY;
        if (selected != null) {
            Hashtable<String, Object> properties = new Hashtable<>();
            properties.put(Condition.CONDITION_ID, selected);
            this.registration = context.registerService(Condition.class, Condition.INSTANCE, properties);
        }
        // This condition grants no write/adoption authority. Durable fences,
        // drained writers, fresh Core witnesses and per-call checks remain required.
    }

    public void deactivate() {
        ServiceRegistration<Condition> previous = this.registration;
        this.registration = null;
        if (previous != null) {
            try {
                previous.unregister();
            } catch (IllegalStateException e) {
                // The framework may already have removed this bundle's services.
            }
        }
    }
}
