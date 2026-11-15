/*
 * Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.linux.net.iptables;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;

import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;
import org.osgi.framework.FrameworkUtil;

/**
 * Admission for the legacy iptables writer. Selecting agent ownership only
 * inhibits this writer; it neither installs nor contacts an agent, opens its
 * write gate, removes existing rules, or changes the NetworkManager backend.
 */
public final class FirewallOwnership {

    public static final String PROVIDER_PROPERTY = "kura.firewall.provider";
    public static final String OWNER_MARKER = "firewall-owner-agent";
    public static final String SYSTEM_OWNER_MARKER = "/etc/kura/firewall-owner-agent";

    private FirewallOwnership() {
    }

    public static boolean isAgentOwned() {
        Bundle bundle = FrameworkUtil.getBundle(FirewallOwnership.class);
        BundleContext context = bundle == null ? null : bundle.getBundleContext();
        String provider = property(context, PROVIDER_PROPERTY, "legacy");
        if (!"legacy".equals(provider) && !"agent".equals(provider)) {
            throw new IllegalStateException("INVALID_FIREWALL_OWNER: expected legacy or agent");
        }
        // A retained marker, including a dangling symlink, must never make a
        // missing agent or malformed installation fall back to legacy writes.
        if ("agent".equals(provider)) {
            return true;
        }
        // The system marker is outside the versioned Core installation and
        // survives Core upgrades. A profile-local mirror can additionally
        // inhibit the writer in an isolated or relocated Kura installation.
        return markerPresent(Path.of(SYSTEM_OWNER_MARKER)) || markerPresent(
                Path.of(property(context, "kura.home", "/opt/eclipse/kura"), "framework", OWNER_MARKER));
    }

    static boolean markerPresent(Path marker) {
        try {
            Files.readAttributes(marker, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return true;
        } catch (NoSuchFileException e) {
            return false;
        } catch (IOException e) {
            throw new IllegalStateException("FIREWALL_OWNERSHIP_UNREADABLE: preserve the installation", e);
        }
    }

    public static void requireLegacyWriter() {
        if (isAgentOwned()) {
            throw new IllegalStateException("FIREWALL_OWNED_BY_AGENT: legacy firewall writes are disabled");
        }
    }

    private static String property(BundleContext context, String name, String fallback) {
        String value = context == null ? null : context.getProperty(name);
        return value == null ? System.getProperty(name, fallback) : value;
    }
}
