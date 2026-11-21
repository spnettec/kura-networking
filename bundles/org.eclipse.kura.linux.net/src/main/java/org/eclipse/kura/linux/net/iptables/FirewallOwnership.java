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
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantReadWriteLock;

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
    private static final ReentrantReadWriteLock LOCK = new ReentrantReadWriteLock(true);

    private FirewallOwnership() {
    }

    public static final class Refused extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private Refused(String reason) { super(reason); }
    }

    public static final class LegacyLease implements AutoCloseable {
        private boolean open = true;
        private LegacyLease() { }
        @Override public void close() {
            if (this.open) { this.open = false; LOCK.readLock().unlock(); }
        }
    }

    /** Keep the lease until commands, file writes and cleanup have completed. */
    public static LegacyLease enterLegacy() {
        LOCK.readLock().lock();
        try {
            requireLegacyWriter();
            return new LegacyLease();
        } catch (RuntimeException e) { LOCK.readLock().unlock(); throw e; }
    }

    /**
     * Observe participating IPv4/IPv6 legacy writers without changing a rule or
     * acquiring their component monitors. A provider setting alone suppresses
     * writes but cannot attest the durable fence required for delegation.
     * @since 1.4.0
     */
    public static void requireAgentQuiescent() {
        boolean held = false;
        try {
            held = LOCK.writeLock().tryLock(1, TimeUnit.SECONDS);
            if (!held) { throw new Refused("CONFLICT: legacy firewall operations have not drained"); }
            Bundle bundle = FrameworkUtil.getBundle(FirewallOwnership.class);
            BundleContext context = bundle == null ? null : bundle.getBundleContext();
            if (!isAgentOwned() || !(systemMarkerPresent() || markerPresent(
                    Path.of(property(context, "kura.home", "/opt/eclipse/kura"), "framework", OWNER_MARKER)))) {
                throw new Refused("FORBIDDEN: durable firewall owner fence is absent");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Refused("CONFLICT: interrupted firewall quiescence observation");
        } finally { if (held) { LOCK.writeLock().unlock(); } }
    }

    /** Exclusive read of participating legacy model inputs;does not grant ownership. */
    public static <T> T observeLegacyState(java.util.function.Supplier<T> read) {
        boolean held=false;
        try {
            held=LOCK.writeLock().tryLock(1,TimeUnit.SECONDS);
            if(!held)throw new Refused("CONFLICT: legacy firewall model writers have not drained");
            return read.get();
        } catch(InterruptedException e){Thread.currentThread().interrupt();throw new Refused("CONFLICT: interrupted legacy model read");}
        finally{if(held)LOCK.writeLock().unlock();}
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
        return systemMarkerPresent() || markerPresent(
                Path.of(property(context, "kura.home", "/opt/eclipse/kura"), "framework", OWNER_MARKER));
    }

    private static boolean systemMarkerPresent() {
        try {
            return SystemOwnerMarker.FIREWALL.present();
        } catch (IOException e) {
            throw new IllegalStateException("FIREWALL_OWNERSHIP_UNREADABLE: preserve the installation", e);
        }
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
            throw new Refused("FIREWALL_OWNED_BY_AGENT: legacy firewall writes are disabled");
        }
    }

    private static String property(BundleContext context, String name, String fallback) {
        String value = context == null ? null : context.getProperty(name);
        return value == null ? System.getProperty(name, fallback) : value;
    }
}
