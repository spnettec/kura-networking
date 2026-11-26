/*
 * Copyright (c) 2026 YOFC IOT and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.linux.net.iptables;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;

final class InstalledFirewallRules {

    private static final Path PACKAGE_STATE = Path.of("/var/lib/kura-legacy-firewall");
    private static final String SERVICE_USER = "kurad";

    private InstalledFirewallRules() {
    }

    static Path select(String legacyName) {
        Path legacy = Path.of(legacyName);
        try {
            return select(PACKAGE_STATE, legacy);
        } catch (IOException e) {
            throw new IllegalStateException("Could not verify the firewall rules location for " + legacy, e);
        }
    }

    static Path select(Path state, Path legacy) throws IOException {
        PosixFileAttributes root;
        try {
            root = Files.readAttributes(state, PosixFileAttributes.class, NOFOLLOW_LINKS);
        } catch (NoSuchFileException absent) {
            PreparedFirewallRules.hasRulesAt(legacy);
            return legacy;
        }
        if (!root.isDirectory() || !"root".equals(root.owner().getName()) || !"root".equals(root.group().getName())
                || !root.permissions().equals(PosixFilePermissions.fromString("rwxr-xr-x"))) {
            throw new IOException("Invalid firewall package state directory: " + state);
        }

        Path rules = state.resolve("rules");
        var privateDirectory = Files.readAttributes(rules, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!privateDirectory.isDirectory() || !SERVICE_USER.equals(privateDirectory.owner().getName())
                || !SERVICE_USER.equals(privateDirectory.group().getName())
                || !privateDirectory.permissions().equals(PosixFilePermissions.fromString("rwx------"))) {
            throw new IOException("Invalid firewall rules directory: " + rules);
        }

        Path managed = rules.resolve(legacy.getFileName());
        // Preserve the site's existing per-family location until there is a package-managed file.
        return PreparedFirewallRules.hasRulesAt(managed) || !PreparedFirewallRules.hasRulesAt(legacy) ? managed : legacy;
    }
}
