/*
 * Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PreparedFirewallRulesTest {

    @TempDir
    Path directory;

    @Test
    void retainsOriginalUntilPublishAndKeepsItsPermissions() throws IOException {
        var target = Files.writeString(this.directory.resolve("iptables"), "original\n");
        var permissions = PosixFilePermissions.fromString("rw-r-----");
        Files.setPosixFilePermissions(target, permissions);

        try (var rules = PreparedFirewallRules.stage(target, "candidate\n".getBytes(UTF_8))) {
            assertEquals("original\n", Files.readString(target));
            rules.publishIfChanged("original\n".getBytes(UTF_8), "candidate\n".getBytes(UTF_8));
        }

        assertEquals("candidate\n", Files.readString(target));
        assertEquals(permissions, Files.getPosixFilePermissions(target));
    }

    @Test
    void identicalCandidateKeepsTheOriginalFileIdentity() throws IOException {
        byte[] saved = "original\n".getBytes(UTF_8);
        var target = Files.write(this.directory.resolve("iptables"), saved);
        var before = Files.readAttributes(target, BasicFileAttributes.class);

        try (var rules = PreparedFirewallRules.stage(target, saved)) {
            rules.publishIfChanged(saved, saved.clone());
        }

        var after = Files.readAttributes(target, BasicFileAttributes.class);
        assertEquals(before.fileKey(), after.fileKey());
        assertEquals(before.lastModifiedTime(), after.lastModifiedTime());
    }

    @Test
    void identicalCandidateStillRejectsAReplacedTarget() throws IOException {
        byte[] saved = "original\n".getBytes(UTF_8);
        var target = Files.write(this.directory.resolve("iptables"), saved);
        try (var rules = PreparedFirewallRules.stage(target, saved)) {
            var replacement = Files.write(this.directory.resolve("replacement"), saved);
            Files.move(replacement, target, StandardCopyOption.REPLACE_EXISTING);
            assertThrows(IOException.class, () -> rules.publishIfChanged(saved, saved.clone()));
        }
    }

    @Test
    void preservesReplacementMadeAfterPreparation() throws IOException {
        var target = Files.writeString(this.directory.resolve("iptables"), "original\n");
        try (var rules = PreparedFirewallRules.stage(target, "candidate\n".getBytes(UTF_8))) {
            Files.writeString(target, "administrator changed the saved rules\n");
            assertThrows(IOException.class, rules::publish);
        }
        assertEquals("administrator changed the saved rules\n", Files.readString(target));
        try (var files = Files.list(this.directory)) {
            assertEquals(1, files.count());
        }
    }

    @Test
    void refusesSymlinkAndHardLinkTargets() throws IOException {
        var real = Files.writeString(this.directory.resolve("original"), "preserve\n");
        var symbolic = Files.createSymbolicLink(this.directory.resolve("iptables"), real);
        var hard = Files.createLink(this.directory.resolve("ip6tables"), real);

        assertThrows(IOException.class, () -> PreparedFirewallRules.stage(symbolic, new byte[0]));
        assertThrows(IOException.class, () -> PreparedFirewallRules.stage(hard, new byte[0]));
        assertEquals("preserve\n", Files.readString(real));
    }
}
