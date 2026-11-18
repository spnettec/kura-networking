/*
 * Copyright (c) 2026 YOFC IOT and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class InstalledFirewallRulesTest {

    @TempDir
    Path temp;

    @Test
    void unmanagedInstallKeepsTheLegacyFile() throws IOException {
        Path state = this.temp.resolve("state");
        Path legacy = Files.writeString(this.temp.resolve("iptables"), "existing rules");

        assertEquals(legacy, InstalledFirewallRules.select(state, legacy));
        assertEquals("existing rules", Files.readString(legacy));
    }

    @Test
    void malformedPackageStateDoesNotFallBackToTheLegacyFile() throws IOException {
        Path state = Files.createSymbolicLink(this.temp.resolve("state"), this.temp);
        Path legacy = Files.writeString(this.temp.resolve("iptables"), "existing rules");

        assertThrows(IOException.class, () -> InstalledFirewallRules.select(state, legacy));
        assertEquals("existing rules", Files.readString(legacy));
    }

    @Test
    void legacySymlinkIsRejectedBeforeItCanBeParsed() throws IOException {
        Path state = this.temp.resolve("state");
        Path other = Files.createFile(this.temp.resolve("other"));
        Path legacy = Files.createSymbolicLink(this.temp.resolve("iptables"), other);

        assertThrows(IOException.class, () -> InstalledFirewallRules.select(state, legacy));
    }
}
