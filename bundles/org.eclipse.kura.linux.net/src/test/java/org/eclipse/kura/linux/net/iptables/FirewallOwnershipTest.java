/* Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;
import static org.mockito.ArgumentMatchers.any;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandStatus;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IPAddress;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;

@ResourceLock("system-properties")
class FirewallOwnershipTest {
    @TempDir
    Path home;
    private String oldHome;
    private String oldProvider;

    @BeforeEach
    void isolate() {
        this.oldHome = System.getProperty("kura.home");
        this.oldProvider = System.getProperty(FirewallOwnership.PROVIDER_PROPERTY);
        System.setProperty("kura.home", this.home.toString());
        System.clearProperty(FirewallOwnership.PROVIDER_PROPERTY);
    }

    @AfterEach
    void restore() {
        restoreProperty("kura.home", this.oldHome);
        restoreProperty(FirewallOwnership.PROVIDER_PROPERTY, this.oldProvider);
    }

    private static void restoreProperty(String name, String value) {
        if (value == null) {
            System.clearProperty(name);
        } else {
            System.setProperty(name, value);
        }
    }

    @Test
    void explicitOrRetainedOwnerNeverDependsOnAgentAvailability() throws Exception {
        assertFalse(FirewallOwnership.isAgentOwned());
        FirewallOwnership.requireLegacyWriter();
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        assertTrue(FirewallOwnership.isAgentOwned());
        assertThrows(IllegalStateException.class, FirewallOwnership::requireLegacyWriter);
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "legacy");
        Path marker = Files.createDirectories(this.home.resolve("framework"))
                .resolve(FirewallOwnership.OWNER_MARKER);
        Files.createSymbolicLink(marker, this.home.resolve("agent-is-absent"));
        assertTrue(FirewallOwnership.isAgentOwned());
        assertThrows(IllegalStateException.class, FirewallOwnership::requireLegacyWriter);
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "unknown");
        assertThrows(IllegalStateException.class, FirewallOwnership::isAgentOwned);
    }

    @Test
    void unreadableOwnershipMetadataCannotFallBackToLegacy() throws Exception {
        Path parent = this.home.resolve("not-a-directory");
        Files.writeString(parent, "retain this installation error");
        assertThrows(IllegalStateException.class,
                () -> FirewallOwnership.markerPresent(parent.resolve(FirewallOwnership.OWNER_MARKER)));
        assertFalse(FirewallOwnership.markerPresent(this.home.resolve("absent-owner")));
        assertEquals("retain this installation error", Files.readString(parent));
    }

    @Test
    void everyIptablesWriteIsRejectedBeforeCommandOrBackupMutation() throws Exception {
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        CommandExecutorService executor = mock(CommandExecutorService.class);
        Path saved = this.home.resolve("saved");
        Files.writeString(saved, "retained original rules\n");
        IptablesConfig config = new IptablesConfig(executor) {
            @Override
            public String getFirewallConfigFileName() { return saved.toString(); }
            @Override
            public String getFirewallConfigTmpFileName() { return home.resolve("temporary").toString(); }
        };
        for (Executable operation : List.<Executable>of(config::clearAllChains, config::applyBlockPolicy,
                config::clearAllKuraChains, config::saveKuraChains, config::save, config::applyRules,
                () -> config.save(saved.toString()), () -> config.restore(saved.toString()))) {
            assertThrows(IllegalStateException.class, operation);
            assertEquals("retained original rules\n", Files.readString(saved));
            assertFalse(Files.exists(this.home.resolve("temporary")));
        }
        verifyNoInteractions(executor);
    }

    @Test
    void legacySingletonConstructorsCannotSeedOrRestoreEitherAddressFamily() throws Exception {
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        CommandExecutorService executor = mock(CommandExecutorService.class);
        for (Class<? extends AbstractLinuxFirewall> type : List.of(LinuxFirewall.class, LinuxFirewallIPv6.class)) {
            var constructor = type.getDeclaredConstructor(CommandExecutorService.class);
            constructor.setAccessible(true);
            AbstractLinuxFirewall firewall = constructor.newInstance(executor);
            assertThrows(IllegalStateException.class, firewall::initialize);
            assertThrows(IllegalStateException.class, firewall::enable);
            assertThrows(IllegalStateException.class, firewall::disable);
        }
        verifyNoInteractions(executor);
    }

    @Test
    void rejectedLegacyRequestsCannotPoisonInMemoryRulesOrForwardingState() {
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        IptablesConfig configMock = mock(IptablesConfig.class);
        AbstractLinuxFirewall firewall = new AbstractLinuxFirewall() {
            { this.iptables = configMock; }
            @Override
            protected IPAddress getDefaultAddress() throws java.net.UnknownHostException {
                return IP4Address.getDefaultAddress();
            }
            @Override
            protected String getIpForwardFileName() { return home.resolve("forwarding").toString(); }
        };
        for (Executable operation : List.<Executable>of(firewall::deleteAllLocalRules,
                firewall::deleteAllPortForwardRules, firewall::deleteAllNatRules, firewall::deleteAllAutoNatRules,
                () -> firewall.replaceAllNatRules(Set.of()), firewall::allowIcmp, firewall::disableIcmp,
                () -> firewall.setAdditionalRules(Set.of("must not enter cache"), Set.of(), Set.of()))) {
            assertThrows(IllegalStateException.class, operation);
        }
        assertTrue(firewall.additionalFilterRules.isEmpty());
        assertFalse(firewall.allowIcmp);
        assertFalse(Files.exists(this.home.resolve("forwarding")));
        verifyNoInteractions(configMock);
    }

    @Test
    void providerSelectionSuppressesWritesButCannotAttestADurableFirewallFence() throws Exception {
        System.setProperty(FirewallOwnership.PROVIDER_PROPERTY, "agent");
        assertThrows(FirewallOwnership.Refused.class, FirewallOwnership::enterLegacy);
        assertThrows(FirewallOwnership.Refused.class, FirewallOwnership::requireAgentQuiescent);
        Path marker = Files.createDirectories(this.home.resolve("framework")).resolve(FirewallOwnership.OWNER_MARKER);
        Files.createSymbolicLink(marker, this.home.resolve("absent-agent"));
        FirewallOwnership.requireAgentQuiescent();
        assertTrue(Files.isSymbolicLink(marker));
    }

    @Test
    void quiescenceWaitsForAnActualCommandAndRefusesEveryNewLegacyDispatch() throws Exception {
        CommandExecutorService executor = mock(CommandExecutorService.class);
        CommandStatus status = mock(CommandStatus.class, org.mockito.Answers.RETURNS_DEEP_STUBS);
        when(status.getExitStatus().isSuccessful()).thenReturn(true);
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        when(executor.execute(any(Command.class))).thenAnswer(invocation -> {
            entered.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));
            return status;
        });
        IptablesConfig config = new IptablesConfig(executor);
        var worker = Executors.newSingleThreadExecutor();
        try {
            var pending = worker.submit(() -> config.save(this.home.resolve("private-save-target").toString()));
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            Path marker = Files.createDirectories(this.home.resolve("framework")).resolve(FirewallOwnership.OWNER_MARKER);
            Files.writeString(marker, "retained test fence");
            assertThrows(FirewallOwnership.Refused.class, FirewallOwnership::requireAgentQuiescent);
            assertThrows(FirewallOwnership.Refused.class, config::save);
            release.countDown();
            pending.get(2, TimeUnit.SECONDS);
            FirewallOwnership.requireAgentQuiescent();
            assertEquals("retained test fence", Files.readString(marker));
            verify(executor, times(1)).execute(any(Command.class));
            assertFalse(Files.exists(this.home.resolve("private-save-target")));
        } finally {
            release.countDown();worker.shutdownNow();assertTrue(worker.awaitTermination(2, TimeUnit.SECONDS));
        }
    }
}
