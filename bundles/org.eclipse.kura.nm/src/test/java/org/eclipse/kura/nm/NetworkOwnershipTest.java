package org.eclipse.kura.nm;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;

@ResourceLock("SYSTEM_PROPERTIES")
class NetworkOwnershipTest {
    @TempDir Path home;
    private String previous;
    @BeforeEach void route(){this.previous=System.getProperty("kura.home");System.setProperty("kura.home",this.home.toString());}
    @AfterEach void restore(){if(this.previous==null)System.clearProperty("kura.home");else System.setProperty("kura.home",this.previous);}
    private Path marker() throws Exception {Files.createDirectories(this.home.resolve("framework"));return this.home.resolve("framework/network-owner-agent");}
    @Test void absenceRetainsLegacyAndCannotClaimAnAgentFence() {
        assertFalse(NetworkOwnership.isAgentOwned());try(var lease=NetworkOwnership.enterLegacy()){assertNotNull(lease);}
        assertThrows(NetworkOwnership.Refused.class,NetworkOwnership::requireAgentQuiescent);
    }
    @Test void durableOrDanglingMarkerInhibitsWritesWithoutAnAgentOrRegistration() throws Exception {
        Files.createSymbolicLink(marker(),Path.of("missing-owner-evidence"));assertTrue(NetworkOwnership.isAgentOwned());
        assertThrows(NetworkOwnership.Refused.class,NetworkOwnership::enterLegacy);
        assertDoesNotThrow(NetworkOwnership::requireAgentQuiescent);
    }
    @Test void quiescenceWaitsForTheActualLegacyScopeAndNewWritesStayFenced() throws Exception {
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        var worker=Executors.newSingleThreadExecutor();
        try {
            var work=worker.submit(()->{try(var lease=NetworkOwnership.enterLegacy()){entered.countDown();release.await();}catch(InterruptedException e){Thread.currentThread().interrupt();throw new IllegalStateException(e);}});
            assertTrue(entered.await(2,TimeUnit.SECONDS));Files.writeString(marker(),"explicit test ownership");
            assertThrows(NetworkOwnership.Refused.class,NetworkOwnership::requireAgentQuiescent);
            release.countDown();work.get(2,TimeUnit.SECONDS);
            assertDoesNotThrow(NetworkOwnership::requireAgentQuiescent);
            assertThrows(NetworkOwnership.Refused.class,NetworkOwnership::enterLegacy);
            assertTrue(Files.exists(marker()));
        } finally {release.countDown();worker.shutdownNow();assertTrue(worker.awaitTermination(2,TimeUnit.SECONDS));}
    }
    @Test void actualWriterObserverRequiresBothNetworkAndFirewallFences() throws Exception {
        Files.writeString(marker(),"explicit test network fence");
        var service=new org.eclipse.kura.nm.configuration.NMConfigurationServiceImpl();
        assertThrows(org.eclipse.kura.KuraException.class,service::requireAgentQuiescent);
        Files.writeString(this.home.resolve("framework/firewall-owner-agent"),"explicit test firewall fence");
        assertDoesNotThrow(service::requireAgentQuiescent);
        assertEquals("explicit test network fence",Files.readString(marker()));
    }
}
