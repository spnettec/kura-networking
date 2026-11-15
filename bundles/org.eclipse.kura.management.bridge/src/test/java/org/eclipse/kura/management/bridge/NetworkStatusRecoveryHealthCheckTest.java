package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.configuration.RecoveryVerificationService;
import org.eclipse.kura.net.status.NetworkInterfaceState;
import org.eclipse.kura.net.status.NetworkInterfaceStatus;
import org.eclipse.kura.net.status.NetworkInterfaceType;
import org.eclipse.kura.net.status.NetworkStatusService;
import org.junit.jupiter.api.Test;

class NetworkStatusRecoveryHealthCheckTest {
    private static final String PID = "org.eclipse.kura.net.admin.NetworkConfigurationService";
    private static final RecoveryVerificationService.Context CONTEXT =
            new RecoveryVerificationService.Context("handoff-12345678-1234-4123-8123-123456789abc", "a".repeat(64));

    private record Fixture(NetworkStatusRecoveryHealthCheck check, ConfigurationRevisionService core,
            NetworkStatusService status, ComponentConfiguration component) { }

    private Fixture fixture() throws Exception {
        var component = mock(ComponentConfiguration.class);
        when(component.getPid()).thenReturn(PID);
        when(component.getConfigurationProperties()).thenReturn(Map.of("net.interfaces", "eth2,eth3",
                "net.interface.eth2.type", "ETHERNET", "net.interface.eth2.config.ip4.status", "netIPv4StatusEnabledLAN",
                "net.interface.eth3.type", "ETHERNET", "net.interface.eth3.config.ip4.status", "netIPv4StatusEnabledWAN"));
        var core = mock(ConfigurationRevisionService.class);
        when(core.readRevision(PID)).thenReturn(new ConfigurationRevisionService.Read(component, "revision-before"));
        var status = mock(NetworkStatusService.class);
        when(status.getInterfaceIds()).thenReturn(List.of("lo", "eth2", "eth3"));
        for (String id : List.of("eth2", "eth3")) {
            var value = observed(id, NetworkInterfaceType.ETHERNET, NetworkInterfaceState.ACTIVATED);
            when(status.getNetworkStatus(id, false)).thenReturn(Optional.of(value));
        }
        var check = new NetworkStatusRecoveryHealthCheck();
        check.setConfigurationRevisionService(core); check.setNetworkStatusService(status);
        return new Fixture(check, core, status, component);
    }

    private NetworkInterfaceStatus observed(String id, NetworkInterfaceType type, NetworkInterfaceState state) {
        var status = mock(NetworkInterfaceStatus.class);
        when(status.getInterfaceId()).thenReturn(id); when(status.getType()).thenReturn(type); when(status.getState()).thenReturn(state);
        return status;
    }

    @Test void readsRealSourceContractAndBothBackendPassesWithoutScanWriteOrConnectivityClaim() throws Exception {
        var f = fixture();
        assertTrue(f.check.verify(CONTEXT));
        verify(f.core, times(2)).readRevision(PID);
        verify(f.status, times(2)).getInterfaceIds();
        for (String id : List.of("eth2", "eth3")) verify(f.status, times(2)).getNetworkStatus(id, false);
        verifyNoMoreInteractions(f.core, f.status);
        var failed = observed("eth2", NetworkInterfaceType.ETHERNET, NetworkInterfaceState.FAILED);
        when(f.status.getNetworkStatus("eth2", false)).thenReturn(Optional.of(failed));
        assertTrue(f.check.verify(CONTEXT), "failed devices remain observable for fault management; this is not connectivity certification");
    }

    @Test void missingBindingsAndNullContextCannotInventReadiness() throws Exception {
        var f = fixture();
        assertFalse(f.check.verify(null));
        f.check.unsetNetworkStatusService(f.status); assertFalse(f.check.verify(CONTEXT));
        f.check.setNetworkStatusService(f.status); f.check.unsetConfigurationRevisionService(f.core);
        assertFalse(f.check.verify(CONTEXT)); verifyNoInteractions(f.core, f.status);
    }

    @Test void missingAmbiguousAndEmptyConfiguredInterfacesAreRejected() throws Exception {
        for (List<String> ids : List.of(List.of("eth2"), List.of("eth2", "eth2", "eth3"))) {
            var f = fixture(); when(f.status.getInterfaceIds()).thenReturn(ids); assertFalse(f.check.verify(CONTEXT));
        }
        var f = fixture(); when(f.component.getConfigurationProperties()).thenReturn(Map.of("net.interfaces", ""));
        assertFalse(f.check.verify(CONTEXT)); verifyNoInteractions(f.status);
    }

    @Test void absentWrongIdentityWrongTypeAndUnknownStatusAreRejected() throws Exception {
        for (Optional<NetworkInterfaceStatus> value : List.of(Optional.<NetworkInterfaceStatus>empty(),
                Optional.of(observed("other0", NetworkInterfaceType.ETHERNET, NetworkInterfaceState.ACTIVATED)),
                Optional.of(observed("eth2", NetworkInterfaceType.WIFI, NetworkInterfaceState.ACTIVATED)),
                Optional.of(observed("eth2", NetworkInterfaceType.ETHERNET, NetworkInterfaceState.UNKNOWN)))) {
            var f = fixture(); when(f.status.getNetworkStatus("eth2", false)).thenReturn(value); assertFalse(f.check.verify(CONTEXT));
        }
    }

    @Test void inventoryStatusAndCoreRevisionDriftAreNotReady() throws Exception {
        var inventory = fixture(); when(inventory.status.getInterfaceIds()).thenReturn(List.of("lo", "eth2", "eth3"), List.of("eth2", "eth3"));
        assertFalse(inventory.check.verify(CONTEXT));
        var status = fixture();
        var active = observed("eth2", NetworkInterfaceType.ETHERNET, NetworkInterfaceState.ACTIVATED);
        var disconnected = observed("eth2", NetworkInterfaceType.ETHERNET, NetworkInterfaceState.DISCONNECTED);
        when(status.status.getNetworkStatus("eth2", false)).thenReturn(Optional.of(active), Optional.of(disconnected));
        assertFalse(status.check.verify(CONTEXT));
        var core = fixture(); when(core.core.readRevision(PID)).thenReturn(new ConfigurationRevisionService.Read(core.component, "revision-before"),
                new ConfigurationRevisionService.Read(core.component, "revision-after"));
        assertFalse(core.check.verify(CONTEXT));
    }

    @Test void replacementProviderAndBackendFailureCannotInheritAPreviousPass() throws Exception {
        var f = fixture(); when(f.status.getInterfaceIds()).thenAnswer(call -> {
            f.check.setNetworkStatusService(mock(NetworkStatusService.class)); return List.of("lo", "eth2", "eth3");
        });
        assertFalse(f.check.verify(CONTEXT));
        var unavailable = fixture(); when(unavailable.status.getNetworkStatus("eth2", false)).thenThrow(new IllegalStateException("backend unavailable"));
        assertFalse(unavailable.check.verify(CONTEXT));
    }

    @Test void reservedOwnerCannotFallBackToOrdinaryCmOrAnIncompleteConfirmedCohort() throws Exception {
        var f = fixture();
        when(f.core.readRevision(PID)).thenThrow(new ConfigurationRevisionService.Rejected(ConfigurationRevisionService.Reason.UNSUPPORTED));
        when(f.core.readExternalConfirmedConfigurations(anySet())).thenReturn(Map.of());
        assertFalse(f.check.verify(CONTEXT));
        verify(f.core).readExternalConfirmedConfigurations(Set.of(PID, NetworkRolesCommand.V4, NetworkRolesCommand.V6));
        verifyNoInteractions(f.status);
    }
}
