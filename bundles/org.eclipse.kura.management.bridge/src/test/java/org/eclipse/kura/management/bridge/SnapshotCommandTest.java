/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import com.google.gson.JsonObject;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.KuraPartialSuccessException;
import org.eclipse.kura.configuration.ConfigurationService;
import org.junit.jupiter.api.Test;

class SnapshotCommandTest {
    private JsonObject params(String... pairs) {
        JsonObject value = new JsonObject();
        value.addProperty("expiresAtUnixMs", System.currentTimeMillis() + 30_000);
        for (int i = 0; i < pairs.length; i += 2) { value.addProperty(pairs[i], pairs[i + 1]); }
        return value;
    }

    private JsonObject frame(String method, JsonObject params) {
        JsonObject request = new JsonObject();
        request.addProperty("version", 1);
        request.addProperty("kind", "request");
        request.addProperty("requestId", "snapshot");
        request.addProperty("method", method);
        request.add("params", params);
        return request;
    }

    private ManagementBridge bridge(ConfigurationService service, boolean enabled) {
        var bridge = new ManagementBridge(Duration.ofSeconds(25), Set.of(), enabled);
        bridge.setConfigurationService(service);
        return bridge;
    }

    @Test
    void snapshotWritesStayClosedUntilTheBridgeFlagIsExplicit() throws Exception {
        var service = mock(ConfigurationService.class);
        when(service.getSnapshots()).thenReturn(Set.of(4L));
        JsonObject denied = bridge(service, false).handle(frame("kura.snapshot.save", params("expectedLatestId", "4")));
        assertEquals("FORBIDDEN", denied.get("error").getAsString());
        verify(service, never()).snapshot();
        verify(service, never()).rollback(org.mockito.ArgumentMatchers.anyLong());
    }

    @Test
    void saveRequiresTheObservedLatestIdAndNeverClaimsANetworkRewind() throws Exception {
        var service = mock(ConfigurationService.class);
        when(service.getSnapshots()).thenReturn(Set.of(4L));
        var enabled = bridge(service, true);
        assertEquals("CONFLICT", enabled.handle(frame("kura.snapshot.save", params("expectedLatestId", "3")))
                .get("error").getAsString());
        verify(service, never()).snapshot();
        when(service.snapshot()).thenReturn(5L);
        JsonObject saved = enabled.handle(frame("kura.snapshot.save", params("expectedLatestId", "4")))
                .getAsJsonObject("result");
        assertTrue(saved.get("saved").getAsBoolean());
        assertEquals("5", saved.get("snapshotId").getAsString());
        assertEquals("4", saved.get("previousLatestId").getAsString());
        assertFalse(saved.get("networkRewound").getAsBoolean());
        verify(service).snapshot();
    }

    @Test
    void rollbackUsesTheExplicitIdAndRejectsCurrentOrMissingTargets() throws Exception {
        var service = mock(ConfigurationService.class);
        when(service.getSnapshots()).thenReturn(Set.of(2L, 4L));
        var enabled = bridge(service, true);
        assertEquals("INVALID_ARGUMENT", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "4", "expectedLatestId", "4"))).get("error").getAsString());
        assertEquals("INVALID_ARGUMENT", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "5", "expectedLatestId", "4"))).get("error").getAsString());
        assertEquals("NOT_FOUND", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "3", "expectedLatestId", "4"))).get("error").getAsString());
        assertEquals("CONFLICT", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "2", "expectedLatestId", "9"))).get("error").getAsString());
        verify(service, never()).rollback(org.mockito.ArgumentMatchers.anyLong());
        when(service.getSnapshots()).thenReturn(Set.of(0L, 2L, 4L));
        JsonObject initialRolled = enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "0", "expectedLatestId", "4"))).getAsJsonObject("result");
        assertTrue(initialRolled.get("rolledBack").getAsBoolean());
        assertEquals("0", initialRolled.get("snapshotId").getAsString());
        assertFalse(initialRolled.get("networkRewound").getAsBoolean());
        verify(service).rollback(0L);
        when(service.getSnapshots()).thenReturn(Set.of(2L, 4L));
        JsonObject rolled = enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "2", "expectedLatestId", "4"))).getAsJsonObject("result");
        assertTrue(rolled.get("rolledBack").getAsBoolean());
        assertEquals("2", rolled.get("snapshotId").getAsString());
        assertFalse(rolled.get("networkRewound").getAsBoolean());
        verify(service).rollback(2L);
        verify(service, never()).rollback();
    }

    @Test
    void partialOrOmittedExternalSnapshotsAreNotCleanSuccesses() throws Exception {
        var service = mock(ConfigurationService.class);
        when(service.getSnapshots()).thenReturn(Set.of(2L, 4L));
        var enabled = bridge(service, true);
        org.mockito.Mockito.doThrow(new KuraPartialSuccessException("Rollback", List.of(new IllegalStateException())))
                .when(service).rollback(2L);
        assertEquals("OUTCOME_UNKNOWN", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "2", "expectedLatestId", "4"))).get("error").getAsString());
        org.mockito.Mockito.doThrow(new KuraException(KuraErrorCode.CONFIGURATION_UPDATE,
                "net.interfaces: SNAPSHOT_OMITS_EXTERNAL_CONFIGURATION")).when(service).rollback(2L);
        assertEquals("UNSUPPORTED", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "2", "expectedLatestId", "4"))).get("error").getAsString());
        org.mockito.Mockito.doThrow(new KuraException(KuraErrorCode.CONFIGURATION_SNAPSHOT_NOT_FOUND, 2L))
                .when(service).rollback(2L);
        assertEquals("NOT_FOUND", enabled.handle(frame("kura.snapshot.rollback",
                params("snapshotId", "2", "expectedLatestId", "4"))).get("error").getAsString());
    }
}
