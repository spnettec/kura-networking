/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.configuration.ConfigurationService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConfigurationOutcomeTest {
    private static final String ID = "10000000-0000-4000-8000-000000000001";
    private static final String REVISION = "a".repeat(64);

    @Test
    void canonicalHashMatchesTheSharedVectorAndOmitsSecretsFromTheFile(@TempDir Path dir) throws Exception {
        JsonObject properties = new JsonObject();
        properties.addProperty("count", "9223372036854775807");
        properties.addProperty("enabled", false);
        assertEquals("b3d96d6934d94dfce358f529132126896914f22c7322da955882791986a768c0",
                ConfigurationOutcome.hash("fixture.pid", REVISION, properties));
        properties.addProperty("password", "explicit-outcome-secret");
        var store = new ConfigurationOutcome(dir);
        store.record(ID, "fixture.pid", REVISION, properties);
        String file = Files.readString(dir.resolve(ID + ".json"));
        assertFalse(file.contains("explicit-outcome-secret"));
        assertFalse(file.contains("properties"));
        JsonObject read = store.read(ID);
        assertEquals(ID, read.get("commandId").getAsString());
        assertEquals(true, read.get("submitted").getAsBoolean());
        assertEquals(64, read.get("journalSha256").getAsString().length());
        // File bytes alone cannot prove the secret-bearing request; the agent must
        // still match paramsSha256 and pid against the original encrypted plan.
        Files.writeString(dir.resolve(ID + ".json"), file.replace("fixture.pid", "other.pid"));
        assertEquals("other.pid", store.read(ID).get("pid").getAsString());
    }

    @Test
    void outcomeReadDoesNotConsultLiveConfiguration(@TempDir Path dir) throws Exception {
        var service = mock(ConfigurationService.class);
        var revisions = mock(ConfigurationRevisionService.class);
        var store = new ConfigurationOutcome(dir);
        var bridge = new ManagementBridge(java.time.Duration.ofSeconds(25), Set.of("fixture.pid"), false);
        bridge.setConfigurationService(service);
        bridge.setConfigurationRevisionService(revisions);
        bridge.setOutcomeStore(store);
        JsonObject request = new JsonObject();
        request.addProperty("version", 1);
        request.addProperty("kind", "request");
        request.addProperty("requestId", "outcome");
        request.addProperty("method", "kura.configuration.outcome");
        JsonObject params = new JsonObject();
        params.addProperty("commandId", ID);
        request.add("params", params);
        assertEquals("NOT_FOUND", bridge.handle(request).get("error").getAsString());
        verify(service, org.mockito.Mockito.never()).getSnapshots();
        verify(revisions, org.mockito.Mockito.never()).readRevision(org.mockito.ArgumentMatchers.anyString());
        JsonObject properties = JsonParser.parseString("{\"enabled\":true}").getAsJsonObject();
        store.record(ID, "fixture.pid", REVISION, properties);
        JsonObject found = bridge.handle(request).getAsJsonObject("result");
        assertEquals("fixture.pid", found.get("pid").getAsString());
        assertNull(found.get("properties"));
        assertEquals("NOT_FOUND", new ManagementBridge().handle(request).get("error").getAsString());
    }

    @Test
    void rejectedUpdateDoesNotCreateAnOutcome(@TempDir Path dir) throws Exception {
        var revisions = mock(ConfigurationRevisionService.class);
        when(revisions.readRevision("fixture.pid")).thenThrow(
                new org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected(
                        org.eclipse.kura.configuration.ConfigurationRevisionService.Reason.CONFLICT));
        var bridge = new ManagementBridge(java.time.Duration.ofSeconds(25), Set.of("fixture.pid"));
        bridge.setConfigurationService(mock(ConfigurationService.class));
        bridge.setConfigurationRevisionService(revisions);
        bridge.setOutcomeStore(new ConfigurationOutcome(dir));
        JsonObject params = new JsonObject();
        params.addProperty("pid", "fixture.pid");
        params.addProperty("expectedRevision", REVISION);
        params.addProperty("expiresAtUnixMs", System.currentTimeMillis() + 30_000);
        params.addProperty("commandId", ID);
        params.add("properties", JsonParser.parseString("{\"count\":\"1\"}"));
        JsonObject request = new JsonObject();
        request.addProperty("version", 1);
        request.addProperty("kind", "request");
        request.addProperty("requestId", "write");
        request.addProperty("method", "kura.configuration.update");
        request.add("params", params);
        assertEquals("CONFLICT", bridge.handle(request).get("error").getAsString());
        assertEquals(0, Files.list(dir).count());
    }

    @Test
    void trackedUpdateWithNoReceiptStoreIsRejectedBeforeCoreIsCalled() {
        var revisions = mock(ConfigurationRevisionService.class);
        JsonObject params = new JsonObject();
        params.addProperty("pid", "fixture.pid");
        params.addProperty("expectedRevision", REVISION);
        params.addProperty("expiresAtUnixMs", System.currentTimeMillis() + 30_000);
        params.addProperty("commandId", ID);
        params.add("properties", JsonParser.parseString("{\"count\":\"1\"}"));
        var denied = assertThrows(ConfigurationRevisionService.Rejected.class,
                () -> ConfigurationPatch.apply(revisions, params, null));
        assertEquals(ConfigurationRevisionService.Reason.UNSUPPORTED, denied.getReason());
        verifyNoInteractions(revisions);
    }

    @Test
    void originalReceiptIsCreateOnlyAndLookupRefusesAliases(@TempDir Path dir) throws Exception {
        var store = new ConfigurationOutcome(dir);
        var first = JsonParser.parseString("{\"enabled\":true}").getAsJsonObject();
        var changed = JsonParser.parseString("{\"enabled\":false}").getAsJsonObject();
        store.record(ID, "fixture.pid", REVISION, first);
        var original = store.read(ID);
        assertThrows(IOException.class, () -> store.record(ID, "fixture.pid", REVISION, changed));
        assertEquals(original, store.read(ID));
        Path file = dir.resolve(ID + ".json");
        Path other = Files.move(file, dir.resolve("elsewhere.json"));
        Files.createSymbolicLink(file, other);
        assertThrows(IOException.class, () -> store.read(ID));
    }
}
