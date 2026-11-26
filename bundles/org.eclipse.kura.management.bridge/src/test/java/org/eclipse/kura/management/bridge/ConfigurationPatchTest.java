/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Vector;
import java.util.concurrent.atomic.AtomicReference;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.configuration.ConfigurationRevisionService.Read;
import org.eclipse.kura.configuration.ConfigurationRevisionService.Reason;
import org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.Password;
import org.eclipse.kura.configuration.metatype.AD;
import org.eclipse.kura.configuration.metatype.OCD;
import org.eclipse.kura.configuration.metatype.Scalar;
import org.junit.jupiter.api.Test;

class ConfigurationPatchTest {
    @Test void legacyOneCardinalityRetainsScalarAndExistingPrimitiveArrayShape() throws Exception {
        AD legacy = mock(AD.class, CALLS_REAL_METHODS);
        when(legacy.getId()).thenReturn("field"); when(legacy.getType()).thenReturn(Scalar.INTEGER);
        when(legacy.getCardinality()).thenReturn(1);
        var service = service(legacy);
        var component = service.readRevision(PID).configuration();
        when(component.getConfigurationProperties()).thenReturn(Map.of("field", 7));
        ConfigurationPatch.apply(service, params("{\"field\":\"8\"}"), null);
        verify(service).updateRevision(eq(PID), eq(REVISION), argThat(p -> p.get("field").equals(8)));
        assertThrows(Rejected.class, () -> ConfigurationPatch.apply(service, params("{\"field\":[\"8\"]}"), null));
        when(component.getConfigurationProperties()).thenReturn(Map.of("field", new int[] {7}));
        ConfigurationPatch.apply(service, params("{\"field\":[\"9\"]}"), null);
        verify(service).updateRevision(eq(PID), eq(REVISION), argThat(p -> p.get("field") instanceof int[] values && values.length == 1 && values[0] == 9));
        assertThrows(Rejected.class, () -> ConfigurationPatch.apply(service, params("{\"field\":\"9\"}"), null));
    }
    private static final String REVISION = "a".repeat(64);
    private static final String PID = "fixture.patch";

    private AD attribute(String id, Scalar type, int cardinality) {
        AD value = mock(AD.class); when(value.getId()).thenReturn(id); when(value.getType()).thenReturn(type);
        when(value.getCardinality()).thenReturn(cardinality); return value;
    }

    private ConfigurationRevisionService service(AD... attributes) throws Exception {
        var service = mock(ConfigurationRevisionService.class);
        var component = mock(ComponentConfiguration.class); var definition = mock(OCD.class);
        when(component.getPid()).thenReturn(PID); when(component.getConfigurationProperties()).thenReturn(Map.of());
        when(component.getDefinition()).thenReturn(definition); when(definition.getAD()).thenReturn(List.of(attributes));
        when(service.readRevision(PID)).thenReturn(new Read(component, REVISION)); return service;
    }

    private JsonObject params(String values) {
        JsonObject params = new JsonObject(); params.addProperty("pid", PID); params.addProperty("expectedRevision", REVISION);
        params.addProperty("expiresAtUnixMs", System.currentTimeMillis() + 30000);
        params.add("properties", JsonParser.parseString(values)); return params;
    }

    private JsonObject frame(JsonObject params) {
        JsonObject request = new JsonObject(); request.addProperty("version", 1); request.addProperty("kind", "request");
        request.addProperty("requestId", "typed-write"); request.addProperty("method", "kura.configuration.update");
        request.add("params", params); return request;
    }

    private ManagementBridge bridge(ConfigurationRevisionService revision) {
        var bridge = new ManagementBridge(java.time.Duration.ofSeconds(25), java.util.Set.of(PID));
        bridge.setConfigurationService(mock(ConfigurationService.class));
        bridge.setConfigurationRevisionService(revision); return bridge;
    }

    @Test void remoteWriteRequiresExplicitPidPolicyAndUnsupportedConstraintsNeverReachWriter() throws Exception {
        var attribute = attribute("count", Scalar.INTEGER, 0);
        var service = service(attribute);
        var disabled = new ManagementBridge(java.time.Duration.ofSeconds(25), java.util.Set.of());
        disabled.setConfigurationService(mock(ConfigurationService.class)); disabled.setConfigurationRevisionService(service);
        assertEquals("FORBIDDEN", disabled.handle(frame(params("{\"count\":\"1\"}"))).get("error").getAsString());
        when(attribute.getMin()).thenReturn("not-a-number");
        assertEquals("UNSUPPORTED", bridge(service).handle(frame(params("{\"count\":\"1\"}"))).get("error").getAsString());
        when(attribute.getMin()).thenReturn("2");
        assertEquals("INVALID_ARGUMENT", bridge(service).handle(frame(params("{\"count\":\"1\"}"))).get("error").getAsString());
        verify(service, never()).updateRevision(anyString(), anyString(), anyMap());
        assertEquals("fixture.patch", bridge(service).handle(frame(params("{\"count\":\"2\"}")))
                .getAsJsonObject("result").get("pid").getAsString());
        verify(service).updateRevision(eq(PID), eq(REVISION), anyMap());
    }

    @Test void requiredEmptySetsAreRejectedBeforeWriter() throws Exception {
        var attribute = attribute("text", Scalar.STRING, 0); when(attribute.isRequired()).thenReturn(true);
        var service = service(attribute);
        assertEquals("INVALID_ARGUMENT", bridge(service).handle(frame(params("{\"text\":\"\"}"))).get("error").getAsString());
        verify(service, never()).updateRevision(anyString(), anyString(), anyMap());
    }

    @Test void longPrecisionPasswordsAndBothContainersReachTypedCoreWithoutBeingEchoed() throws Exception {
        var service = service(attribute("long", Scalar.LONG, 0), attribute("password", Scalar.PASSWORD, 0),
                attribute("enabled", Scalar.BOOLEAN, 0), attribute("array", Scalar.INTEGER, 2),
                attribute("vector", Scalar.STRING, Integer.MIN_VALUE));
        AtomicReference<Map<String, Object>> actual = new AtomicReference<>();
        doAnswer(i -> { actual.set(new HashMap<>(i.getArgument(2))); return null; })
                .when(service).updateRevision(eq(PID), eq(REVISION), anyMap());
        JsonObject result = bridge(service).handle(frame(params("""
                {"long":"9223372036854775807","password":"explicit-new-secret","enabled":true,
                 "array":["1","2"],"vector":["a","b"]}
                """))).getAsJsonObject("result");
        assertTrue(result.get("submitted").getAsBoolean()); assertEquals(PID, result.get("pid").getAsString());
        assertFalse(result.toString().contains("explicit-new-secret")); assertFalse(result.has("properties"));
        assertEquals(Long.MAX_VALUE, actual.get().get("long")); assertEquals(true, actual.get().get("enabled"));
        assertArrayEquals(new Integer[] { 1, 2 }, (Integer[]) actual.get().get("array"));
        assertEquals(new Vector<>(List.of("a", "b")), actual.get().get("vector"));
        assertArrayEquals("explicit-new-secret".toCharArray(), ((Password) actual.get().get("password")).getPassword());
        verify(service).updateRevision(eq(PID), eq(REVISION), anyMap());
    }

    @Test void rejectsNullNumericJsonAmbiguousBooleansOverflowNaNAndUnknownKeysBeforeWriting() throws Exception {
        var service = service(attribute("count", Scalar.LONG, 0), attribute("enabled", Scalar.BOOLEAN, 0),
                attribute("decimal", Scalar.DOUBLE, 0), attribute("array", Scalar.INTEGER, 1));
        var bridge = bridge(service);
        for (String patch : List.of("{\"count\":9223372036854775807}", "{\"count\":\"9223372036854775808\"}",
                "{\"count\":null}", "{\"enabled\":\"true\"}", "{\"decimal\":\"NaN\"}",
                "{\"decimal\":\"1e9999\"}", "{\"array\":[\"1\",\"2\"]}", "{\"service.pid\":\"changed\"}", "{}")) {
            assertEquals("INVALID_ARGUMENT", bridge.handle(frame(params(patch))).get("error").getAsString(), patch);
        }
        JsonObject extra = params("{\"count\":\"1\"}"); extra.addProperty("execute", "forbidden");
        assertEquals("INVALID_ARGUMENT", bridge.handle(frame(extra)).get("error").getAsString());
        verify(service, never()).updateRevision(anyString(), anyString(), anyMap());
    }

    @Test void onlineUpdatesKeepPrimitiveArrayShapeAndOrderedCollections() throws Exception {
        var service = service(attribute("array", Scalar.INTEGER, 4), attribute("list", Scalar.STRING, -4));
        when(service.readRevision(PID).configuration().getConfigurationProperties())
                .thenReturn(Map.of("array", new int[] {9}, "list", new java.util.ArrayList<>(List.of("old"))));
        AtomicReference<Map<String, Object>> actual = new AtomicReference<>();
        doAnswer(i -> { actual.set(i.getArgument(2)); return null; })
                .when(service).updateRevision(eq(PID), eq(REVISION), anyMap());
        var reply = bridge(service).handle(frame(params("{\"array\":[\"1\",\"2\"],\"list\":[\"\",\" spaced \"]}")));
        assertTrue(reply.has("result"), reply.toString());
        assertArrayEquals(new int[] {1,2}, (int[]) actual.get().get("array"));
          assertInstanceOf(java.util.ArrayList.class, actual.get().get("list"),
                  "a remote list edit must not rewrite the next Core snapshot as VECTOR");
        assertEquals(List.of("", " spaced "), new java.util.ArrayList<>((java.util.Collection<?>)actual.get().get("list")));
    }

    @Test void oneElementAndLargerCollectionsKeepListOrVectorSnapshotShape() throws Exception {
        for (int cardinality : new int[] {-1, -4}) {
            for (boolean vector : new boolean[] {false, true}) {
                var service = service(attribute("field", Scalar.STRING, cardinality));
                java.util.List<String> current = vector ? new Vector<>(List.of("old"))
                        : new java.util.ArrayList<>(List.of("old"));
                when(service.readRevision(PID).configuration().getConfigurationProperties())
                        .thenReturn(Map.of("field", current));
                AtomicReference<Map<String, Object>> actual = new AtomicReference<>();
                doAnswer(i -> { actual.set(i.getArgument(2)); return null; })
                        .when(service).updateRevision(eq(PID), eq(REVISION), anyMap());
                ConfigurationPatch.apply(service, params("{\"field\":[\" spaced \"]}"), null);
                Object changed = actual.get().get("field");
                assertEquals(vector, changed instanceof Vector<?>);
                assertEquals(List.of(" spaced "), changed);
                ConfigurationPatch.apply(service, params("{\"field\":[]}"), null);
                assertEquals(vector, actual.get().get("field") instanceof Vector<?>);
                assertTrue(((java.util.Collection<?>) actual.get().get("field")).isEmpty());
            }
        }
    }

    @Test void expiredAndStaleRequestsCannotBeginAWrite() throws Exception {
        var service = service(attribute("name", Scalar.STRING, 0)); var bridge = bridge(service);
        var expired = params("{\"name\":\"no-write\"}"); expired.addProperty("expiresAtUnixMs", 1);
        assertEquals("TIMEOUT", bridge.handle(frame(expired)).get("error").getAsString());
        verify(service, never()).readRevision(anyString());
        var stale = params("{\"name\":\"no-write\"}"); stale.addProperty("expectedRevision", "b".repeat(64));
        assertEquals("CONFLICT", bridge.handle(frame(stale)).get("error").getAsString());
        verify(service, never()).updateRevision(anyString(), anyString(), anyMap());
    }

    @Test void deadlineIsRecheckedAfterMetadataReadAndCoreMayRejectALaterRace() throws Exception {
        var service = service(attribute("name", Scalar.STRING, 0)); var read = service.readRevision(PID);
        when(service.readRevision(PID)).thenAnswer(i -> { Thread.sleep(150); return read; });
        JsonObject shortDeadline = params("{\"name\":\"no-write\"}");
        shortDeadline.addProperty("expiresAtUnixMs", System.currentTimeMillis() + 75);
        assertEquals("TIMEOUT", bridge(service).handle(frame(shortDeadline)).get("error").getAsString());
        verify(service, never()).updateRevision(anyString(), anyString(), anyMap());
        when(service.readRevision(PID)).thenReturn(read);
        doThrow(new Rejected(Reason.CONFLICT)).when(service).updateRevision(anyString(), anyString(), anyMap());
        assertEquals("CONFLICT", bridge(service).handle(frame(params("{\"name\":\"race\"}"))).get("error").getAsString());
    }

    @Test void unexpectedWriteFailureIsUnknownAndCannotLeakExceptionOrInput() throws Exception {
        var service = service(attribute("password", Scalar.PASSWORD, 0));
        doThrow(new IllegalStateException("private-provider-detail")).when(service)
                .updateRevision(anyString(), anyString(), anyMap());
        JsonObject reply = bridge(service).handle(frame(params("{\"password\":\"new-secret\"}")));
        assertEquals("OUTCOME_UNKNOWN", reply.get("error").getAsString());
        assertFalse(reply.has("params")); assertFalse(reply.has("result"));
        assertFalse(reply.toString().contains("private-provider-detail")); assertFalse(reply.toString().contains("new-secret"));
    }

    @Test void getReportsOpaqueRevisionAndKeepsReadAccessWithoutARevisionService() throws Exception {
        var revisions = service(attribute("name", Scalar.STRING, 0)); var read = revisions.readRevision(PID);
        var service = mock(ConfigurationService.class); when(service.getConfigurableComponentPids()).thenReturn(Set.of(PID));
        when(service.getComponentConfiguration(PID)).thenReturn(read.configuration());
        var bridge = bridge(revisions); bridge.setConfigurationService(service);
        JsonObject request = frame(new JsonObject()); request.addProperty("method", "kura.configuration.get");
        request.getAsJsonObject("params").addProperty("pid", PID);
        JsonObject view = bridge.handle(request).getAsJsonObject("result");
        assertEquals(REVISION, view.get("revision").getAsString()); assertTrue(view.get("writable").getAsBoolean());
        bridge.unsetConfigurationRevisionService(revisions);
        view = bridge.handle(request).getAsJsonObject("result");
        assertFalse(view.get("writable").getAsBoolean()); assertFalse(view.has("revision"));
        assertEquals("UNSUPPORTED", bridge.handle(frame(params("{\"name\":\"no-write\"}"))).get("error").getAsString());
    }
}
