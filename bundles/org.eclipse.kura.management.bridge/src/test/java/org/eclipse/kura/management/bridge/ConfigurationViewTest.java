package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.JsonObject;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Vector;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.Password;
import org.eclipse.kura.configuration.metatype.AD;
import org.eclipse.kura.configuration.metatype.OCD;
import org.eclipse.kura.configuration.metatype.Scalar;
import org.junit.jupiter.api.Test;

class ConfigurationViewTest {
    @Test void framedProjectionPreservesUnsetValuesAndOmitsSecretValues() throws Exception {
        var component = component(Map.of("password", new Password("not-exported".toCharArray())),
                attribute("missing", Scalar.STRING), attribute("password", Scalar.PASSWORD));
        JsonObject frame = new JsonObject();
        frame.addProperty("version", 1); frame.addProperty("kind", "response");
        frame.addProperty("requestId", "wire"); frame.addProperty("method", "kura.configuration.get");
        frame.add("result", ConfigurationView.read(component, "en"));
        var bytes = new java.io.ByteArrayOutputStream();
        FrameCodec.write(java.nio.channels.Channels.newChannel(bytes), frame);
        var decoded = FrameCodec.read(java.nio.channels.Channels.newChannel(
                new java.io.ByteArrayInputStream(bytes.toByteArray()))).getAsJsonObject("result");
        assertTrue(field(decoded, "missing").get("value").isJsonNull());
        assertFalse(field(decoded, "missing").get("present").getAsBoolean());
        assertFalse(field(decoded, "password").has("value"));
        assertFalse(new String(bytes.toByteArray(), java.nio.charset.StandardCharsets.UTF_8).contains("not-exported"));
    }
    private AD attribute(String id, Scalar type) {
        AD attribute = mock(AD.class);
        when(attribute.getId()).thenReturn(id);
        when(attribute.getType()).thenReturn(type);
        when(attribute.getName()).thenReturn(id);
        when(attribute.getDefault()).thenReturn("must-never-export-default");
        return attribute;
    }
    private ComponentConfiguration component(Map<String, Object> values, AD... attributes) {
        ComponentConfiguration component = mock(ComponentConfiguration.class);
        OCD definition = mock(OCD.class);
        when(definition.getAD()).thenReturn(List.of(attributes));
        when(component.getPid()).thenReturn("test.pid");
        when(component.getDefinition()).thenReturn(definition);
        when(component.getConfigurationProperties()).thenReturn(values);
        return component;
    }
    private JsonObject field(JsonObject result, String key) {
        return result.getAsJsonArray("properties").asList().stream().map(value -> value.getAsJsonObject())
                .filter(value -> value.get("id").getAsString().equals(key)).findFirst().orElseThrow();
    }
    @Test void keepsJavaTypesAndLongPrecisionWithoutCallingUnknownObjects() throws Exception {
        Object object = new Object() { @Override public String toString() { throw new AssertionError("unsafe serialization"); } };
        ComponentConfiguration component = component(Map.of("long", Long.MAX_VALUE, "ints", new int[] { 1, 2 },
                "enabled", true, "unknown", object), attribute("long", Scalar.LONG), attribute("ints", Scalar.INTEGER),
                attribute("enabled", Scalar.BOOLEAN));
        JsonObject result = ConfigurationView.read(component, "en");
        assertEquals("9223372036854775807", field(result, "long").get("value").getAsString());
        assertTrue(field(result, "long").get("value").getAsJsonPrimitive().isString());
        assertEquals("2", field(result, "ints").getAsJsonArray("value").get(1).getAsString());
        assertTrue(field(result, "enabled").get("value").getAsBoolean());
        assertTrue(field(result, "unknown").get("redacted").getAsBoolean());
        assertFalse(field(result, "unknown").has("value"));
    }
    @Test void redactsPasswordMetadataValuesNamesAndVectorsWithoutDefaults() throws Exception {
        Vector<Object> vector = new Vector<>(); vector.add(new Password("vector-secret".toCharArray()));
        ComponentConfiguration component = component(Map.of("meta", "meta-secret", "typed", new Password("typed-secret".toCharArray()),
                "chars", "char-secret".toCharArray(), "api.key", "key-secret", "vector", vector),
                attribute("meta", Scalar.PASSWORD), attribute("typed", Scalar.STRING), attribute("chars", Scalar.CHAR),
                attribute("api.key", Scalar.STRING), attribute("vector", Scalar.STRING));
        JsonObject result = ConfigurationView.read(component, "en");
        for (String key : List.of("meta", "typed", "chars", "api.key", "vector")) {
            assertEquals("SECRET", field(result, key).get("redaction").getAsString());
            assertFalse(field(result, key).has("value"));
        }
        assertFalse(result.toString().contains("-secret"));
        assertFalse(result.toString().contains("must-never-export-default"));
    }
    @Test void localizesMetadataAndDistinguishesAbsentFromEmpty() throws Exception {
        ComponentConfiguration component = component(Map.of("empty", ""), attribute("empty", Scalar.STRING), attribute("missing", Scalar.STRING));
        OCD localized = mock(OCD.class);
        when(localized.getName()).thenReturn("本机组件");
        var attributes = component.getDefinition().getAD();
        when(localized.getAD()).thenReturn(attributes);
        when(component.getLocalizedDefinition("zh")).thenReturn(localized);
        JsonObject result = ConfigurationView.read(component, "zh");
        assertEquals("本机组件", result.get("name").getAsString());
        assertTrue(field(result, "empty").get("present").getAsBoolean());
        assertEquals("", field(result, "empty").get("value").getAsString());
        assertFalse(field(result, "missing").get("present").getAsBoolean());
        assertTrue(field(result, "missing").get("value").isJsonNull());
    }
    @Test void rejectsBoundedOversizeAndHidesUnsupportedNumericValues() throws Exception {
        var error = assertThrows(ConfigurationView.Rejected.class, () -> ConfigurationView.read(
                component(Map.of("text", "x".repeat(16385)), attribute("text", Scalar.STRING)), "en"));
        assertEquals("RESOURCE_EXHAUSTED", error.code);
        assertThrows(ConfigurationView.Rejected.class, () -> ConfigurationView.read(
                component(Map.of("array", new int[257]), attribute("array", Scalar.INTEGER)), "en"));
        JsonObject result = ConfigurationView.read(component(Map.of("double", Double.NaN), attribute("double", Scalar.DOUBLE)), "en");
        assertFalse(field(result, "double").has("value"));
    }
    @Test void bridgeValidatesTargetLocaleAndNeverMutatesConfiguration() throws Exception {
        ConfigurationService service = mock(ConfigurationService.class);
        when(service.getConfigurableComponentPids()).thenReturn(Set.of("test.pid"));
        var configuration = component(Map.of("enabled", true), attribute("enabled", Scalar.BOOLEAN));
        when(service.getComponentConfiguration("test.pid")).thenReturn(configuration);
        ManagementBridge bridge = new ManagementBridge(); bridge.setConfigurationService(service);
        JsonObject request = new JsonObject(); request.addProperty("version", 1); request.addProperty("kind", "request");
        request.addProperty("requestId", "read-config"); request.addProperty("method", "kura.configuration.get");
        JsonObject params = new JsonObject(); params.addProperty("pid", "test.pid"); params.addProperty("locale", "zh"); request.add("params", params);
        assertEquals("test.pid", bridge.handle(request).getAsJsonObject("result").get("pid").getAsString());
        params.addProperty("superuser", true);
        assertEquals("INVALID_ARGUMENT", bridge.handle(request).get("error").getAsString());
        params.remove("superuser"); params.addProperty("locale", "../x");
        assertEquals("INVALID_ARGUMENT", bridge.handle(request).get("error").getAsString());
        params.addProperty("locale", "en"); params.addProperty("pid", "unknown");
        assertEquals("NOT_FOUND", bridge.handle(request).get("error").getAsString());
        verify(service, never()).updateConfiguration(anyString(), anyMap());
        verify(service, never()).snapshot(); verify(service, never()).rollback(anyLong());
    }
}
