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
    @Test void effectiveShapeIsExplicitEvenWhenSecretOrAbsent() throws Exception {
        AD legacy = mock(AD.class, CALLS_REAL_METHODS);
        when(legacy.getId()).thenReturn("secret"); when(legacy.getType()).thenReturn(Scalar.PASSWORD);
        when(legacy.getCardinality()).thenReturn(-1);
        assertEquals("SCALAR", field(ConfigurationView.read(component(Map.of(), legacy), "en"), "secret").get("valueShape").getAsString());
        var secret = field(ConfigurationView.read(component(Map.of("secret", new Password("private")), legacy), "en"), "secret");
        assertEquals("SCALAR", secret.get("valueShape").getAsString()); assertFalse(secret.has("value"));
        assertEquals("COLLECTION", field(ConfigurationView.read(component(Map.of("secret", List.of(new Password("private"))), legacy), "en"), "secret").get("valueShape").getAsString());
        when(legacy.isScalarCardinality()).thenReturn(false);
        assertEquals("COLLECTION", field(ConfigurationView.read(component(Map.of(), legacy), "en"), "secret").get("valueShape").getAsString());
    }
    @Test void cmCollectionsProjectOrderedValuesAndMaskPasswordsWithoutMetatypeHints() throws Exception {
        AD items = attribute("items", Scalar.LONG); when(items.getCardinality()).thenReturn(-4);
        var result = ConfigurationView.read(component(Map.of("items", new java.util.ArrayList<>(List.of(Long.MAX_VALUE, 2L)),
                "opaque", new java.util.ArrayList<>(List.of(new Password("must-not-export")))), items), "en");
        assertEquals("9223372036854775807", field(result, "items").getAsJsonArray("value").get(0).getAsString());
        assertEquals("SECRET", field(result, "opaque").get("redaction").getAsString());
        assertFalse(result.toString().contains("must-not-export"));
    }

    @Test void localizationCannotHideBaseFieldsOrGrantAnUndeclaredContract() throws Exception {
        AD base = attribute("base", Scalar.LONG);
        when(base.getCardinality()).thenReturn(2);
        var component = component(Map.of("base", new Long[] { 7L }, "invented", "opaque"), base);
        OCD localized = mock(OCD.class);
        AD invented = attribute("invented", Scalar.STRING);
        when(localized.getAD()).thenReturn(List.of(invented));
        when(component.getLocalizedDefinition("zh")).thenReturn(localized);
        var result = ConfigurationView.read(component, "zh");
        assertEquals("LONG", field(result, "base").get("type").getAsString());
        assertEquals(2, field(result, "base").get("cardinality").getAsInt());
        assertTrue(field(result, "base").get("editable").getAsBoolean());
        assertEquals("7", field(result, "base").getAsJsonArray("value").get(0).getAsString());
        assertEquals("UNKNOWN", field(result, "invented").get("type").getAsString());
        assertEquals("NO_METATYPE", field(result, "invented").get("readOnlyReason").getAsString());
        assertFalse(field(result, "invented").has("value"));
    }

    @Test void localizedTypeCannotExposeAPasswordOrChangeCardinality() throws Exception {
        AD secret = attribute("opaque", Scalar.PASSWORD);
        var component = component(Map.of("opaque", "do-not-export"), secret);
        AD changed = attribute("opaque", Scalar.STRING);
        when(changed.getCardinality()).thenReturn(-5);
        OCD localized = mock(OCD.class);
        when(localized.getAD()).thenReturn(List.of(changed));
        when(component.getLocalizedDefinition("zh")).thenReturn(localized);
        var result = ConfigurationView.read(component, "zh");
        var projected = field(result, "opaque");
        assertEquals("PASSWORD", projected.get("type").getAsString());
        assertEquals(0, projected.get("cardinality").getAsInt());
        assertEquals("SECRET", projected.get("redaction").getAsString());
        assertEquals("LOCALIZATION_MISMATCH", projected.get("readOnlyReason").getAsString());
        assertFalse(projected.get("editable").getAsBoolean());
        assertFalse(result.toString().contains("do-not-export"));
    }

    @Test void localizedOptionLabelsPreserveAuthoritativeValuesAndBounds() throws Exception {
        AD base = attribute("mode", Scalar.STRING);
        AD translated = attribute("mode", Scalar.STRING);
        var option = mock(org.eclipse.kura.configuration.metatype.Option.class);
        when(option.getValue()).thenReturn("safe"); when(option.getLabel()).thenReturn("Safe");
        var label = mock(org.eclipse.kura.configuration.metatype.Option.class);
        when(label.getValue()).thenReturn("safe"); when(label.getLabel()).thenReturn("安全");
        when(base.getOption()).thenReturn(List.of(option));
        when(translated.getOption()).thenReturn(List.of(label));
        when(base.getMin()).thenReturn("1"); when(translated.getMin()).thenReturn("1");
        var component = component(Map.of("mode", "safe"), base);
        OCD localized = mock(OCD.class);
        when(localized.getAD()).thenReturn(List.of(translated));
        when(component.getLocalizedDefinition("zh")).thenReturn(localized);
        var projected = field(ConfigurationView.read(component, "zh"), "mode");
        assertTrue(projected.get("editable").getAsBoolean());
        assertEquals("1", projected.get("min").getAsString());
        assertEquals("safe", projected.getAsJsonArray("options").get(0).getAsJsonObject().get("value").getAsString());
        assertEquals("安全", projected.getAsJsonArray("options").get(0).getAsJsonObject().get("label").getAsString());
        when(translated.getMin()).thenReturn("2");
        var mismatch = field(ConfigurationView.read(component, "zh"), "mode");
        assertFalse(mismatch.get("editable").getAsBoolean());
        assertEquals("LOCALIZATION_MISMATCH", mismatch.get("readOnlyReason").getAsString());
        assertFalse(mismatch.has("options"));
    }

    @Test void classifiesReadOnlyFieldsWithoutExportingSecretOptions() throws Exception {
        AD system = attribute("service.pid", Scalar.STRING);
        AD invalid = attribute("invalid", Scalar.LONG); when(invalid.getMin()).thenReturn("bad");
        AD secret = attribute("api.key", Scalar.STRING);
        var option = mock(org.eclipse.kura.configuration.metatype.Option.class);
        when(option.getValue()).thenReturn("secret-option");
        when(secret.getOption()).thenReturn(List.of(option));
        var result = ConfigurationView.read(component(Map.of(), system, invalid, secret), "en");
        assertEquals("UNSUPPORTED_CONTRACT", field(result, "service.pid").get("readOnlyReason").getAsString());
        assertEquals("UNSUPPORTED_CONTRACT", field(result, "invalid").get("readOnlyReason").getAsString());
        assertEquals("SECRET_OPTIONS", field(result, "api.key").get("readOnlyReason").getAsString());
        assertFalse(result.toString().contains("secret-option"));
    }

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
