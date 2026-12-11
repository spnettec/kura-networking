package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.cloudconnection.message.KuraMessage;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.metatype.AD;
import org.eclipse.kura.configuration.metatype.OCD;
import org.eclipse.kura.configuration.metatype.OCDService;
import org.eclipse.kura.configuration.metatype.Scalar;
import org.eclipse.kura.core.inventory.InventoryHandlerV1;
import org.eclipse.kura.message.KuraPayload;
import org.eclipse.kura.message.KuraResponsePayload;
import org.eclipse.kura.security.keystore.KeystoreService;
import org.eclipse.kura.security.tamper.detection.TamperDetectionService;
import org.eclipse.kura.security.tamper.detection.TamperStatus;
import org.eclipse.kura.system.ExtendedProperties;
import org.eclipse.kura.system.SystemService;
import org.eclipse.kura.type.TypedValues;
import org.junit.jupiter.api.Test;

/** The read-only catalog: the upstream REST calls, answered with the bridge's own bounded projection. */
class CatalogReadsTest {
    private final ConfigurationService configuration = mock(ConfigurationService.class);
    private final OCDService ocds = mock(OCDService.class);
    private final SystemService system = mock(SystemService.class);
    private KuraMessage lastRequest;
    private KuraMessage answer;
    private boolean broken;
    /** The Core handler is not mockable here (its instrumented retransformation fails): a subclass that records the request. */
    private final InventoryHandlerV1 inventory = new InventoryHandlerV1() {
        @Override public KuraMessage doGet(org.eclipse.kura.cloudconnection.request.RequestHandlerContext context, KuraMessage request) throws KuraException {
            lastRequest = request;
            if (broken) { throw new KuraException(KuraErrorCode.INTERNAL_ERROR); }
            return answer;
        }
    };

    private void answers(int code, String body) {
        KuraResponsePayload payload = new KuraResponsePayload(code); payload.setBody(body.getBytes(StandardCharsets.UTF_8));
        answer = new KuraMessage(payload);
    }

    private CatalogReads.Services services() {
        return new CatalogReads.Services(this.configuration, this.ocds, this.system, this.inventory);
    }

    private static JsonObject call(String method, JsonObject params, CatalogReads.Services services) {
        JsonObject frame = new JsonObject();
        frame.addProperty("version", 1); frame.addProperty("kind", "request");
        frame.addProperty("requestId", "r1"); frame.addProperty("method", method);
        frame.add("params", params);
        return CatalogReads.handle(frame, services);
    }

    private static JsonObject object(java.util.function.Consumer<JsonObject> fill) {
        JsonObject params = new JsonObject(); fill.accept(params); return params;
    }

    private static ComponentConfiguration component(String pid, Map<String, Object> properties, boolean definition) {
        ComponentConfiguration component = mock(ComponentConfiguration.class);
        when(component.getPid()).thenReturn(pid);
        when(component.getConfigurationProperties()).thenReturn(properties);
        if (definition) {
            OCD ocd = mock(OCD.class); when(ocd.getId()).thenReturn(pid); when(ocd.getName()).thenReturn("name of " + pid);
            AD ad = mock(AD.class); when(ad.getId()).thenReturn("port"); when(ad.getType()).thenReturn(Scalar.INTEGER);
            when(ad.getCardinality()).thenReturn(0); when(ad.getDefault()).thenReturn("1");
            when(ocd.getAD()).thenReturn(List.of(ad));
            when(component.getDefinition()).thenReturn(ocd);
            when(component.getLocalizedDefinition(anyString())).thenReturn(ocd);
        }
        return component;
    }

    @Test void factoryPidsFollowTheComponentsAndCarryTheFactoryPidOnlyWhenThereIsOne() throws Exception {
        ComponentConfiguration b = component("org.b", Map.of("service.factoryPid", "org.factory"), false);
        ComponentConfiguration a = component("org.a", Map.of("service.factoryPid", 42), false);
        ComponentConfiguration c = component("org.c", null, false);
        when(this.configuration.getComponentConfigurations()).thenReturn(List.of(b, a, c));
        JsonObject reply = call("kura.configuration.factoryPids", object(p -> { }), services());
        assertNull(reply.get("error"));
        JsonArray result = reply.getAsJsonArray("result");
        assertEquals(3, result.size());
        assertEquals("org.a", result.get(0).getAsJsonObject().get("pid").getAsString());
        assertFalse(result.get(0).getAsJsonObject().has("factoryPid"));     // not a String: no factory pid, as the REST resource
        assertEquals("org.factory", result.get(1).getAsJsonObject().get("factoryPid").getAsString());
        assertFalse(result.get(2).getAsJsonObject().has("factoryPid"));
        assertEquals("INVALID_ARGUMENT", call("kura.configuration.factoryPids", object(p -> p.addProperty("x", 1)), services()).get("error").getAsString());
        assertEquals("UNSUPPORTED", call("kura.configuration.factoryPids", object(p -> { }),
                new CatalogReads.Services(null, this.ocds, this.system, this.inventory)).get("error").getAsString());
    }

    @Test void factoryListAndDefinitionComeFromTheOcdServiceAndAnUnknownOneIsNotFound() throws Exception {
        when(this.configuration.getFactoryComponentPids()).thenReturn(Set.of("org.factory.b", "org.factory.a"));
        assertEquals("org.factory.a", call("kura.factory.list", object(p -> { }), services()).getAsJsonArray("result").get(0).getAsString());
        ComponentConfiguration definition = component("org.factory.a", null, true);
        when(this.ocds.getFactoryComponentOCDs()).thenReturn(List.of(definition));
        JsonObject reply = call("kura.factory.definition", object(p -> p.addProperty("factoryPid", "org.factory.a")), services());
        assertNull(reply.get("error"));
        assertEquals("org.factory.a", reply.getAsJsonObject("result").get("pid").getAsString());
        assertEquals("name of org.factory.a", reply.getAsJsonObject("result").get("name").getAsString());
        assertEquals("NOT_FOUND", call("kura.factory.definition", object(p -> p.addProperty("factoryPid", "org.factory.z")), services()).get("error").getAsString());
        assertEquals("INVALID_ARGUMENT", call("kura.factory.definition", object(p -> { p.addProperty("factoryPid", "org.factory.a"); p.addProperty("locale", "fr"); }), services()).get("error").getAsString());
        assertEquals("INVALID_ARGUMENT", call("kura.factory.definition", object(p -> p.addProperty("factoryPid", " ")), services()).get("error").getAsString());
        assertEquals("UNSUPPORTED", call("kura.factory.definition", object(p -> p.addProperty("factoryPid", "org.factory.a")),
                new CatalogReads.Services(this.configuration, null, this.system, this.inventory)).get("error").getAsString());
    }

    @Test void defaultConfigurationIsTheServiceAnswerAndASnapshotIsItsComponentViews() throws Exception {
        ComponentConfiguration withDefinition = component("org.a", Map.of(), true), without = component("org.b", Map.of(), false);
        when(this.configuration.getDefaultComponentConfiguration("org.a")).thenReturn(withDefinition);
        when(this.configuration.getDefaultComponentConfiguration("org.b")).thenReturn(without);
        JsonObject reply = call("kura.configuration.default", object(p -> p.addProperty("pid", "org.a")), services());
        assertEquals("org.a", reply.getAsJsonObject("result").get("pid").getAsString());
        assertEquals("NOT_FOUND", call("kura.configuration.default", object(p -> p.addProperty("pid", "org.b")), services()).get("error").getAsString());
        when(this.configuration.getSnapshots()).thenReturn(Set.of(7L));
        ComponentConfiguration first = component("org.a", Map.of(), true), second = component("org.b", Map.of(), true);
        when(this.configuration.getSnapshot(7L)).thenReturn(List.of(first, second));
        reply = call("kura.snapshot.get", object(p -> p.addProperty("id", 7)), services());
        assertEquals(2, reply.getAsJsonArray("result").size());
        assertEquals("org.b", reply.getAsJsonArray("result").get(1).getAsJsonObject().get("pid").getAsString());
        assertEquals("NOT_FOUND", call("kura.snapshot.get", object(p -> p.addProperty("id", 8)), services()).get("error").getAsString());
        assertEquals("INVALID_ARGUMENT", call("kura.snapshot.get", object(p -> p.addProperty("id", "7")), services()).get("error").getAsString());
        assertEquals("INVALID_ARGUMENT", call("kura.snapshot.get", object(p -> p.addProperty("id", -1)), services()).get("error").getAsString());
        verify(this.configuration, never()).getSnapshot(-1L);
    }

    @Test void inventoryAnswersAreTheCoreHandlersOwnJsonForTheSameRequest() throws Exception {
        answers(KuraResponsePayload.RESPONSE_CODE_OK, "{\"bundle\":[{\"id\":1,\"name\":\"org.eclipse.kura.api\"}]}");
        JsonObject reply = call("kura.inventory.bundles", object(p -> { }), services());
        assertEquals("org.eclipse.kura.api", reply.getAsJsonObject("result").getAsJsonArray("bundle").get(0).getAsJsonObject().get("name").getAsString());
        assertEquals(List.of("bundles"), this.lastRequest.getProperties().get("args"));
        for (String[] resource : new String[][] {{"inventory", "kura.inventory.summary"}, {"deploymentPackages", "kura.inventory.deploymentPackages"},
                {"systemPackages", "kura.inventory.systemPackages"}}) {
            assertNull(call(resource[1], object(p -> { }), services()).get("error"), resource[1]);
            assertEquals(List.of(resource[0]), this.lastRequest.getProperties().get("args"));
        }
        answers(500, "{}");
        assertEquals("KURA_UNAVAILABLE", call("kura.inventory.bundles", object(p -> { }), services()).get("error").getAsString());
        answers(KuraResponsePayload.RESPONSE_CODE_OK, "{}");
        KuraResponsePayload huge = new KuraResponsePayload(KuraResponsePayload.RESPONSE_CODE_OK);
        huge.setBody(new byte[CatalogReads.MAX_INVENTORY_BYTES + 1]); this.answer = new KuraMessage(huge);
        assertEquals("RESOURCE_EXHAUSTED", call("kura.inventory.bundles", object(p -> { }), services()).get("error").getAsString());
        this.broken = true;
        assertEquals("KURA_UNAVAILABLE", call("kura.inventory.bundles", object(p -> { }), services()).get("error").getAsString());
        this.broken = false; this.answer = null;
        assertEquals("KURA_UNAVAILABLE", call("kura.inventory.bundles", object(p -> { }), services()).get("error").getAsString());
        assertEquals("UNSUPPORTED", call("kura.inventory.bundles", object(p -> { }),
                new CatalogReads.Services(this.configuration, this.ocds, this.system, null)).get("error").getAsString());
        verify(this.configuration, never()).getComponentConfigurations();
    }

    @Test void systemPropertiesFollowTheRestDataShapes() throws Exception {
        Properties kura = new Properties(); kura.setProperty("kura.b", "2"); kura.setProperty("kura.a", "1");
        when(this.system.getProperties()).thenReturn(kura);
        when(this.system.getKuraVersion()).thenReturn("6.0.0"); when(this.system.getNumberOfProcessors()).thenReturn(4);
        when(this.system.getKuraSnapshotsCount()).thenReturn(2); when(this.system.getKuraHome()).thenReturn("/opt/eclipse/kura");
        when(this.system.getExtendedProperties()).thenReturn(java.util.Optional.empty());
        JsonObject properties = call("kura.system.kuraProperties", object(p -> { }), services()).getAsJsonObject("result");
        assertEquals("1", properties.get("kura.a").getAsString());
        assertEquals(List.of("kura.a", "kura.b"), List.copyOf(properties.keySet()));
        JsonObject framework = call("kura.system.frameworkProperties", object(p -> { }), services()).getAsJsonObject("result");
        assertEquals("6.0.0", framework.get("kuraVersion").getAsString());
        assertEquals(4, framework.get("numberOfProcessors").getAsInt());
        assertEquals(2, framework.get("kuraSnapshotsCount").getAsInt());
        assertTrue(framework.get("biosVersion").isJsonNull());
        assertTrue(framework.get("internetConnectionStatus").isJsonNull());      // the mock has no status; null is passed as null
        assertEquals(0, call("kura.system.extendedProperties", object(p -> { }), services()).getAsJsonObject("result").size());
        assertEquals("UNSUPPORTED", call("kura.system.kuraProperties", object(p -> { }),
                new CatalogReads.Services(this.configuration, this.ocds, null, this.inventory)).get("error").getAsString());
    }

    @Test void everyCatalogMethodIsRegisteredAndNothingElseIsHandled() {
        assertEquals(16, CatalogReads.METHODS.size());
        assertTrue(CatalogReads.handles("kura.snapshot.get"));
        assertTrue(CatalogReads.handles("kura.tamper.list"));
        assertTrue(CatalogReads.handles("kura.tamper.status"));
        assertTrue(CatalogReads.handles("kura.keystore.list"));
        assertTrue(CatalogReads.handles("kura.keystore.entries"));
        assertFalse(CatalogReads.handles("kura.configuration.update"));
        assertFalse(CatalogReads.handles("kura.snapshot.rollback"));
    }

    @Test void tamperAndKeystoreReadsProjectMetadataWithoutSecrets() throws Exception {
        TamperDetectionService tamper = mock(TamperDetectionService.class);
        when(tamper.getDisplayName()).thenReturn("Enclosure Sensor");
        when(tamper.getTamperStatus()).thenReturn(new TamperStatus(true, Map.of("timestamp", TypedValues.newLongValue(123456L))));

        KeystoreService ksService = mock(KeystoreService.class);
        java.security.KeyStore ks = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        ks.load(null, null);
        when(ksService.getKeyStore()).thenReturn(ks);
        javax.crypto.SecretKey secret = new javax.crypto.spec.SecretKeySpec(new byte[16], "AES");
        when(ksService.getEntries()).thenReturn(Map.of("my-secret", new java.security.KeyStore.SecretKeyEntry(secret)));

        CatalogReads.Services all = new CatalogReads.Services(
                this.configuration, this.ocds, this.system, this.inventory,
                Map.of("tamper.1", tamper), Map.of("ks.1", ksService));

        JsonArray tamperList = call("kura.tamper.list", object(p -> { }), all).getAsJsonArray("result");
        assertEquals(1, tamperList.size());
        assertEquals("tamper.1", tamperList.get(0).getAsJsonObject().get("pid").getAsString());
        assertTrue(tamperList.get(0).getAsJsonObject().get("tampered").getAsBoolean());
        assertEquals(123456L, tamperList.get(0).getAsJsonObject().getAsJsonObject("properties").get("timestamp").getAsLong());

        JsonObject tamperOne = call("kura.tamper.status", object(p -> p.addProperty("pid", "tamper.1")), all).getAsJsonObject("result");
        assertEquals("Enclosure Sensor", tamperOne.get("displayName").getAsString());
        assertEquals("NOT_FOUND", call("kura.tamper.status", object(p -> p.addProperty("pid", "missing")), all).get("error").getAsString());

        JsonArray ksList = call("kura.keystore.list", object(p -> { }), all).getAsJsonArray("result");
        assertEquals(1, ksList.size());
        assertEquals("ks.1", ksList.get(0).getAsJsonObject().get("keystoreServicePid").getAsString());

        JsonArray entries = call("kura.keystore.entries", object(p -> p.addProperty("keystoreServicePid", "ks.1")), all).getAsJsonArray("result");
        assertEquals(1, entries.size());
        assertEquals("SECRET_KEY", entries.get(0).getAsJsonObject().get("type").getAsString());
        assertEquals("AES", entries.get(0).getAsJsonObject().get("algorithm").getAsString());
        assertNull(entries.get(0).getAsJsonObject().get("encoded"));
    }
}
