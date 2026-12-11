package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.gson.JsonObject;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.cloudconnection.message.KuraMessage;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.core.inventory.InventoryHandlerV1;
import org.eclipse.kura.message.KuraResponsePayload;
import org.eclipse.kura.security.keystore.KeystoreService;
import org.eclipse.kura.security.tamper.detection.TamperDetectionService;
import org.junit.jupiter.api.Test;

class AdminCommandsTest {
    private final ConfigurationService configuration = mock(ConfigurationService.class);
    private final TamperDetectionService tamper = mock(TamperDetectionService.class);
    private final KeystoreService keystore = mock(KeystoreService.class);
    private KuraMessage lastExec;
    private int execCode = KuraResponsePayload.RESPONSE_CODE_OK;

    private final InventoryHandlerV1 inventory = new InventoryHandlerV1() {
        @Override
        public KuraMessage doExec(org.eclipse.kura.cloudconnection.request.RequestHandlerContext context,
                KuraMessage request) throws KuraException {
            lastExec = request;
            return new KuraMessage(new KuraResponsePayload(execCode));
        }
    };

    private AdminCommands.Services services() {
        return new AdminCommands.Services(
                this.configuration, this.inventory,
                Map.of("tamper.1", this.tamper), Map.of("ks.1", this.keystore));
    }

    private static JsonObject frame(String method, JsonObject params) {
        JsonObject f = new JsonObject();
        f.addProperty("version", 1);
        f.addProperty("kind", "request");
        f.addProperty("requestId", "r1");
        f.addProperty("method", method);
        f.add("params", params);
        return f;
    }

    @Test
    void factoryCreateAndDeleteValidateAndDelegate() throws Exception {
        when(this.configuration.getFactoryComponentPids()).thenReturn(Set.of("org.eclipse.kura.asset"));
        when(this.configuration.getConfigurableComponentPids()).thenReturn(Set.of("existing.1"));

        JsonObject create = new JsonObject();
        create.addProperty("factoryPid", "org.eclipse.kura.asset");
        create.addProperty("pid", "asset.new");
        create.addProperty("takeSnapshot", true);
        JsonObject reply = AdminCommands.handle(frame("kura.factory.create", create), services());
        assertTrue(reply.getAsJsonObject("result").get("created").getAsBoolean());
        verify(this.configuration).createFactoryConfiguration("org.eclipse.kura.asset", "asset.new", null, true);

        JsonObject dup = new JsonObject();
        dup.addProperty("factoryPid", "org.eclipse.kura.asset");
        dup.addProperty("pid", "existing.1");
        assertEquals("CONFLICT", AdminCommands.handle(frame("kura.factory.create", dup), services()).get("error").getAsString());

        JsonObject del = new JsonObject();
        del.addProperty("pid", "existing.1");
        JsonObject delReply = AdminCommands.handle(frame("kura.factory.delete", del), services());
        assertTrue(delReply.getAsJsonObject("result").get("deleted").getAsBoolean());
        verify(this.configuration).deleteFactoryConfiguration("existing.1", true);
    }

    @Test
    void bundleStartStopProtectsBridgeAndDelegatesToInventory() throws Exception {
        JsonObject stopBridge = new JsonObject();
        stopBridge.addProperty("name", "org.eclipse.kura.management.bridge");
        stopBridge.addProperty("version", "1.0.0");
        assertEquals("FORBIDDEN", AdminCommands.handle(frame("kura.bundle.stop", stopBridge), services()).get("error").getAsString());

        JsonObject start = new JsonObject();
        start.addProperty("name", "com.example.bundle");
        start.addProperty("version", "1.2.3");
        JsonObject reply = AdminCommands.handle(frame("kura.bundle.start", start), services());
        assertEquals("STARTED", reply.getAsJsonObject("result").get("action").getAsString());
        assertEquals(List.of("bundles", "_start"), this.lastExec.getProperties().get("args"));
    }

    @Test
    void tamperResetAndKeystoreWritesDelegateCleanly() throws Exception {
        JsonObject reset = new JsonObject();
        reset.addProperty("pid", "tamper.1");
        assertTrue(AdminCommands.handle(frame("kura.tamper.reset", reset), services())
                .getAsJsonObject("result").get("reset").getAsBoolean());
        verify(this.tamper).resetTamperStatus();

        JsonObject kp = new JsonObject();
        kp.addProperty("keystoreServicePid", "ks.1");
        kp.addProperty("alias", "edge-key");
        kp.addProperty("algorithm", "RSA");
        kp.addProperty("size", 2048);
        kp.addProperty("signatureAlgorithm", "SHA256withRSA");
        kp.addProperty("attributes", "CN=edge");
        assertTrue(AdminCommands.handle(frame("kura.keystore.keypair.create", kp), services())
                .getAsJsonObject("result").get("created").getAsBoolean());
        verify(this.keystore).createKeyPair("edge-key", "RSA", 2048, "SHA256withRSA", "CN=edge");

        when(this.keystore.getCSR(eq("edge-key"), any(X500Principal.class), eq("SHA256withRSA")))
                .thenReturn("-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----");
        JsonObject csr = new JsonObject();
        csr.addProperty("keystoreServicePid", "ks.1");
        csr.addProperty("alias", "edge-key");
        csr.addProperty("attributes", "CN=edge");
        csr.addProperty("signatureAlgorithm", "SHA256withRSA");
        assertTrue(AdminCommands.handle(frame("kura.keystore.csr", csr), services())
                .getAsJsonObject("result").get("csrPem").getAsString().contains("CERTIFICATE REQUEST"));

        JsonObject del = new JsonObject();
        del.addProperty("keystoreServicePid", "ks.1");
        del.addProperty("alias", "edge-key");
        assertTrue(AdminCommands.handle(frame("kura.keystore.entry.delete", del), services())
                .getAsJsonObject("result").get("deleted").getAsBoolean());
        verify(this.keystore).deleteEntry("edge-key");
    }
}
