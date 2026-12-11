package org.eclipse.kura.management.bridge;

import com.google.gson.JsonObject;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.cloudconnection.message.KuraMessage;
import org.eclipse.kura.cloudconnection.request.RequestHandlerMessageConstants;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.core.inventory.InventoryHandlerV1;
import org.eclipse.kura.message.KuraPayload;
import org.eclipse.kura.message.KuraResponsePayload;
import org.eclipse.kura.security.keystore.KeystoreService;
import org.eclipse.kura.security.tamper.detection.TamperDetectionService;

/**
 * Bounded administrative Kura write commands (R389 batch 2):
 * factory configuration create/delete, OSGi bundle start/stop, tamper status reset,
 * and keystore certificate/keypair/CSR/entry operations.
 */
final class AdminCommands {
    static final List<String> METHODS = List.of(
            "kura.factory.create",
            "kura.factory.delete",
            "kura.bundle.start",
            "kura.bundle.stop",
            "kura.tamper.reset",
            "kura.keystore.certificate.put",
            "kura.keystore.keypair.create",
            "kura.keystore.csr",
            "kura.keystore.entry.delete");

    private static final Set<String> PROTECTED_BUNDLES = Set.of(
            "org.eclipse.osgi",
            "org.eclipse.kura.management.bridge");

    private static final Set<Integer> ALLOWED_KEY_SIZES = Set.of(256, 384, 521, 2048, 3072, 4096);

    static final class Services {
        final ConfigurationService configuration;
        final InventoryHandlerV1 inventory;
        final Map<String, TamperDetectionService> tamperServices;
        final Map<String, KeystoreService> keystoreServices;

        Services(ConfigurationService configuration, InventoryHandlerV1 inventory,
                Map<String, TamperDetectionService> tamperServices,
                Map<String, KeystoreService> keystoreServices) {
            this.configuration = configuration;
            this.inventory = inventory;
            this.tamperServices = tamperServices;
            this.keystoreServices = keystoreServices;
        }
    }

    private AdminCommands() {
    }

    static boolean handles(String method) {
        return METHODS.contains(method);
    }

    static JsonObject handle(JsonObject frame, Services services) {
        String method = frame.get("method").getAsString();
        if (!frame.has("params") || !frame.get("params").isJsonObject()) {
            return ManagementBridge.error(frame, "INVALID_ARGUMENT");
        }
        JsonObject params = frame.getAsJsonObject("params");
        JsonObject reply = ManagementBridge.response(frame);
        try {
            switch (method) {
                case "kura.factory.create":
                    reply.add("result", factoryCreate(params, services.configuration));
                    return reply;
                case "kura.factory.delete":
                    reply.add("result", factoryDelete(params, services.configuration));
                    return reply;
                case "kura.bundle.start":
                    reply.add("result", bundleAction(params, services.inventory, true));
                    return reply;
                case "kura.bundle.stop":
                    reply.add("result", bundleAction(params, services.inventory, false));
                    return reply;
                case "kura.tamper.reset":
                    reply.add("result", tamperReset(params, services.tamperServices));
                    return reply;
                case "kura.keystore.certificate.put":
                    reply.add("result", keystorePutCert(params, services.keystoreServices));
                    return reply;
                case "kura.keystore.keypair.create":
                    reply.add("result", keystoreCreateKeyPair(params, services.keystoreServices));
                    return reply;
                case "kura.keystore.csr":
                    reply.add("result", keystoreCsr(params, services.keystoreServices));
                    return reply;
                case "kura.keystore.entry.delete":
                    reply.add("result", keystoreDeleteEntry(params, services.keystoreServices));
                    return reply;
                default:
                    return ManagementBridge.error(frame, "FORBIDDEN");
            }
        } catch (Rejected e) {
            return ManagementBridge.error(frame, e.code);
        } catch (IllegalArgumentException e) {
            return ManagementBridge.error(frame, "INVALID_ARGUMENT");
        } catch (KuraException e) {
            return ManagementBridge.error(frame, "KURA_UNAVAILABLE");
        } catch (Exception e) {
            return ManagementBridge.error(frame, "KURA_UNAVAILABLE");
        }
    }

    private static JsonObject factoryCreate(JsonObject params, ConfigurationService service) throws Exception {
        if (service == null) { throw new Rejected("UNSUPPORTED"); }
        keys(params, "factoryPid", "pid", "takeSnapshot");
        String factoryPid = boundedId(params, "factoryPid", 512);
        String pid = boundedId(params, "pid", 512);
        boolean takeSnapshot = optionalBoolean(params, "takeSnapshot", true);
        if (service.getFactoryComponentPids() == null || !service.getFactoryComponentPids().contains(factoryPid)) {
            throw new Rejected("NOT_FOUND");
        }
        if (service.getConfigurableComponentPids() != null && service.getConfigurableComponentPids().contains(pid)) {
            throw new Rejected("CONFLICT");
        }
        service.createFactoryConfiguration(factoryPid, pid, null, takeSnapshot);
        JsonObject result = new JsonObject();
        result.addProperty("created", true);
        result.addProperty("factoryPid", factoryPid);
        result.addProperty("pid", pid);
        return result;
    }

    private static JsonObject factoryDelete(JsonObject params, ConfigurationService service) throws Exception {
        if (service == null) { throw new Rejected("UNSUPPORTED"); }
        keys(params, "pid", "takeSnapshot");
        String pid = boundedId(params, "pid", 512);
        boolean takeSnapshot = optionalBoolean(params, "takeSnapshot", true);
        if (service.getConfigurableComponentPids() == null || !service.getConfigurableComponentPids().contains(pid)) {
            throw new Rejected("NOT_FOUND");
        }
        service.deleteFactoryConfiguration(pid, takeSnapshot);
        JsonObject result = new JsonObject();
        result.addProperty("deleted", true);
        result.addProperty("pid", pid);
        return result;
    }

    private static JsonObject bundleAction(JsonObject params, InventoryHandlerV1 handler, boolean start)
            throws Exception {
        if (handler == null) { throw new Rejected("UNSUPPORTED"); }
        keys(params, "name", "version");
        String name = boundedId(params, "name", 256);
        String version = boundedId(params, "version", 128);
        if (!start && PROTECTED_BUNDLES.contains(name)) {
            throw new Rejected("FORBIDDEN");
        }
        JsonObject reqBody = new JsonObject();
        reqBody.addProperty("name", name);
        reqBody.addProperty("version", version);

        Map<String, Object> props = new HashMap<>();
        props.put(RequestHandlerMessageConstants.ARGS_KEY.value(),
                start ? InventoryHandlerV1.START_BUNDLE : InventoryHandlerV1.STOP_BUNDLE);
        KuraPayload payload = new KuraPayload();
        payload.setBody(reqBody.toString().getBytes(StandardCharsets.UTF_8));
        KuraMessage response = handler.doExec(null, new KuraMessage(payload, props));
        if (response == null || !(response.getPayload() instanceof KuraResponsePayload)) {
            throw new Rejected("KURA_UNAVAILABLE");
        }
        KuraResponsePayload res = (KuraResponsePayload) response.getPayload();
        if (res.getResponseCode() == KuraResponsePayload.RESPONSE_CODE_NOTFOUND) {
            throw new Rejected("NOT_FOUND");
        }
        if (res.getResponseCode() != KuraResponsePayload.RESPONSE_CODE_OK) {
            throw new Rejected("KURA_UNAVAILABLE");
        }
        JsonObject result = new JsonObject();
        result.addProperty("name", name);
        result.addProperty("version", version);
        result.addProperty("action", start ? "STARTED" : "STOPPED");
        return result;
    }

    private static JsonObject tamperReset(JsonObject params, Map<String, TamperDetectionService> services)
            throws Exception {
        keys(params, "pid");
        String pid = boundedId(params, "pid", 512);
        TamperDetectionService service = services == null ? null : services.get(pid);
        if (service == null) { throw new Rejected("NOT_FOUND"); }
        service.resetTamperStatus();
        JsonObject result = new JsonObject();
        result.addProperty("reset", true);
        result.addProperty("pid", pid);
        return result;
    }

    private static JsonObject keystorePutCert(JsonObject params, Map<String, KeystoreService> services)
            throws Exception {
        keys(params, "keystoreServicePid", "alias", "certificatePem");
        String ksPid = boundedId(params, "keystoreServicePid", 512);
        String alias = boundedId(params, "alias", 256);
        String pem = requiredString(params, "certificatePem", 16384);
        KeystoreService ks = requireKeystore(services, ksPid);
        Certificate cert;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            cert = cf.generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        ks.setEntry(alias, new KeyStore.TrustedCertificateEntry(cert));
        JsonObject result = new JsonObject();
        result.addProperty("stored", true);
        result.addProperty("keystoreServicePid", ksPid);
        result.addProperty("alias", alias);
        return result;
    }

    private static JsonObject keystoreCreateKeyPair(JsonObject params, Map<String, KeystoreService> services)
            throws Exception {
        keys(params, "keystoreServicePid", "alias", "algorithm", "size", "signatureAlgorithm", "attributes");
        String ksPid = boundedId(params, "keystoreServicePid", 512);
        String alias = boundedId(params, "alias", 256);
        String algorithm = boundedId(params, "algorithm", 32);
        if (!algorithm.equals("RSA") && !algorithm.equals("EC")) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        int size = requiredInt(params, "size");
        if (!ALLOWED_KEY_SIZES.contains(size)) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        String sigAlg = boundedId(params, "signatureAlgorithm", 64);
        String attributes = requiredString(params, "attributes", 1024);
        if (attributes.codePoints().anyMatch(Character::isISOControl)) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        KeystoreService ks = requireKeystore(services, ksPid);
        ks.createKeyPair(alias, algorithm, size, sigAlg, attributes);
        JsonObject result = new JsonObject();
        result.addProperty("created", true);
        result.addProperty("keystoreServicePid", ksPid);
        result.addProperty("alias", alias);
        return result;
    }

    private static JsonObject keystoreCsr(JsonObject params, Map<String, KeystoreService> services)
            throws Exception {
        keys(params, "keystoreServicePid", "alias", "attributes", "signatureAlgorithm");
        String ksPid = boundedId(params, "keystoreServicePid", 512);
        String alias = boundedId(params, "alias", 256);
        String attributes = requiredString(params, "attributes", 1024);
        String sigAlg = boundedId(params, "signatureAlgorithm", 64);
        X500Principal principal;
        try {
            principal = new X500Principal(attributes);
        } catch (IllegalArgumentException e) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        KeystoreService ks = requireKeystore(services, ksPid);
        String csrPem = ks.getCSR(alias, principal, sigAlg);
        JsonObject result = new JsonObject();
        result.addProperty("keystoreServicePid", ksPid);
        result.addProperty("alias", alias);
        result.addProperty("csrPem", csrPem);
        return result;
    }

    private static JsonObject keystoreDeleteEntry(JsonObject params, Map<String, KeystoreService> services)
            throws Exception {
        keys(params, "keystoreServicePid", "alias");
        String ksPid = boundedId(params, "keystoreServicePid", 512);
        String alias = boundedId(params, "alias", 256);
        KeystoreService ks = requireKeystore(services, ksPid);
        ks.deleteEntry(alias);
        JsonObject result = new JsonObject();
        result.addProperty("deleted", true);
        result.addProperty("keystoreServicePid", ksPid);
        result.addProperty("alias", alias);
        return result;
    }

    private static KeystoreService requireKeystore(Map<String, KeystoreService> services, String pid)
            throws Rejected {
        KeystoreService ks = services == null ? null : services.get(pid);
        if (ks == null) { throw new Rejected("NOT_FOUND"); }
        return ks;
    }

    private static void keys(JsonObject params, String... allowed) throws Rejected {
        List<String> valid = List.of(allowed);
        for (String key : params.keySet()) {
            if (!valid.contains(key)) { throw new Rejected("INVALID_ARGUMENT"); }
        }
    }

    private static String requiredString(JsonObject params, String key, int maxLen) throws Rejected {
        if (!params.has(key) || !params.get(key).isJsonPrimitive() || !params.getAsJsonPrimitive(key).isString()) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        String value = params.get(key).getAsString();
        if (value.isBlank() || value.length() > maxLen) { throw new Rejected("INVALID_ARGUMENT"); }
        return value;
    }

    private static String boundedId(JsonObject params, String key, int maxLen) throws Rejected {
        String value = requiredString(params, key, maxLen);
        if (value.codePoints().anyMatch(Character::isISOControl)) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return value;
    }

    private static boolean optionalBoolean(JsonObject params, String key, boolean fallback) throws Rejected {
        if (!params.has(key)) { return fallback; }
        if (!params.get(key).isJsonPrimitive() || !params.getAsJsonPrimitive(key).isBoolean()) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return params.get(key).getAsBoolean();
    }

    private static int requiredInt(JsonObject params, String key) throws Rejected {
        if (!params.has(key) || !params.get(key).isJsonPrimitive() || !params.getAsJsonPrimitive(key).isNumber()) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        try {
            return params.get(key).getAsInt();
        } catch (NumberFormatException e) {
            throw new Rejected("INVALID_ARGUMENT");
        }
    }

    private static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;
        final String code;

        Rejected(String code) {
            this.code = code;
        }
    }
}
