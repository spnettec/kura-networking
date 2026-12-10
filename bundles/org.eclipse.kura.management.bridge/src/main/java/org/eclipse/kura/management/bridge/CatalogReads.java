package org.eclipse.kura.management.bridge;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;
import java.util.TreeSet;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.cloudconnection.message.KuraMessage;
import org.eclipse.kura.cloudconnection.request.RequestHandlerMessageConstants;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.metatype.OCDService;
import org.eclipse.kura.core.inventory.InventoryHandlerV1;
import org.eclipse.kura.message.KuraPayload;
import org.eclipse.kura.message.KuraResponsePayload;
import org.eclipse.kura.security.keystore.KeystoreService;
import org.eclipse.kura.security.tamper.detection.TamperDetectionService;
import org.eclipse.kura.security.tamper.detection.TamperStatus;
import org.eclipse.kura.system.SystemService;
import org.eclipse.kura.type.TypedValue;

/**
 * Read-only catalog of the gateway for the center: the service calls the upstream REST resources make
 * (configuration/v2, inventory/v1, the system resources), answered with the bridge's own bounded projection.
 * Nothing here writes; component views never carry password values (ConfigurationView's rule) and the inventory
 * answers are the Core handler's own JSON, only size-checked.
 */
final class CatalogReads {
    static final List<String> METHODS = List.of(
            "kura.configuration.factoryPids", "kura.factory.list", "kura.factory.definition", "kura.configuration.default",
            "kura.snapshot.get", "kura.inventory.summary", "kura.inventory.bundles", "kura.inventory.deploymentPackages",
            "kura.inventory.systemPackages", "kura.system.kuraProperties", "kura.system.frameworkProperties",
            "kura.system.extendedProperties", "kura.tamper.list", "kura.tamper.status",
            "kura.keystore.list", "kura.keystore.entries");
    /** The Core handler's JSON for the whole inventory is a few KiB; anything larger is not passed on unexamined. */
    static final int MAX_INVENTORY_BYTES = 512 * 1024;
    /** A snapshot is answered as component views; FrameCodec carries one MiB. */
    static final int MAX_SNAPSHOT_BYTES = 768 * 1024;
    static final int MAX_COMPONENTS = 2048;
    private static final String FACTORY_PID = "service.factoryPid";

    /** The services the reads need; a missing optional one answers UNSUPPORTED. */
    static final class Services {
        final ConfigurationService configuration;
        final OCDService ocds;
        final SystemService system;
        final InventoryHandlerV1 inventory;
        final Map<String, TamperDetectionService> tamperServices;
        final Map<String, KeystoreService> keystoreServices;

        Services(ConfigurationService configuration, OCDService ocds, SystemService system, InventoryHandlerV1 inventory) {
            this(configuration, ocds, system, inventory, Collections.emptyMap(), Collections.emptyMap());
        }

        Services(ConfigurationService configuration, OCDService ocds, SystemService system, InventoryHandlerV1 inventory,
                Map<String, TamperDetectionService> tamperServices, Map<String, KeystoreService> keystoreServices) {
            this.configuration = configuration; this.ocds = ocds; this.system = system; this.inventory = inventory;
            this.tamperServices = tamperServices == null ? Collections.emptyMap() : tamperServices;
            this.keystoreServices = keystoreServices == null ? Collections.emptyMap() : keystoreServices;
        }
    }

    private CatalogReads() { }

    static boolean handles(String method) { return METHODS.contains(method); }

    static JsonObject handle(JsonObject frame, Services services) {
        String method = frame.get("method").getAsString();
        JsonObject params = new JsonObject();
        if (frame.has("params") && !frame.get("params").isJsonNull()) {
            if (!frame.get("params").isJsonObject()) { return ManagementBridge.error(frame, "INVALID_ARGUMENT"); }
            params = frame.getAsJsonObject("params");
        }
        JsonObject reply = ManagementBridge.response(frame);
        try {
            switch (method) {
                case "kura.configuration.factoryPids": {
                    keys(params);
                    ConfigurationService service = configuration(services, frame);
                    Map<String, ComponentConfiguration> components = new TreeMap<>();
                    for (ComponentConfiguration component : service.getComponentConfigurations()) {
                        if (component != null && component.getPid() != null) { components.put(text(component.getPid()).getAsString(), component); }
                    }
                    if (components.size() > MAX_COMPONENTS) { return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED"); }
                    JsonArray result = new JsonArray();
                    for (Map.Entry<String, ComponentConfiguration> entry : components.entrySet()) {
                        JsonObject item = new JsonObject();
                        item.addProperty("pid", entry.getKey());
                        Map<String, Object> properties = entry.getValue().getConfigurationProperties();
                        Object factory = properties == null ? null : properties.get(FACTORY_PID);
                        if (factory instanceof String && !((String) factory).isEmpty()) { item.addProperty("factoryPid", text((String) factory).getAsString()); }
                        result.add(item);
                    }
                    reply.add("result", result);
                    return reply;
                }
                case "kura.factory.list": {
                    keys(params);
                    ConfigurationService service = configuration(services, frame);
                    if (service.getFactoryComponentPids() == null || service.getFactoryComponentPids().size() > MAX_COMPONENTS) {
                        return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED");
                    }
                    reply.add("result", sorted(service.getFactoryComponentPids().toArray(new String[0])));
                    return reply;
                }
                case "kura.factory.definition": {
                    keys(params, "factoryPid", "locale");
                    String factoryPid = pid(params, "factoryPid"), locale = locale(params);
                    OCDService service = services.ocds;
                    if (service == null) { return ManagementBridge.error(frame, "UNSUPPORTED"); }
                    List<ComponentConfiguration> definitions = service.getFactoryComponentOCDs();
                    if (definitions == null || definitions.size() > MAX_COMPONENTS) { return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED"); }
                    for (ComponentConfiguration definition : definitions) {
                        if (definition != null && factoryPid.equals(definition.getPid())) {
                            reply.add("result", ConfigurationView.read(definition, locale));
                            return reply;
                        }
                    }
                    return ManagementBridge.error(frame, "NOT_FOUND");
                }
                case "kura.configuration.default": {
                    keys(params, "pid", "locale");
                    String pid = pid(params, "pid"), locale = locale(params);
                    ConfigurationService service = configuration(services, frame);
                    ComponentConfiguration component = service.getDefaultComponentConfiguration(pid);
                    if (component == null || component.getDefinition() == null) { return ManagementBridge.error(frame, "NOT_FOUND"); }
                    reply.add("result", ConfigurationView.read(component, locale));
                    return reply;
                }
                case "kura.snapshot.get": {
                    keys(params, "id");
                    if (!params.has("id") || !params.get("id").isJsonPrimitive() || !params.getAsJsonPrimitive("id").isNumber()) {
                        return ManagementBridge.error(frame, "INVALID_ARGUMENT");
                    }
                    long id;
                    if (!params.get("id").getAsString().matches("0|[1-9][0-9]{0,18}")) { return ManagementBridge.error(frame, "INVALID_ARGUMENT"); }
                    try { id = params.get("id").getAsLong(); } catch (NumberFormatException e) { return ManagementBridge.error(frame, "INVALID_ARGUMENT"); }
                    ConfigurationService service = configuration(services, frame);
                    if (id < 0 || service.getSnapshots() == null || !service.getSnapshots().contains(id)) {
                        return ManagementBridge.error(frame, "NOT_FOUND");
                    }
                    List<ComponentConfiguration> snapshot = service.getSnapshot(id);
                    if (snapshot == null || snapshot.size() > MAX_COMPONENTS) { return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED"); }
                    JsonArray result = new JsonArray();
                    int bytes = 0;
                    for (ComponentConfiguration component : snapshot) {
                        JsonObject view = ConfigurationView.read(component, "en");
                        bytes += view.toString().getBytes(StandardCharsets.UTF_8).length;
                        if (bytes > MAX_SNAPSHOT_BYTES) { return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED"); }
                        result.add(view);
                    }
                    reply.add("result", result);
                    return reply;
                }
                case "kura.inventory.summary": reply.add("result", inventory(services, frame, InventoryHandlerV1.INVENTORY)); return reply;
                case "kura.inventory.bundles": reply.add("result", inventory(services, frame, InventoryHandlerV1.RESOURCE_BUNDLES)); return reply;
                case "kura.inventory.deploymentPackages":
                    reply.add("result", inventory(services, frame, InventoryHandlerV1.RESOURCE_DEPLOYMENT_PACKAGES)); return reply;
                case "kura.inventory.systemPackages":
                    reply.add("result", inventory(services, frame, InventoryHandlerV1.RESOURCE_SYSTEM_PACKAGES)); return reply;
                case "kura.system.kuraProperties": {
                    keys(params);
                    SystemService service = system(services, frame);
                    Properties properties = service.getProperties();
                    JsonObject result = new JsonObject();
                    if (properties != null) {
                        int bytes = 0;
                        for (String name : new TreeSet<>(properties.stringPropertyNames())) {
                            String value = text(properties.getProperty(name), 65536).getAsString();
                            bytes += value.getBytes(StandardCharsets.UTF_8).length;
                            if (bytes > ConfigurationView.MAX_BYTES) { return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED"); }
                            result.add(text(name, 1024).getAsString(), new JsonPrimitive(value));
                        }
                    }
                    reply.add("result", result);
                    return reply;
                }
                case "kura.system.frameworkProperties": {
                    keys(params);
                    SystemService service = system(services, frame);
                    JsonObject result = new JsonObject();
                    result.add("biosVersion", text(service.getBiosVersion()));
                    result.add("cpuVersion", text(service.getCpuVersion()));
                    result.add("deviceName", text(service.getDeviceName()));
                    result.add("modelId", text(service.getModelId()));
                    result.add("modelName", text(service.getModelName()));
                    result.add("partNumber", text(service.getPartNumber()));
                    result.add("platform", text(service.getPlatform()));
                    result.add("numberOfProcessors", new JsonPrimitive(service.getNumberOfProcessors()));
                    result.add("totalMemory", new JsonPrimitive(service.getTotalMemory()));
                    result.add("freeMemory", new JsonPrimitive(service.getFreeMemory()));
                    result.add("serialNumber", text(service.getSerialNumber()));
                    result.add("javaHome", text(service.getJavaHome()));
                    result.add("javaVendor", text(service.getJavaVendor()));
                    result.add("javaVersion", text(service.getJavaVersion()));
                    result.add("javaVmInfo", text(service.getJavaVmInfo()));
                    result.add("javaVmName", text(service.getJavaVmName()));
                    result.add("javaVmVersion", text(service.getJavaVmVersion()));
                    result.add("javaVmVendor", text(service.getJavaVmVendor()));
                    result.add("jdkVendorVersion", text(service.getJdkVendorVersion()));
                    result.add("osArch", text(service.getOsArch()));
                    result.add("osDistro", text(service.getOsDistro()));
                    result.add("osDistroVersion", text(service.getOsDistroVersion()));
                    result.add("osName", text(service.getOsName()));
                    result.add("osVersion", text(service.getOsVersion()));
                    result.add("isLegacyBluetoothBeaconScan", new JsonPrimitive(service.isLegacyBluetoothBeaconScan()));
                    result.add("isLegacyPPPLoggingEnabled", new JsonPrimitive(service.isLegacyPPPLoggingEnabled()));
                    result.add("primaryMacAddress", text(service.getPrimaryMacAddress()));
                    result.add("primaryNetworkInterfaceName", text(service.getPrimaryNetworkInterfaceName()));
                    result.add("fileSeparator", text(service.getFileSeparator()));
                    result.add("firmwareVersion", text(service.getFirmwareVersion()));
                    result.add("internetConnectionStatus", service.getInternetConnectionStatus() == null ? JsonNull.INSTANCE
                            : new JsonPrimitive(service.getInternetConnectionStatus().toString()));
                    result.add("kuraDataDirectory", text(service.getKuraDataDirectory()));
                    result.add("kuraFrameworkConfigDirectory", text(service.getKuraFrameworkConfigDirectory()));
                    result.add("kuraHomeDirectory", text(service.getKuraHome()));
                    result.add("kuraMarketplaceCompatibilityVersion", text(service.getKuraMarketplaceCompatibilityVersion()));
                    result.add("kuraSnapshotsCount", new JsonPrimitive(service.getKuraSnapshotsCount()));
                    result.add("kuraSnapshotsDirectory", text(service.getKuraSnapshotsDirectory()));
                    result.add("kuraStyleDirectory", text(service.getKuraStyleDirectory()));
                    result.add("kuraTemporaryConfigDirectory", text(service.getKuraTemporaryConfigDirectory()));
                    result.add("kuraUserConfigDirectory", text(service.getKuraUserConfigDirectory()));
                    result.add("kuraVersion", text(service.getKuraVersion()));
                    result.add("kuraHaveWebInterface", new JsonPrimitive(Boolean.parseBoolean(service.getKuraWebEnabled())));
                    Object hasNetAdmin = service.getProperties() == null ? null : service.getProperties().get(SystemService.KEY_KURA_HAVE_NET_ADMIN);
                    result.add("kuraHaveNetAdmin", hasNetAdmin == null ? JsonNull.INSTANCE : new JsonPrimitive(Boolean.valueOf(hasNetAdmin.toString())));
                    result.add("kuraWifiTopChannel", new JsonPrimitive(service.getKuraWifiTopChannel()));
                    result.add("kuraDefaultNetVirtualDevicesConfig", text(service.getNetVirtualDevicesConfig()));
                    result.add("osgiFirmwareName", text(service.getOsgiFwName()));
                    result.add("osgiFirmwareVersion", text(service.getOsgiFwVersion()));
                    result.add("commandUser", text(service.getCommandUser()));
                    result.add("commandZipMaxUploadNumber", new JsonPrimitive(service.getFileCommandZipMaxUploadNumber()));
                    result.add("commandZipMaxUploadSize", new JsonPrimitive(service.getFileCommandZipMaxUploadSize()));
                    reply.add("result", result);
                    return reply;
                }
                case "kura.system.extendedProperties": {
                    keys(params);
                    SystemService service = system(services, frame);
                    Optional<org.eclipse.kura.system.ExtendedProperties> extended = service.getExtendedProperties();
                    if (extended == null || !extended.isPresent()) { reply.add("result", JsonNull.INSTANCE); return reply; }
                    JsonObject result = new JsonObject();
                    result.add("version", text(extended.get().getVersion(), 256));
                    JsonObject groups = new JsonObject();
                    for (org.eclipse.kura.system.ExtendedPropertyGroup group : extended.get().getPropertyGroups()) {
                        JsonObject values = new JsonObject();
                        if (group.getProperties() != null) {
                            for (Map.Entry<String, String> entry : new TreeMap<>(group.getProperties()).entrySet()) {
                                values.add(text(entry.getKey(), 512).getAsString(), text(entry.getValue()));
                            }
                        }
                        groups.add(text(group.getName(), 256).getAsString(), values);
                    }
                    result.add("extendedProperties", groups);
                    reply.add("result", result);
                    return reply;
                }
                case "kura.tamper.list": {
                    keys(params);
                    JsonArray result = new JsonArray();
                    for (Map.Entry<String, TamperDetectionService> entry : new TreeMap<>(services.tamperServices).entrySet()) {
                        result.add(tamperView(entry.getKey(), entry.getValue()));
                    }
                    reply.add("result", result);
                    return reply;
                }
                case "kura.tamper.status": {
                    keys(params, "pid");
                    String targetPid = pid(params, "pid");
                    TamperDetectionService tamper = services.tamperServices.get(targetPid);
                    if (tamper == null) { return ManagementBridge.error(frame, "NOT_FOUND"); }
                    reply.add("result", tamperView(targetPid, tamper));
                    return reply;
                }
                case "kura.keystore.list": {
                    keys(params);
                    JsonArray result = new JsonArray();
                    for (Map.Entry<String, KeystoreService> entry : new TreeMap<>(services.keystoreServices).entrySet()) {
                        JsonObject item = new JsonObject();
                        item.add("keystoreServicePid", text(entry.getKey(), 512));
                        try {
                            KeyStore ks = entry.getValue().getKeyStore();
                            item.add("type", ks == null ? JsonNull.INSTANCE : text(ks.getType(), 128));
                            item.addProperty("size", ks == null ? 0 : ks.size());
                        } catch (Exception e) {
                            item.add("type", JsonNull.INSTANCE);
                            item.addProperty("size", 0);
                            item.addProperty("unavailable", true);
                        }
                        result.add(item);
                    }
                    reply.add("result", result);
                    return reply;
                }
                case "kura.keystore.entries": {
                    keys(params, "keystoreServicePid");
                    String filterPid = params.has("keystoreServicePid") ? pid(params, "keystoreServicePid") : null;
                    if (filterPid != null && !services.keystoreServices.containsKey(filterPid)) {
                        return ManagementBridge.error(frame, "NOT_FOUND");
                    }
                    JsonArray result = new JsonArray();
                    int totalEntries = 0;
                    for (Map.Entry<String, KeystoreService> ksEntry : new TreeMap<>(services.keystoreServices).entrySet()) {
                        String ksPid = ksEntry.getKey();
                        if (filterPid != null && !filterPid.equals(ksPid)) { continue; }
                        Map<String, KeyStore.Entry> entries = ksEntry.getValue().getEntries();
                        if (entries == null) { continue; }
                        for (Map.Entry<String, KeyStore.Entry> itemEntry : new TreeMap<>(entries).entrySet()) {
                            totalEntries++;
                            if (totalEntries > MAX_COMPONENTS) { return ManagementBridge.error(frame, "RESOURCE_EXHAUSTED"); }
                            result.add(keystoreEntryView(ksPid, itemEntry.getKey(), itemEntry.getValue()));
                        }
                    }
                    reply.add("result", result);
                    return reply;
                }
                default: return ManagementBridge.error(frame, "FORBIDDEN");
            }
        } catch (ConfigurationView.Rejected e) {
            return ManagementBridge.error(frame, e.code);
        } catch (Invalid e) {
            return ManagementBridge.error(frame, "INVALID_ARGUMENT");
        } catch (KuraException e) {
            return ManagementBridge.error(frame, "KURA_UNAVAILABLE");
        } catch (Unsupported e) {
            return ManagementBridge.error(frame, "UNSUPPORTED");
        } catch (RuntimeException e) {
            return ManagementBridge.error(frame, "KURA_UNAVAILABLE");
        }
    }

    private static final class Unsupported extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private static final class Invalid extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private static ConfigurationService configuration(Services services, JsonObject frame) {
        ConfigurationService service = services.configuration;
        if (service == null) { throw new Unsupported(); }
        return service;
    }

    private static SystemService system(Services services, JsonObject frame) {
        SystemService service = services.system;
        if (service == null) { throw new Unsupported(); }
        return service;
    }

    /** The Core handler's answer to the same request the REST resource sends it. */
    private static JsonElement inventory(Services services, JsonObject frame, String resource)
            throws KuraException, ConfigurationView.Rejected {
        InventoryHandlerV1 handler = services.inventory;
        if (handler == null) { throw new Unsupported(); }
        Map<String, Object> properties = new HashMap<>();
        properties.put(RequestHandlerMessageConstants.ARGS_KEY.value(), List.of(resource));
        KuraPayload payload = new KuraPayload();
        payload.setBody(new byte[0]);
        KuraMessage response = handler.doGet(null, new KuraMessage(payload, properties));
        if (response == null || !(response.getPayload() instanceof KuraResponsePayload)) { throw new IllegalStateException("no inventory answer"); }
        KuraResponsePayload body = (KuraResponsePayload) response.getPayload();
        byte[] raw = body.getBody();
        if (body.getResponseCode() != KuraResponsePayload.RESPONSE_CODE_OK) { throw new IllegalStateException("inventory refused"); }
        if (raw == null || raw.length == 0) { throw new IllegalStateException("empty inventory"); }
        if (raw.length > MAX_INVENTORY_BYTES) { throw new ConfigurationView.Rejected("RESOURCE_EXHAUSTED"); }
        return JsonParser.parseString(new String(raw, StandardCharsets.UTF_8));
    }

    private static void keys(JsonObject params, String... allowed) {
        for (String key : params.keySet()) {
            if (!List.of(allowed).contains(key)) { throw new Invalid(); }
        }
    }

    private static String pid(JsonObject params, String name) throws ConfigurationView.Rejected {
        if (!params.has(name) || !params.get(name).isJsonPrimitive() || !params.getAsJsonPrimitive(name).isString()) {
            throw new Invalid();
        }
        String value = params.get(name).getAsString();
        if (value.isBlank() || value.length() > 512 || value.codePoints().anyMatch(Character::isISOControl)) {
            throw new Invalid();
        }
        return value;
    }

    private static String locale(JsonObject params) {
        if (!params.has("locale")) { return "en"; }
        if (!params.get("locale").isJsonPrimitive() || !params.getAsJsonPrimitive("locale").isString()) { throw new Invalid(); }
        String locale = params.get("locale").getAsString();
        if (!locale.equals("en") && !locale.equals("zh")) { throw new Invalid(); }
        return locale;
    }

    private static JsonArray sorted(String[] values) throws ConfigurationView.Rejected {
        java.util.Arrays.sort(values);
        JsonArray result = new JsonArray();
        for (String value : values) { result.add(text(value)); }
        return result;
    }

    private static JsonElement text(String value) throws ConfigurationView.Rejected { return text(value, 16384); }

    private static JsonElement text(String value, int limit) throws ConfigurationView.Rejected {
        if (value == null) { return JsonNull.INSTANCE; }
        if (value.length() > limit || value.getBytes(StandardCharsets.UTF_8).length > limit) { throw new ConfigurationView.Rejected("RESOURCE_EXHAUSTED"); }
        return new JsonPrimitive(value);
    }

    private static JsonObject tamperView(String pid, TamperDetectionService service)
            throws KuraException, ConfigurationView.Rejected {
        JsonObject item = new JsonObject();
        item.add("pid", text(pid, 512));
        item.add("displayName", text(service.getDisplayName(), 512));
        TamperStatus status = service.getTamperStatus();
        item.addProperty("tampered", status != null && status.isDeviceTampered());
        JsonObject props = new JsonObject();
        if (status != null && status.getProperties() != null) {
            for (Map.Entry<String, TypedValue<?>> entry : new TreeMap<>(status.getProperties()).entrySet()) {
                TypedValue<?> tv = entry.getValue();
                Object val = tv == null ? null : tv.getValue();
                String key = text(entry.getKey(), 256).getAsString();
                if (val == null) { props.add(key, JsonNull.INSTANCE); }
                else if (val instanceof Boolean) { props.addProperty(key, (Boolean) val); }
                else if (val instanceof Number) { props.addProperty(key, (Number) val); }
                else if (val instanceof byte[]) { props.addProperty(key, ((byte[]) val).length + " bytes"); }
                else { props.add(key, text(String.valueOf(val), 4096)); }
            }
        }
        item.add("properties", props);
        return item;
    }

    /** Metadata-only projection of a keystore entry; never exposes private or secret key material. */
    private static JsonObject keystoreEntryView(String keystorePid, String alias, KeyStore.Entry entry)
            throws ConfigurationView.Rejected {
        JsonObject item = new JsonObject();
        item.add("keystoreServicePid", text(keystorePid, 512));
        item.add("alias", text(alias, 512));
        Certificate cert = null;
        if (entry instanceof KeyStore.PrivateKeyEntry) {
            item.addProperty("type", "KEY_PAIR");
            cert = ((KeyStore.PrivateKeyEntry) entry).getCertificate();
        } else if (entry instanceof KeyStore.TrustedCertificateEntry) {
            item.addProperty("type", "TRUSTED_CERTIFICATE");
            cert = ((KeyStore.TrustedCertificateEntry) entry).getTrustedCertificate();
        } else if (entry instanceof KeyStore.SecretKeyEntry) {
            item.addProperty("type", "SECRET_KEY");
            var key = ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            if (key != null && key.getAlgorithm() != null) {
                item.add("algorithm", text(key.getAlgorithm(), 128));
            }
        } else {
            item.addProperty("type", "UNKNOWN");
        }
        if (cert instanceof X509Certificate) {
            X509Certificate x509 = (X509Certificate) cert;
            item.add("subjectDN", text(x509.getSubjectX500Principal().getName(), 1024));
            item.add("issuerDN", text(x509.getIssuerX500Principal().getName(), 1024));
            item.add("signatureAlgorithm", text(x509.getSigAlgName(), 128));
            if (x509.getPublicKey() != null && x509.getPublicKey().getAlgorithm() != null) {
                item.add("algorithm", text(x509.getPublicKey().getAlgorithm(), 128));
            }
            if (x509.getNotBefore() != null) {
                item.addProperty("startDate", x509.getNotBefore().toInstant().toString());
            }
            if (x509.getNotAfter() != null) {
                item.addProperty("expirationDate", x509.getNotAfter().toInstant().toString());
            }
        }
        return item;
    }
}
