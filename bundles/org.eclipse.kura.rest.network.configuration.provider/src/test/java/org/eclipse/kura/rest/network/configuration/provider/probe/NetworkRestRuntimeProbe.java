package org.eclipse.kura.rest.network.configuration.provider.probe;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.net.transaction.NetworkTransactionService;
import org.eclipse.kura.net.transaction.NetworkTransactionException;
import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;

import com.google.gson.Gson;

/** Test-only fixture. Never packaged in the product bundle or used outside the isolated IDEA runtime. */
public final class NetworkRestRuntimeProbe implements BundleActivator {
    private static final String REST_PID = "org.eclipse.kura.internal.rest.provider.RestService";
    private volatile boolean finish;
    private Thread worker;

    @Override public void start(BundleContext context) {
        this.worker = new Thread(() -> run(context), "network-rest-runtime-probe");
        this.worker.setDaemon(true);
        this.worker.start();
    }
    @Override public void stop(BundleContext context) throws Exception {
        this.finish = true;
        this.worker.interrupt();
        this.worker.join(10000);
    }

    private static Object field(Object object, String name) throws Exception {
        Field field = object.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(object);
    }
    private static Object invoke(Object object, String name) throws Exception {
        return object.getClass().getMethod(name).invoke(object);
    }
    private static void host(Object connector, String value) throws Exception {
        connector.getClass().getMethod("setHost", String.class).invoke(connector, value);
    }
    private static void report(Path path, Map<String, Object> value) throws Exception {
        Path temporary = path.resolveSibling(path.getFileName() + ".tmp");
        Files.writeString(temporary, new Gson().toJson(value));
        Files.move(temporary, path, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    private void run(BundleContext context) {
        Path output = Path.of(System.getProperty("kura.network.rest.probe.output"));
        Path finishFile = Path.of(System.getProperty("kura.network.rest.probe.finish"));
        ConfigurationService configuration = null;
        Map<String, Object> original = null;
        Object connector = null;
        String originalHost = null;
        ServiceReference<?> httpReference = null;
        ServiceReference<ConfigurationService> configReference = null;
        ServiceReference<NetworkTransactionService> networkReference = null;
        String error = null;
        String stage = "isolated-home";
        String errorCode = "";
        boolean policyChanged = false;
        boolean publicApiRegistered = false;
        try {
            Path home = Path.of(System.getProperty("kura.home")).toAbsolutePath().normalize();
            Path expected = Path.of(System.getProperty("kura.network.rest.probe.home")).toAbsolutePath().normalize();
            if (!home.equals(expected) || !home.endsWith(Path.of(".phase1-dev/kura-home"))) {
                throw new IllegalStateException("isolated home required");
            }
            stage = "services";
            long deadline = System.currentTimeMillis() + 60000;
            while (!this.finish && System.currentTimeMillis() < deadline) {
                configReference = context.getServiceReference(ConfigurationService.class);
                networkReference = context.getServiceReference(NetworkTransactionService.class);
                ServiceReference<?>[] http = context.getAllServiceReferences(null,
                        "(component.name=org.eclipse.kura.http.server.manager.HttpService)");
                if (configReference != null && networkReference != null && http != null && http.length > 0) {
                    httpReference = http[0]; break;
                }
                Thread.sleep(100);
            }
            if (httpReference == null || configReference == null || networkReference == null) {
                throw new IllegalStateException("services unavailable");
            }
            configuration = context.getService(configReference);
            stage = "original-policy";
            ComponentConfiguration rest;
            while ((rest = configuration.getComponentConfiguration(REST_PID)) == null
                    && System.currentTimeMillis() < deadline) { Thread.sleep(100); }
            if (rest == null) { throw new IllegalStateException("REST component not registered"); }
            original = new HashMap<>(rest.getConfigurationProperties());
            if (!Arrays.deepEquals(new Integer[] { 443, 4443 }, (Object[]) original.get("allowed.ports"))) {
                throw new IllegalStateException("unexpected original REST policy");
            }
            NetworkTransactionService network = context.getService(networkReference);
            stage = "public-view";
            Map<String, Object> view;
            while (true) {
                try { view = network.getNetworkView(); break; }
                catch (NetworkTransactionException e) {
                    // The public facade registers before its optional dynamic UDS reference is bound.
                    // Only observation is retried; never retry a prepare or action.
                    if (!"AGENT_UNAVAILABLE".equals(e.getCode()) || System.currentTimeMillis() >= deadline) { throw e; }
                    Thread.sleep(100);
                }
            }
            if (!Long.valueOf(1).equals(view.get("schemaVersion"))) {
                throw new IllegalStateException("public network schema");
            }
            publicApiRegistered = true;
            stage = "loopback";
            Object http = context.getService(httpReference);
            Object server = null;
            while (server == null && System.currentTimeMillis() < deadline) {
                Object holder = field(http, "jettyServerHolder");
                if (holder != null) { server = field(holder, "server"); }
                if (server == null) { Thread.sleep(100); }
            }
            if (server == null) { throw new IllegalStateException("HTTP server not initialized"); }
            while (connector == null && System.currentTimeMillis() < deadline) {
                for (Object candidate : (Object[]) invoke(server, "getConnectors")) {
                    if (Integer.valueOf(18080).equals(invoke(candidate, "getLocalPort"))) {
                        if (connector != null) { throw new IllegalStateException("ambiguous connector"); }
                        connector = candidate;
                    }
                }
                if (connector == null) { Thread.sleep(100); }
            }
            if (connector == null) { throw new IllegalStateException("isolated port missing"); }
            originalHost = (String) invoke(connector, "getHost");
            // Restrict the actual listener before adding the test port to the REST policy.
            // This reflection is a test fixture, not a supported production management API.
            invoke(connector, "stop"); host(connector, "127.0.0.1"); invoke(connector, "start");
            if (!"127.0.0.1".equals(invoke(connector, "getHost"))) { throw new IllegalStateException("loopback bind failed"); }
            stage = "temporary-policy";
            Map<String, Object> temporary = new HashMap<>(original);
            temporary.put("allowed.ports", new Integer[] { 18080 });
            policyChanged = true;
            configuration.updateConfiguration(REST_PID, temporary, false);
            report(output, Map.of("status", "ready", "publicApiRegistered", true,
                    "loopbackOnly", true, "port", 18080, "originalPorts", original.get("allowed.ports")));
            deadline = System.currentTimeMillis() + 180000;
            while (!this.finish && !Files.exists(finishFile) && System.currentTimeMillis() < deadline) { Thread.sleep(100); }
        } catch (InterruptedException e) {
            // A stop still restores the policy before releasing the loopback restriction.
        } catch (Exception e) {
            error = e.getClass().getSimpleName();
            if (e instanceof NetworkTransactionException) { errorCode = ((NetworkTransactionException) e).getCode(); }
        }
        finally {
            try {
                if (configuration != null && original != null) {
                    if (policyChanged) { configuration.updateConfiguration(REST_PID, original, false); }
                    Object restored = configuration.getComponentConfiguration(REST_PID).getConfigurationProperties().get("allowed.ports");
                    if (!Arrays.deepEquals((Object[]) original.get("allowed.ports"), (Object[]) restored)) {
                        throw new IllegalStateException("REST policy restore failed");
                    }
                }
                if (connector != null) {
                    invoke(connector, "stop"); host(connector, originalHost); invoke(connector, "start");
                }
                report(output, error == null
                        ? Map.of("status", "restored", "publicApiRegistered", publicApiRegistered,
                                "restPolicyRestored", original != null, "policyChanged", policyChanged)
                        : Map.of("status", "failed", "error", error, "errorCode", errorCode, "stage", stage,
                                "restPolicyRestored", original != null, "policyChanged", policyChanged));
            } catch (Exception e) {
                try { report(output, Map.of("status", "failed", "restPolicyRestored", false,
                        "error", e.getClass().getSimpleName())); } catch (Exception ignored) { }
            }
            if (httpReference != null) { context.ungetService(httpReference); }
            if (configReference != null) { context.ungetService(configReference); }
            if (networkReference != null) { context.ungetService(networkReference); }
        }
    }
}
