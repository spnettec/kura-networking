// SPDX-License-Identifier: EPL-2.0
package org.eclipse.kura.management.bridge;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import org.osgi.framework.FrameworkUtil;

/** Optional local UI provider. Only this bridge supplies remote authorizations. */
final class WorkspaceCommands {
    static final List<String> METHODS = List.of("kura.workspace.directory", "kura.workspace.detail",
            "kura.workspace.topology", "kura.workspace.properties", "kura.workspace.delta");
    static final List<String> EXCHANGE = List.of("kura.workspace.exchange", "kura.workspace.apply");
    private static final Path FILES = Path.of("/etc/kura/management-exchange.pids");
    private static final Path COMPONENTS = Path.of("/etc/kura/management-configuration-update.pids");
    static final List<String> IO = List.of("kura.workspace.sample", "kura.workspace.activity", "kura.workspace.write");
    private static final Path POINTS = Path.of("/etc/kura/management-point-write.pids");
    static final String GRAPH = "org.eclipse.kura.wire.graph.WireGraphService";
    private static final Path POLICY = Path.of("/etc/kura/management-workspace-update.pids");

    private WorkspaceCommands() {}

    // The workspace policy is separate from the generic component allowlist.
    // One literal PID per line. Never authorize a wildcard or a partial file.
    static Set<String> parse(byte[] bytes) throws java.io.IOException {
        if (bytes == null) return Set.of();
        var ids = new java.util.HashSet<String>();
        var text = StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString();
        for (String pid : text.lines().toList()) {
            if (pid.isBlank() || !pid.equals(pid.strip()) || pid.contains("*")
                    || pid.getBytes(StandardCharsets.UTF_8).length > 512
                    || pid.codePoints().anyMatch(Character::isISOControl) || !ids.add(pid) || ids.size() > 8192) {
                throw new IllegalArgumentException("Invalid workspace policy");
            }
        }
        return ids;
    }

    static boolean allowed(String method, JsonObject params, Set<String> pids) {
        return switch (method) {
        case "kura.workspace.delta", "kura.workspace.topology" -> pids.contains(GRAPH);
        case "kura.workspace.properties", "kura.workspace.detail" ->
            params.has("pid") && params.get("pid").isJsonPrimitive() && params.get("pid").getAsJsonPrimitive().isString()
            && !GRAPH.equals(params.get("pid").getAsString()) && pids.contains(params.get("pid").getAsString());
        default -> false;
        };
    }

    private static Set<String> policy(Path path) {
        try {
            return parse(AgentPeerPolicy.readOptionalRootFile(path, 512 * 1024));
        } catch (Exception unsafePolicy) {
            return Set.of();
        }
    }

    static Set<String> fileAccess(Set<String> workspace, Set<String> ordinary, Set<String> files) {
        var granted = new java.util.TreeSet<>(files);
        granted.removeIf(pid -> !workspace.contains(pid) && !ordinary.contains(pid));
        return granted;
    }

    static boolean pointsAllowed(JsonObject params, Set<String> workspace, Set<String> points) {
        if (!allowed("kura.workspace.detail", params, workspace) || !params.has("driver")
                || !params.get("driver").isJsonPrimitive() || !params.get("driver").getAsJsonPrimitive().isString()) return false;
        String asset = params.get("pid").getAsString();
        String driver = params.get("driver").getAsString();
        return !asset.equals(driver) && workspace.contains(driver) && points.contains(driver) && points.contains(asset);
    }

    @SuppressWarnings("unchecked")
    static JsonObject handle(JsonObject frame) {
        String method = frame.get("method").getAsString();
        boolean point = method.equals("kura.workspace.write");
        boolean write = method.equals("kura.workspace.apply") || point || method.equals("kura.workspace.properties") || method.equals("kura.workspace.delta");
        boolean sent = false;
        try {
            if ((!METHODS.contains(method) && !IO.contains(method) && !EXCHANGE.contains(method)) || !frame.has("params") || !frame.get("params").isJsonObject()) {
                return ManagementBridge.error(frame, "INVALID_ARGUMENT");
            }
            JsonObject params = frame.getAsJsonObject("params");
            // Re-read the protected file for each request, including after revocation.
            Set<String> pids = policy(POLICY);
            boolean writable = point ? pointsAllowed(params, pids, policy(POINTS)) : allowed(method, params, pids);
            if (method.equals("kura.workspace.sample") && !allowed("kura.workspace.detail", params, pids))
                return ManagementBridge.error(frame, "FORBIDDEN");
            if (EXCHANGE.contains(method)) {
                var access = fileAccess(pids, policy(COMPONENTS), policy(FILES));
                if (access.isEmpty()) return ManagementBridge.error(frame, "FORBIDDEN");
                var ids = new com.google.gson.JsonArray();
                access.forEach(ids::add);
                params.add("allowed", ids);
                writable = true;
            }
            if (write && !writable) return ManagementBridge.error(frame, "FORBIDDEN");
            var context = FrameworkUtil.getBundle(ManagementBridge.class).getBundleContext();
            var refs = context.getServiceReferences(BiFunction.class, "(kura.management.workspace=v1)");
            if (refs.size() != 1) return ManagementBridge.error(frame, "UNSUPPORTED");
            var ref = refs.iterator().next();
            if (!"org.eclipse.kura.management.local".equals(ref.getBundle().getSymbolicName())) {
                return ManagementBridge.error(frame, "UNSUPPORTED");
            }
            var provider = (BiFunction<String,String,String>) context.getService(ref);
            if (provider == null) return ManagementBridge.error(frame, "UNSUPPORTED");
            try {
                sent = true;
                String body = provider.apply(method, params.toString());
                if (body.getBytes(StandardCharsets.UTF_8).length > FrameCodec.MAX_FRAME - 8192) {
                    return ManagementBridge.error(frame, write ? "OUTCOME_UNKNOWN" : "RESOURCE_EXHAUSTED");
                }
                JsonObject result = JsonParser.parseString(body).getAsJsonObject();
                if (result.has("error")) {
                    String code = result.get("error").getAsString();
                    return ManagementBridge.error(frame, "RESULT_UNKNOWN".equals(code) ? "OUTCOME_UNKNOWN" : code);
                }
                if (method.equals("kura.workspace.detail") && result.has("item"))
                    result.addProperty("pointWrite", writable && pointsAllowed(result.getAsJsonObject("item"), pids, policy(POINTS)));
                if (!writable) result.remove("revision");
                var reply = ManagementBridge.response(frame);
                reply.add("result", result);
                return reply;
            } finally {
                context.ungetService(ref);
            }
        } catch (Exception unavailable) {
            return ManagementBridge.error(frame, sent && write ? "OUTCOME_UNKNOWN" : "KURA_UNAVAILABLE");
        }
    }
}
