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

    @SuppressWarnings("unchecked")
    static JsonObject handle(JsonObject frame) {
        String method = frame.get("method").getAsString();
        boolean write = method.equals("kura.workspace.properties") || method.equals("kura.workspace.delta");
        boolean sent = false;
        try {
            if (!METHODS.contains(method) || !frame.has("params") || !frame.get("params").isJsonObject()) {
                return ManagementBridge.error(frame, "INVALID_ARGUMENT");
            }
            JsonObject params = frame.getAsJsonObject("params");
            // Re-read the protected file for each request, including after revocation.
            Set<String> pids;
            try {
                pids = parse(AgentPeerPolicy.readOptionalRootFile(POLICY, 512 * 1024));
            } catch (Exception unsafePolicy) {
                pids = Set.of();
            }
            boolean writable = allowed(method, params, pids);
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
                if (result.has("error")) return ManagementBridge.error(frame, result.get("error").getAsString());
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
