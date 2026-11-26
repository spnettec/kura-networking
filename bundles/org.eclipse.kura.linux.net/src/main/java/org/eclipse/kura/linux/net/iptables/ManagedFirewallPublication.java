/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.iptables;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.eclipse.kura.linux.net.util.PendingNetworkOperation;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

final class ManagedFirewallPublication {
    private static final Path RULES = Path.of("/var/lib/kura-legacy-firewall/rules");
    private static final int MODEL_LIMIT = 256 * 1024;
    private static final int RECORD_LIMIT = 4 * 1024 * 1024;
    private static final List<String> TOKEN = List.of("operationId", "rootScope", "requestSha256", "wireSha256");
    private final String family;
    private final Path directory;
    private final Path target;

    ManagedFirewallPublication(IptablesConfig config) throws IOException {
        this.family = switch (config.getIptablesCommand()) {
        case "iptables" -> "ipv4";
        case "ip6tables" -> "ipv6";
        default -> throw new IOException("Unsupported firewall family");
        };
        this.directory = RULES.resolve("publication-sender");
        this.target = Path.of(config.getFirewallConfigFileName()).toAbsolutePath();
    }

    static boolean enabled() throws IOException {
        String value = System.getenv("KURA_MANAGED_FIREWALL_PUBLICATION");
        if (value != null && !"1".equals(value)) {
            throw new IOException("Invalid managed firewall publication setting");
        }
        return value != null;
    }

    private static byte[] bytes(JsonObject object) {
        return object.toString().getBytes(UTF_8);
    }

    private static String hash(byte[] raw) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }

    private static String field(JsonObject object, String key) throws IOException {
        if (!object.has(key) || !object.get(key).isJsonPrimitive() || !object.get(key).getAsJsonPrimitive().isString()) {
            throw new IOException("Missing firewall response field " + key);
        }
        return object.get(key).getAsString();
    }

    private static JsonObject control(String action) {
        var request = new JsonObject();
        request.addProperty("schema", 1);
        request.addProperty("action", action);
        return request;
    }

    private static JsonObject query(JsonObject request) throws IOException {
        try (var socket = new FirewallPublicationSocket()) {
            return socket.exchange(bytes(request));
        }
    }

    private static String scope() throws IOException {
        var response = query(control("scope"));
        String scope = field(response, "rootScope");
        if (!"SCOPE".equals(field(response, "state")) || !scope.matches("[0-9a-f]{64}")) {
            throw new IOException("Unpaired firewall publication Root");
        }
        return scope;
    }

    private static byte[] model(Path file) throws IOException {
        if (!PreparedFirewallRules.hasRulesAt(file)) {
            throw new IOException("No previous firewall model at " + file);
        }
        try (var input = Files.newInputStream(file, NOFOLLOW_LINKS)) {
            byte[] raw = input.readNBytes(MODEL_LIMIT + 1);
            if (raw.length == 0 || raw.length > MODEL_LIMIT || !Arrays.equals(raw, new String(raw, UTF_8).getBytes(UTF_8))) {
                throw new IOException("Invalid saved firewall model");
            }
            return raw;
        }
    }

    void initialize(PreparedFirewallRules staged) throws IOException {
        publish(staged, null, true, () -> {});
    }

    void publish(PreparedFirewallRules staged, Path forwarding, Runnable onDispatch) throws IOException {
        publish(staged, forwarding, false, onDispatch);
    }

    private void publish(PreparedFirewallRules staged, Path forwarding, boolean initialize, Runnable onDispatch)
            throws IOException {
        try (var sender = new PendingNetworkOperation(this.directory, RECORD_LIMIT)) {
            if (sender.pending() != null) {
                throw new IOException("An original firewall operation requires reconciliation");
            }
            staged.verifyTarget();
            boolean present = PreparedFirewallRules.hasRulesAt(this.target);
            if (present == initialize) {
                throw new IOException(initialize ? "An existing firewall model cannot be initialized"
                        : "The managed firewall model has not been initialized");
            }
            byte[] candidate = model(staged.stagedPath());
            byte[] saved = present ? model(this.target) : null;
            var change = new JsonObject();
            change.addProperty("family", this.family);
            change.addProperty("previous", present ? new String(saved, UTF_8) : "");
            change.addProperty("candidate", new String(candidate, UTF_8));
            var changes = new JsonArray();
            changes.add(change);
            var request = new JsonObject();
            request.addProperty("schema", forwarding == null ? 1 : 2);
            if (initialize) {
                request.addProperty("initialize", true);
            }
            if (forwarding != null) {
                String value = Files.readString(forwarding).strip();
                if (!Set.of("0", "1").contains(value)) {
                    throw new IOException("Unexpected kernel forwarding state");
                }
                var identity = Files.readAttributes(Path.of("/proc/self/ns/net"), "unix:dev,ino");
                var namespace = new JsonArray();
                namespace.add((Number) identity.get("dev"));
                namespace.add((Number) identity.get("ino"));
                var transition = new JsonObject();
                transition.addProperty("family", this.family);
                transition.addProperty("before", "1".equals(value));
                transition.add("namespace", namespace);
                request.add("forwarding", transition);
                request.addProperty("restoreForwardingOnBoot", true);
            }
            request.addProperty("operationId", UUID.randomUUID().toString());
            request.addProperty("rootScope", scope());
            request.add("changes", changes);
            byte[] raw = bytes(request);
            try (var socket = new FirewallPublicationSocket()) {
                var prepared = socket.exchange(raw);
                String wire = field(prepared, "wireSha256");
                if (!"PREPARED".equals(field(prepared, "state")) || !wire.matches("[0-9a-f]{64}")
                        || !hash(raw).equals(field(prepared, "requestSha256"))
                        || !request.get("operationId").equals(prepared.get("operationId"))
                        || !request.get("rootScope").equals(prepared.get("rootScope"))) {
                    throw new IOException("Unpaired firewall publication plan");
                }
                var token = new JsonObject();
                TOKEN.forEach(key -> token.add(key, prepared.get(key)));
                var record = new JsonObject();
                record.add("request", request);
                record.add("token", token);
                record.addProperty("target", this.target.toString());
                record.addProperty("previousPresent", present);
                byte[] intent = bytes(record);
                staged.verifyTarget();
                sender.begin(intent);
                onDispatch.run();
                var outcome = socket.exchange(bytes(token));
                terminal(outcome, token, request, sender, intent);
                staged.publishIfChanged(saved, candidate);
                sender.finish(intent);
            }
        }
    }

    private static void terminal(JsonObject result, JsonObject token, JsonObject request, PendingNetworkOperation sender,
            byte[] intent) throws IOException {
        String state = field(result, "state");
        if (!Set.of("APPLIED", "UNCHANGED", "REJECTED").contains(state)) {
            throw new IOException("Unresolved original firewall operation: " + state);
        }
        for (String key : TOKEN) {
            if (!field(token, key).equals(field(result, key))) {
                throw new IOException("Unpaired original firewall result");
            }
        }
        if ("REJECTED".equals(state)) {
            sender.finish(intent);
            throw new IOException("The kernel rejected the original firewall transaction");
        }
        if (request.has("restoreForwardingOnBoot") && request.get("restoreForwardingOnBoot").getAsBoolean()
                && !field(request.getAsJsonObject("forwarding"), "family").equals(field(result, "approvedBootFamily"))) {
            throw new IOException("Missing original boot forwarding approval");
        }
        if (request.has("forwarding") && !(result.has("forwardingEnabled")
                && result.get("forwardingEnabled").isJsonPrimitive()
                && result.getAsJsonPrimitive("forwardingEnabled").isBoolean()
                && result.get("forwardingEnabled").getAsBoolean())) {
            throw new IOException("Missing original kernel forwarding readback");
        }
    }

    void recover() throws IOException {
        if (Files.notExists(this.directory, NOFOLLOW_LINKS)) {
            return;
        }
        try (var sender = new PendingNetworkOperation(this.directory, RECORD_LIMIT)) {
            byte[] intent = sender.pending();
            if (intent == null) {
                return;
            }
            var record = JsonParser.parseString(new String(intent, UTF_8)).getAsJsonObject();
            var request = record.getAsJsonObject("request");
            var token = record.getAsJsonObject("token");
            var change = request.getAsJsonArray("changes").get(0).getAsJsonObject();
            String owner = field(change, "family");
            if (!Set.of("ipv4", "ipv6").contains(owner)) {
                throw new IOException("Invalid original firewall family");
            }
            if (!this.family.equals(owner)) {
                return;
            }
            if (!this.target.toString().equals(field(record, "target")) || !hash(bytes(request)).equals(field(token, "requestSha256"))
                    || !request.get("rootScope").equals(token.get("rootScope")) || !request.get("operationId").equals(token.get("operationId"))
                    || !scope().equals(field(token, "rootScope"))) {
                throw new IOException("Unpaired original firewall sender");
            }
            var query = control("outcome");
            for (String key : List.of("operationId", "rootScope", "requestSha256")) {
                query.add(key, token.get(key));
            }
            terminal(query(query), token, request, sender, intent);
            byte[] candidate = field(change, "candidate").getBytes(UTF_8);
            boolean present = PreparedFirewallRules.hasRulesAt(this.target);
            byte[] saved = present ? model(this.target) : null;
            if (!Arrays.equals(saved, candidate)) {
                if (present != record.get("previousPresent").getAsBoolean()
                        || present && !Arrays.equals(saved, field(change, "previous").getBytes(UTF_8))) {
                    throw new IOException("Saved firewall rules changed during recovery");
                }
                try (var staged = PreparedFirewallRules.stage(this.target, candidate)) {
                    staged.publish();
                }
            }
            sender.finish(intent);
        }
    }
}
