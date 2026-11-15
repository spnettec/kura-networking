/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.eclipse.kura.configuration.RecoveryVerificationService;

/** Exact bounded read contract; never accepts expected business values or a completion action. */
final class RecoveryVerificationCommand {
    private static final Gson JSON = new Gson();
    static JsonObject read(RecoveryVerificationService service, JsonObject params) throws Exception {
        return JSON.toJsonTree(service.verify(challenge(params))).getAsJsonObject();
    }
    static RecoveryVerificationService.Challenge challenge(JsonObject params) {
        var required=Set.of("recoveryId", "snapshotSha256", "nonce", "componentPids", "checkIds");
        var allowed=new java.util.HashSet<>(required);allowed.add("additionalSelfPids");
        if (!params.keySet().containsAll(required) || !allowed.containsAll(params.keySet())) {
            throw new IllegalArgumentException();
        }
        var challenge = new RecoveryVerificationService.Challenge(text(params, "recoveryId"),
                text(params, "snapshotSha256"), text(params, "nonce"), names(params, "componentPids"), names(params, "checkIds"),
                params.has("additionalSelfPids")?names(params,"additionalSelfPids"):List.of());
        if (!challenge.recoveryId().matches("rec-[0-9a-f-]{36}") || !challenge.snapshotSha256().matches("[0-9a-f]{64}")
                || !challenge.nonce().matches("[0-9a-f]{64}")) { throw new IllegalArgumentException(); }
        return challenge;
    }
    private static String text(JsonObject params, String key) {
        var value = params.get(key);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) { throw new IllegalArgumentException(); }
        return value.getAsString();
    }
    static List<String> names(JsonObject params, String key) {
        var value = params.get(key);
        if (!value.isJsonArray()) { throw new IllegalArgumentException(); }
        JsonArray array = value.getAsJsonArray();
        if ((array.isEmpty() && !key.equals("additionalSelfPids") && !key.equals("materializedSelfPids")) || array.size() > 32) { throw new IllegalArgumentException(); }
        List<String> result = new ArrayList<>();
        for (var item : array) {
            if (!item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString()) { throw new IllegalArgumentException(); }
            String name = item.getAsString();
            if (name.isBlank() || name.length() > 512 || name.chars().anyMatch(Character::isISOControl) || result.contains(name)) {
                throw new IllegalArgumentException();
            }
            result.add(name);
        }
        return List.copyOf(result);
    }
}
