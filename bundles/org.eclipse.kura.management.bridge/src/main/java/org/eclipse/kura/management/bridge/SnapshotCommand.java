/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.management.bridge;

import java.nio.charset.StandardCharsets;
import java.util.Set;

import com.google.gson.JsonObject;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.KuraPartialSuccessException;
import org.eclipse.kura.configuration.ConfigurationRevisionService.Reason;
import org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected;
import org.eclipse.kura.configuration.ConfigurationService;

/** Explicit snapshot save/rollback. Confirmed system network is never rewound. */
final class SnapshotCommand {
    private SnapshotCommand() { }

    static JsonObject save(ConfigurationService service, JsonObject params) throws Exception {
        long expected = expectedLatest(params, Set.of("expectedLatestId", "expiresAtUnixMs"));
        deadline(params);
        long latest = latest(service);
        if (latest != expected) { throw new Rejected(Reason.CONFLICT); }
        deadline(params);
        long id = service.snapshot();
        if (id <= latest) { throw new IllegalStateException("snapshot id did not advance"); }
        return receipt("saved", id, latest);
    }

    static JsonObject rollback(ConfigurationService service, JsonObject params) throws Exception {
        if (params == null || !params.keySet().equals(Set.of("snapshotId", "expectedLatestId", "expiresAtUnixMs"))
                || params.toString().getBytes(StandardCharsets.UTF_8).length > 16384) {
            throw new Rejected(Reason.INVALID_ARGUMENT);
        }
        long expected = id(params.get("expectedLatestId"), true);
        long target = id(params.get("snapshotId"), false);
        deadline(params);
        if (target == expected) { throw new Rejected(Reason.INVALID_ARGUMENT); }
        Set<Long> ids = service.getSnapshots();
        long latest = ids.stream().mapToLong(Long::longValue).max().orElse(0);
        if (latest != expected) { throw new Rejected(Reason.CONFLICT); }
        if (!ids.contains(target)) { throw new Rejected(Reason.NOT_FOUND); }
        deadline(params);
        service.rollback(target);
        return receipt("rolledBack", target, latest);
    }

    static String classify(Exception e) {
        if (e instanceof KuraPartialSuccessException) { return "OUTCOME_UNKNOWN"; }
        if (e instanceof KuraException kura) {
            if (kura.getCode() == KuraErrorCode.CONFIGURATION_SNAPSHOT_NOT_FOUND) { return "NOT_FOUND"; }
            String message = kura.getMessage() == null ? "" : kura.getMessage();
            // Validation failed before apply. A taking/rollback failure may already have written.
            if (message.contains("SNAPSHOT_OMITS_EXTERNAL_CONFIGURATION")) { return "UNSUPPORTED"; }
        }
        return "OUTCOME_UNKNOWN";
    }

    private static JsonObject receipt(String flag, long id, long previous) {
        JsonObject result = new JsonObject();
        result.addProperty(flag, true);
        result.addProperty("snapshotId", Long.toString(id));
        result.addProperty("previousLatestId", Long.toString(previous));
        result.addProperty("networkRewound", false);
        return result;
    }

    private static long expectedLatest(JsonObject params, Set<String> keys) throws Rejected {
        if (params == null || !params.keySet().equals(keys)
                || params.toString().getBytes(StandardCharsets.UTF_8).length > 16384) {
            throw new Rejected(Reason.INVALID_ARGUMENT);
        }
        return id(params.get("expectedLatestId"), true);
    }

    private static void deadline(JsonObject params) throws Rejected, ConfigurationPatch.Expired {
        var deadline = params.get("expiresAtUnixMs");
        if (deadline == null || !deadline.isJsonPrimitive() || !deadline.getAsJsonPrimitive().isNumber()
                || !deadline.getAsString().matches("[0-9]{1,16}")) {
            throw new Rejected(Reason.INVALID_ARGUMENT);
        }
        if (deadline.getAsLong() <= System.currentTimeMillis()) { throw new ConfigurationPatch.Expired(); }
    }

    private static long id(com.google.gson.JsonElement value, boolean zeroAllowed) throws Rejected {
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()
                || !value.getAsString().matches(zeroAllowed ? "0|[1-9][0-9]{0,17}" : "[1-9][0-9]{0,17}")) {
            throw new Rejected(Reason.INVALID_ARGUMENT);
        }
        try { return Long.parseLong(value.getAsString()); }
        catch (NumberFormatException e) { throw new Rejected(Reason.INVALID_ARGUMENT); }
    }

    private static long latest(ConfigurationService service) throws KuraException {
        return service.getSnapshots().stream().mapToLong(Long::longValue).max().orElse(0);
    }
}
