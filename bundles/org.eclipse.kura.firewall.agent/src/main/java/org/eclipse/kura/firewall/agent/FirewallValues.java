package org.eclipse.kura.firewall.agent;

import java.math.BigInteger;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

/** Detached JDK values at the public API boundary; never round a revision through double. */
final class FirewallValues {
    private static final int MAX_DEPTH = 24;
    private static final int MAX_VALUES = 16384;

    private FirewallValues() { }

    static JsonObject json(Map<String, Object> value) {
        if (value == null) { throw new IllegalArgumentException(); }
        return encode(value, 0, new int[] { MAX_VALUES }).getAsJsonObject();
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(JsonObject value) {
        return (Map<String, Object>) decode(value, 0, new int[] { MAX_VALUES });
    }

    private static void count(int depth, int[] budget) {
        if (depth > MAX_DEPTH || --budget[0] < 0) { throw new IllegalArgumentException(); }
    }

    private static JsonElement encode(Object value, int depth, int[] budget) {
        count(depth, budget);
        if (value == null) { return JsonNull.INSTANCE; }
        if (value instanceof String) { return new JsonPrimitive((String) value); }
        if (value instanceof Boolean) { return new JsonPrimitive((Boolean) value); }
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long
                || value instanceof BigInteger) { return new JsonPrimitive((Number) value); }
        if (value instanceof BigDecimal) {
            return new JsonPrimitive(((BigDecimal) value).toBigIntegerExact());
        }
        if (value instanceof Map) {
            JsonObject object = new JsonObject();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!(entry.getKey() instanceof String)) { throw new IllegalArgumentException(); }
                object.add((String) entry.getKey(), encode(entry.getValue(), depth + 1, budget));
            }
            return object;
        }
        if (value instanceof List) {
            JsonArray array = new JsonArray();
            for (Object item : (List<?>) value) { array.add(encode(item, depth + 1, budget)); }
            return array;
        }
        // Arbitrary objects, floating-point revisions and arrays are not the public contract.
        throw new IllegalArgumentException();
    }

    private static Object decode(JsonElement value, int depth, int[] budget) {
        count(depth, budget);
        if (value.isJsonNull()) { return null; }
        if (value.isJsonObject()) {
            Map<String, Object> result = new LinkedHashMap<>();
            for (Map.Entry<String, JsonElement> entry : value.getAsJsonObject().entrySet()) {
                result.put(entry.getKey(), decode(entry.getValue(), depth + 1, budget));
            }
            return result;
        }
        if (value.isJsonArray()) {
            List<Object> result = new ArrayList<>();
            for (JsonElement item : value.getAsJsonArray()) { result.add(decode(item, depth + 1, budget)); }
            return result;
        }
        JsonPrimitive primitive = value.getAsJsonPrimitive();
        if (primitive.isBoolean()) { return primitive.getAsBoolean(); }
        if (primitive.isString()) { return primitive.getAsString(); }
        BigInteger integer = primitive.getAsBigDecimal().toBigIntegerExact();
        return integer.bitLength() < 64 ? integer.longValue() : integer;
    }
}
