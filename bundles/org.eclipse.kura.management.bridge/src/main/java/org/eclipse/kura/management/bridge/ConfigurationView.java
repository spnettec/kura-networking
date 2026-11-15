package org.eclipse.kura.management.bridge;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import java.lang.reflect.Array;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.Collection;
import java.util.regex.Pattern;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationConstraints;
import org.eclipse.kura.configuration.Password;
import org.eclipse.kura.configuration.metatype.AD;
import org.eclipse.kura.configuration.metatype.OCD;
import org.eclipse.kura.configuration.metatype.Scalar;

/** Explicit projection: never reflect/serialize arbitrary component objects or password values. */
final class ConfigurationView {
    static final int MAX_BYTES = 200 * 1024;
    private static final Pattern SENSITIVE = Pattern.compile(
            "password|passwd|secret|token|credential|private[._-]?key|api[._-]?key", Pattern.CASE_INSENSITIVE);

    static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;
        final String code;
        Rejected(String code) { super(code); this.code = code; }
    }

    private static final class Budget {
        private int remaining = MAX_BYTES;
        String text(String value) throws Rejected {
            if (value == null) { return ""; }
            int bytes = value.getBytes(StandardCharsets.UTF_8).length;
            if (bytes > 16384 || bytes > this.remaining) { throw new Rejected("RESOURCE_EXHAUSTED"); }
            this.remaining -= bytes;
            return value;
        }
    }

    private ConfigurationView() { }

    static JsonObject read(ComponentConfiguration component, String locale) throws Rejected {
        if (component == null) { throw new Rejected("NOT_FOUND"); }
        Budget budget = new Budget();
        JsonObject result = new JsonObject();
        result.addProperty("pid", budget.text(component.getPid()));
        result.addProperty("locale", locale);
        OCD definition = component.getLocalizedDefinition(locale);
        if (definition == null) { definition = component.getDefinition(); }
        Map<String, AD> attributes = new TreeMap<>();
        Map<String, AD> authority = new TreeMap<>();
        OCD base = component.getDefinition();
        if (base != null && base.getAD() != null) {
            if (base.getAD().size() > 512) { throw new Rejected("RESOURCE_EXHAUSTED"); }
            for (AD attribute : base.getAD()) {
                if (attribute != null && attribute.getId() != null && authority.put(attribute.getId(), attribute) != null) {
                    throw new Rejected("UNSUPPORTED");
                }
            }
        }
        if (definition != null) {
            result.addProperty("name", budget.text(definition.getName()));
            result.addProperty("description", budget.text(definition.getDescription()));
            List<AD> values = definition.getAD();
            if (values != null) {
                if (values.size() > 512) { throw new Rejected("RESOURCE_EXHAUSTED"); }
                for (AD attribute : values) {
                    if (attribute != null && attribute.getId() != null) {
                        if (attributes.put(attribute.getId(), attribute) != null) {
                            throw new Rejected("UNSUPPORTED");
                        }
                    }
                }
            }
        }
        Map<String, Object> properties = component.getConfigurationProperties();
        if (properties == null) { properties = Map.of(); }
        if (properties.size() > 512) { throw new Rejected("RESOURCE_EXHAUSTED"); }
        TreeSet<String> keys = new TreeSet<>(attributes.keySet());
        keys.addAll(authority.keySet());
        keys.addAll(properties.keySet());
        if (keys.size() > 512) { throw new Rejected("RESOURCE_EXHAUSTED"); }
        JsonArray fields = new JsonArray();
        for (String key : keys) {
            AD contract = authority.get(key);
            AD localized = attributes.get(key);
            AD attribute = localized == null ? contract : localized;
            // Localization is presentation, never a substitute for the base contract.
            Scalar type = contract == null ? null : contract.getType();
            Object value = properties.get(key);
            JsonObject field = new JsonObject();
            field.addProperty("id", budget.text(key));
            field.addProperty("type", type == null ? "UNKNOWN" : type.name());
            field.addProperty("present", properties.containsKey(key) && value != null);
            if (attribute != null) {
                field.addProperty("name", budget.text(attribute.getName()));
                field.addProperty("description", budget.text(attribute.getDescription()));
            }
            if (contract != null) {
                field.addProperty("cardinality", contract.getCardinality());
                field.addProperty("valueShape", ConfigurationConstraints.isScalarValue(contract, value)
                        ? "SCALAR" : contract.getCardinality() < 0 ? "COLLECTION" : "ARRAY");
                field.addProperty("required", contract.isRequired());
            }
            boolean sensitive = type == Scalar.PASSWORD || (localized != null && localized.getType() == Scalar.PASSWORD)
                    || SENSITIVE.matcher(key).find() || containsSecret(value);
            boolean hasOptions = contract != null && contract.getOption() != null && !contract.getOption().isEmpty();
            String unavailable = contract == null ? "NO_METATYPE"
                    : localized != null && !ConfigurationConstraints.sameContract(contract, localized)
                            ? "LOCALIZATION_MISMATCH"
                    : sensitive && hasOptions ? "SECRET_OPTIONS"
                    : !ConfigurationPatch.editable(contract) ? "UNSUPPORTED_CONTRACT" : null;
            boolean editable = unavailable == null;
            field.addProperty("editable", editable);
            if (unavailable != null) { field.addProperty("readOnlyReason", unavailable); }
            if (editable) { constraints(field, contract, localized, budget, sensitive); }
            // Defaults and secret option lists are never exported.
            JsonElement projected = sensitive || type == null ? null : value(value, type, budget);
            field.addProperty("redacted", projected == null);
            if (projected == null) {
                field.addProperty("redaction", sensitive ? "SECRET" : "UNSUPPORTED");
            } else {
                field.add("value", projected);
            }
            fields.add(field);
        }
        result.add("properties", fields);
        if (result.toString().getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw new Rejected("RESOURCE_EXHAUSTED");
        }
        return result;
    }

    private static void constraints(JsonObject field, AD attribute, AD localized, Budget budget, boolean sensitive) throws Rejected {
        if (attribute == null) { return; }
        if (attribute.getMin() != null) { field.addProperty("min", budget.text(attribute.getMin())); }
        if (attribute.getMax() != null) { field.addProperty("max", budget.text(attribute.getMax())); }
        if (sensitive) { return; }
        var options = attribute.getOption();
        if (options == null || options.isEmpty()) { return; }
        JsonArray values = new JsonArray();
        var translated = localized == null ? null : localized.getOption();
        for (int index = 0; index < options.size(); index++) {
            var option = options.get(index);
            if (option == null || option.getValue() == null) { throw new Rejected("UNSUPPORTED"); }
            JsonObject item = new JsonObject();
            item.addProperty("value", budget.text(option.getValue()));
            String label = translated != null && index < translated.size() && translated.get(index) != null
                    ? translated.get(index).getLabel() : option.getLabel();
            item.addProperty("label", budget.text(label == null ? option.getValue() : label));
            values.add(item);
        }
        field.add("options", values);
    }

    private static boolean containsSecret(Object value) throws Rejected {
        if (value instanceof Password || value instanceof char[]) { return true; }
        if (value instanceof Collection<?> collection) {
            if (collection.size() > 256) { throw new Rejected("RESOURCE_EXHAUSTED"); }
            for (Object item : collection) { if (item instanceof Password || item instanceof char[]) { return true; } }
        } else if (value != null && value.getClass().isArray()) {
            int size = Array.getLength(value);
            if (size > 256) { throw new Rejected("RESOURCE_EXHAUSTED"); }
            for (int index = 0; index < size; index++) {
                Object item = Array.get(value, index);
                if (item instanceof Password || item instanceof char[]) { return true; }
            }
        }
        return false;
    }

    private static JsonElement value(Object value, Scalar type, Budget budget) throws Rejected {
        if (value == null) { return JsonNull.INSTANCE; }
        if (value instanceof Collection<?> collection) {
            JsonArray result = new JsonArray();
            for (Object item : collection) {
                JsonElement scalar = scalar(item, type, budget);
                if (scalar == null) { return null; }
                result.add(scalar);
            }
            return result;
        }
        if (value.getClass().isArray()) {
            JsonArray result = new JsonArray();
            for (int index = 0; index < Array.getLength(value); index++) {
                JsonElement scalar = scalar(Array.get(value, index), type, budget);
                if (scalar == null) { return null; }
                result.add(scalar);
            }
            return result;
        }
        return scalar(value, type, budget);
    }

    private static JsonElement scalar(Object value, Scalar type, Budget budget) throws Rejected {
        if (value == null) { return JsonNull.INSTANCE; }
        // Numeric values use decimal strings so Java long precision survives the browser/JSON path.
        boolean matches = switch (type) {
            case STRING -> value instanceof String;
            case BOOLEAN -> value instanceof Boolean;
            case BYTE -> value instanceof Byte;
            case SHORT -> value instanceof Short;
            case INTEGER -> value instanceof Integer;
            case LONG -> value instanceof Long;
            case FLOAT -> value instanceof Float && Float.isFinite((Float) value);
            case DOUBLE -> value instanceof Double && Double.isFinite((Double) value);
            case CHAR -> value instanceof Character;
            default -> false;
        };
        if (!matches) { return null; }
        return value instanceof Boolean bool ? new JsonPrimitive(bool) : new JsonPrimitive(budget.text(value.toString()));
    }
}
