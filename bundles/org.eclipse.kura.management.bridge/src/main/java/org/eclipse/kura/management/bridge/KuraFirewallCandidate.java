/*
 * Copyright (c) 2026 YOFC.
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.management.bridge;

import java.net.UnknownHostException;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.NetProtocol;
import org.eclipse.kura.net.firewall.FirewallAutoNatConfig;
import org.eclipse.kura.net.firewall.FirewallConfiguration;
import org.eclipse.kura.net.firewall.FirewallNatConfig;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP;
import org.eclipse.kura.net.firewall.RuleType;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP4;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP6;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP4;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP6;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonNull;
import com.google.gson.JsonElement;

/** Pure conversion of the original Kura structured rules; never performs I/O. */
public final class KuraFirewallCandidate {
    public enum Policy { accept, drop }

    public static final class FamilyPolicy {
        private final Policy input;
        private final Policy forward;
        private final Policy output;
        private final boolean allowIcmp;

        public FamilyPolicy(Policy input, Policy forward, boolean allowIcmp) {
            this(input, forward, null, allowIcmp);
        }

        public FamilyPolicy(Policy input, Policy forward, Policy output, boolean allowIcmp) {
            this.input = Objects.requireNonNull(input);
            this.forward = Objects.requireNonNull(forward);
            this.output = output;
            this.allowIcmp = allowIcmp;
        }

        private JsonObject json() {
            JsonObject value = new JsonObject();
            value.addProperty("inputPolicy", this.input.name());
            value.addProperty("forwardPolicy", this.forward.name());
            if (this.output != null) { value.addProperty("outputPolicy", this.output.name()); }
            value.addProperty("allowIcmp", this.allowIcmp);
            return value;
        }
    }

    private static final Pattern INTERFACE = Pattern.compile("[A-Za-z0-9_.:-]+\\+?");
    private static final Pattern MAC = Pattern.compile("[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}");
    private KuraFirewallCandidate() { }

    public static JsonObject encode(FirewallConfiguration ipv4, FamilyPolicy policy4,
            FirewallConfiguration ipv6, FamilyPolicy policy6) {
        Objects.requireNonNull(ipv4); Objects.requireNonNull(ipv6);
        JsonObject value = new JsonObject();
        Objects.requireNonNull(policy4); Objects.requireNonNull(policy6);
        require((policy4.output == null) == (policy6.output == null), "mixed firewall family policy versions");
        value.addProperty("schemaVersion", policy4.output == null ? 3 : 4);
        value.add("ipv4", Objects.requireNonNull(policy4).json());
        value.add("ipv6", Objects.requireNonNull(policy6).json());
        JsonArray input = new JsonArray(); JsonArray forwards = new JsonArray(); JsonArray nat = new JsonArray();
        add(ipv4, false, input, forwards, nat);
        add(ipv6, true, input, forwards, nat);
        require(input.size() + forwards.size() + nat.size() <= 256, "too many firewall rules");
        value.add("input", input); value.add("portForward", forwards); value.add("nat", nat);
        return value;
    }

    public static final class Snapshot {
        public final FirewallConfiguration ipv4 = new FirewallConfiguration();
        public final FirewallConfiguration ipv6 = new FirewallConfiguration();
        public final FamilyPolicy policy4;
        public final FamilyPolicy policy6;

        private Snapshot(FamilyPolicy policy4, FamilyPolicy policy6) {
            this.policy4 = policy4; this.policy6 = policy6;
        }

        public JsonObject toJson() { return encode(this.ipv4, this.policy4, this.ipv6, this.policy6); }
    }

    /** Decode an authenticated confirmed candidate without silently dropping fields. */
    public static Snapshot decode(JsonObject value) {
        try {
            return decodeChecked(value);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("INVALID_ARGUMENT: Kura firewall address", e);
        }
    }

    private static Snapshot decodeChecked(JsonObject value) throws UnknownHostException {
        keys(value, Set.of("schemaVersion", "ipv4", "ipv6", "input", "portForward", "nat"), Set.of());
        int version = integer(value, "schemaVersion");
        require(version == 3 || version == 4, "firewall schema version");
        Snapshot result = new Snapshot(policy(object(value.get("ipv4")), version), policy(object(value.get("ipv6")), version));
        for (JsonElement item : array(value, "input")) {
            JsonObject row = object(item);
            keys(row, Set.of("family", "protocol", "ports"),
                    Set.of("source", "inputInterface", "excludedInterface", "sourceMac", "sourcePorts"));
            if (isV6(row)) {
                decodeOpen(result.ipv6, row, new FirewallOpenPortConfigIP6.FirewallOpenPortConfigIP6Builder(), IP6Address.class);
            } else {
                decodeOpen(result.ipv4, row, new FirewallOpenPortConfigIP4.FirewallOpenPortConfigIP4Builder(), IP4Address.class);
            }
        }
        for (JsonElement item : array(value, "portForward")) {
            JsonObject row = object(item);
            keys(row, Set.of("family", "protocol", "inputInterface", "outputInterface", "address", "inPort", "outPort", "masquerade"),
                    Set.of("source", "sourceMac", "sourcePorts"));
            if (isV6(row)) {
                decodeForward(result.ipv6, row, new FirewallPortForwardConfigIP6.FirewallPortForwardConfigIP6Builder(), IP6Address.class);
            } else {
                decodeForward(result.ipv4, row, new FirewallPortForwardConfigIP4.FirewallPortForwardConfigIP4Builder(), IP4Address.class);
            }
        }
        for (JsonElement item : array(value, "nat")) {
            JsonObject row = object(item);
            keys(row, Set.of("family", "inputInterface", "outputInterface", "masquerade", "automatic"),
                    Set.of("source", "destination", "protocol", "ruleType"));
            boolean v6 = isV6(row); FirewallConfiguration config = v6 ? result.ipv6 : result.ipv4;
            String in = text(row, "inputInterface"); String out = text(row, "outputInterface");
            if (bool(row, "automatic")) {
                require(nullable(row, "protocol") == null && nullable(row, "ruleType") == null
                        && nullable(row, "source") == null && nullable(row, "destination") == null, "automatic NAT conditions");
                config.addConfig(new FirewallAutoNatConfig(in, out, bool(row, "masquerade")));
            } else {
                String protocol = !row.has("protocol") || row.get("protocol").isJsonNull() ? null
                        : row.get("protocol").isJsonPrimitive() && row.get("protocol").getAsJsonPrimitive().isNumber()
                                ? String.valueOf(integer(row, "protocol")) : text(row, "protocol");
                if ("icmpv6".equals(protocol)) { protocol = "ipv6-icmp"; }
                String type = nullable(row, "ruleType");
                config.addConfig(new FirewallNatConfig(in, out, protocol, nullable(row, "source"),
                        nullable(row, "destination"), bool(row, "masquerade"), type == null ? null : RuleType.valueOf(type)));
            }
        }
        // Re-use the same strict field/family/range and total-count checks as a
        // new candidate before exposing a Kura API view.
        result.toJson();
        return result;
    }

    private static FamilyPolicy policy(JsonObject value, int version) {
        keys(value, version == 4 ? Set.of("inputPolicy", "forwardPolicy", "outputPolicy", "allowIcmp")
                : Set.of("inputPolicy", "forwardPolicy", "allowIcmp"), Set.of());
        return new FamilyPolicy(Policy.valueOf(text(value, "inputPolicy")),
                Policy.valueOf(text(value, "forwardPolicy")), version == 4 ? Policy.valueOf(text(value, "outputPolicy")) : null,
                bool(value, "allowIcmp"));
    }

    private static <U extends IPAddress, T extends FirewallOpenPortConfigIP.FirewallOpenPortConfigIPBuilder<U, T>>
            void decodeOpen(FirewallConfiguration config, JsonObject row,
                    FirewallOpenPortConfigIP.FirewallOpenPortConfigIPBuilder<U, T> builder, Class<U> type) throws UnknownHostException {
        JsonObject p = object(row.get("ports")); keys(p, Set.of("first", "last"), Set.of());
        int first = integer(p, "first"); int last = integer(p, "last"); ports(first, last);
        if (first == last) { builder.withPort(first); } else { builder.withPortRange(first + ":" + last); }
        builder.withProtocol(NetProtocol.valueOf(text(row, "protocol"))).withPermittedNetwork(network(row, type))
                .withPermittedInterfaceName(nullable(row, "inputInterface"))
                .withUnpermittedInterfaceName(nullable(row, "excludedInterface"))
                .withPermittedMac(nullable(row, "sourceMac")).withSourcePortRange(sourcePorts(row));
        config.addConfig(builder.build());
    }

    private static <U extends IPAddress, T extends FirewallPortForwardConfigIP.FirewallPortForwardConfigIPBuilder<U, T>>
            void decodeForward(FirewallConfiguration config, JsonObject row,
                    FirewallPortForwardConfigIP.FirewallPortForwardConfigIPBuilder<U, T> builder, Class<U> type) throws UnknownHostException {
        builder.withInboundIface(text(row, "inputInterface")).withOutboundIface(text(row, "outputInterface"))
                .withAddress(parseAddress(text(row, "address"), type)).withProtocol(NetProtocol.valueOf(text(row, "protocol")))
                .withInPort(integer(row, "inPort")).withOutPort(integer(row, "outPort"))
                .withMasquerade(bool(row, "masquerade")).withPermittedNetwork(network(row, type))
                .withPermittedMac(nullable(row, "sourceMac")).withSourcePortRange(sourcePorts(row));
        config.addConfig(builder.build());
    }

    private static String sourcePorts(JsonObject row) {
        if (!row.has("sourcePorts") || row.get("sourcePorts").isJsonNull()) { return null; }
        JsonObject p = object(row.get("sourcePorts")); keys(p, Set.of("first", "last"), Set.of());
        int first = integer(p, "first"); int last = integer(p, "last"); ports(first, last);
        return first == last ? String.valueOf(first) : first + ":" + last;
    }

    private static <U extends IPAddress> NetworkPair<U> network(JsonObject row, Class<U> type) {
        String source = nullable(row, "source"); if (source == null) { return null; }
        String[] parts = source.split("/", -1); require(parts.length <= 2, "prefix");
        int max = type == IP6Address.class ? 128 : 32;
        int bits = parts.length == 1 ? max : Integer.parseInt(parts[1]);
        require(bits >= 0 && bits <= max, "prefix length");
        return new NetworkPair<>(parseAddress(parts[0], type), (short) bits);
    }

    private static <U extends IPAddress> U parseAddress(String value, Class<U> type) {
        require(value != null && !value.isEmpty(), "address");
        try {
            IPAddress address = IPAddress.parseHostAddress(value);
            require(type.isInstance(address), "address family"); return type.cast(address);
        } catch (UnknownHostException e) { throw new IllegalArgumentException("INVALID_ARGUMENT: address", e); }
    }

    private static boolean isV6(JsonObject row) {
        String family = text(row, "family"); require(family.equals("ipv4") || family.equals("ipv6"), "family");
        return family.equals("ipv6");
    }

    private static void keys(JsonObject row, Set<String> required, Set<String> optional) {
        require(row.keySet().containsAll(required), "missing fields");
        require(row.keySet().stream().allMatch(k -> required.contains(k) || optional.contains(k)), "unknown fields");
    }

    private static JsonObject object(JsonElement value) {
        require(value != null && value.isJsonObject(), "object"); return value.getAsJsonObject();
    }

    private static JsonArray array(JsonObject value, String key) {
        require(value.has(key) && value.get(key).isJsonArray(), key); return value.getAsJsonArray(key);
    }

    private static String nullable(JsonObject value, String key) {
        return !value.has(key) || value.get(key).isJsonNull() ? null : text(value, key);
    }

    private static String text(JsonObject value, String key) {
        JsonElement v = value.get(key);
        require(v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isString(), key); return v.getAsString();
    }

    private static int integer(JsonObject value, String key) {
        JsonElement v = value.get(key);
        require(v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isNumber()
                && v.getAsString().matches("[0-9]+"), key); return Integer.parseInt(v.getAsString());
    }

    private static boolean bool(JsonObject value, String key) {
        JsonElement v = value.get(key);
        require(v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isBoolean(), key); return v.getAsBoolean();
    }

    private static void add(FirewallConfiguration config, boolean v6, JsonArray input,
            JsonArray forwards, JsonArray nat) {
        for (FirewallOpenPortConfigIP<? extends IPAddress> rule : config.getOpenPortConfigs()) {
            require(v6 ? rule instanceof org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP6
                    : rule instanceof org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP4, "open rule family");
            JsonObject row = family(v6);
            row.addProperty("protocol", Objects.requireNonNull(rule.getProtocol(), "protocol").name());
            require(rule.getPortRange() == null || rule.getPort() == -1, "ambiguous destination ports");
            row.add("ports", rule.getPortRange() == null ? ports(rule.getPort(), rule.getPort()) : ports(rule.getPortRange()));
            network(row, "source", rule.getPermittedNetwork(), v6);
            optionalInterface(row, "inputInterface", rule.getPermittedInterfaceName());
            optionalInterface(row, "excludedInterface", rule.getUnpermittedInterfaceName());
            require(!row.has("inputInterface") || !row.has("excludedInterface"), "conflicting input interfaces");
            mac(row, rule.getPermittedMac());
            optionalPorts(row, rule.getSourcePortRange());
            input.add(row);
        }
        for (FirewallPortForwardConfigIP<? extends IPAddress> rule : config.getPortForwardConfigs()) {
            require(v6 ? rule instanceof org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP6
                    : rule instanceof org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP4, "forward rule family");
            JsonObject row = family(v6);
            row.addProperty("protocol", Objects.requireNonNull(rule.getProtocol(), "protocol").name());
            row.addProperty("inputInterface", interfaceName(rule.getInboundInterface()));
            row.addProperty("outputInterface", interfaceName(rule.getOutboundInterface()));
            row.addProperty("address", address(rule.getIPAddress(), v6));
            ports(rule.getInPort(), rule.getInPort());
            ports(rule.getOutPort(), rule.getOutPort());
            row.addProperty("inPort", rule.getInPort()); row.addProperty("outPort", rule.getOutPort());
            row.addProperty("masquerade", rule.isMasquerade());
            network(row, "source", rule.getPermittedNetwork(), v6);
            mac(row, rule.getPermittedMac()); optionalPorts(row, rule.getSourcePortRange());
            forwards.add(row);
        }
        for (FirewallNatConfig rule : config.getNatConfigs()) {
            JsonObject row = nat(v6, rule.getSourceInterface(), rule.getDestinationInterface(), rule.isMasquerade(), false);
            String protocol = rule.getProtocol();
            if (protocol == null || protocol.isEmpty()) {
                row.add("protocol", JsonNull.INSTANCE);
            } else {
                if ("ipv6-icmp".equals(protocol)) { protocol = "icmpv6"; }
                if (protocol.matches("[0-9]{1,3}")) {
                    int number = Integer.parseInt(protocol); require(number <= 255, "NAT protocol number");
                    row.addProperty("protocol", number);
                } else {
                    require(Set.of("all", "tcp", "udp", "gre", "esp", "ah", "sctp", v6 ? "icmpv6" : "icmp").contains(protocol),
                            "NAT protocol");
                    row.addProperty("protocol", protocol);
                }
            }
            prefix(row, "source", rule.getSource(), v6); prefix(row, "destination", rule.getDestination(), v6);
            if (rule.getRuleType() == null) { row.add("ruleType", JsonNull.INSTANCE); }
            else { row.addProperty("ruleType", rule.getRuleType().name()); }
            nat.add(row);
        }
        for (FirewallAutoNatConfig rule : config.getAutoNatConfigs()) {
            JsonObject row = nat(v6, rule.getSourceInterface(), rule.getDestinationInterface(), rule.isMasquerade(), true);
            row.add("protocol", JsonNull.INSTANCE); row.add("ruleType", JsonNull.INSTANCE);
            nat.add(row);
        }
    }

    private static JsonObject nat(boolean v6, String in, String out, boolean masquerade, boolean automatic) {
        JsonObject row = family(v6);
        row.addProperty("inputInterface", interfaceName(in)); row.addProperty("outputInterface", interfaceName(out));
        row.addProperty("masquerade", masquerade); row.addProperty("automatic", automatic);
        return row;
    }

    private static JsonObject family(boolean v6) {
        JsonObject row = new JsonObject(); row.addProperty("family", v6 ? "ipv6" : "ipv4"); return row;
    }

    private static JsonObject ports(String raw) {
        require(raw != null && raw.matches("[0-9]{1,5}(:[0-9]{1,5})?"), "port range");
        String[] parts = raw.split(":");
        return ports(Integer.parseInt(parts[0]), Integer.parseInt(parts[parts.length - 1]));
    }

    private static JsonObject ports(int first, int last) {
        require(first > 0 && last >= first && last <= 65535, "port range");
        JsonObject row = new JsonObject(); row.addProperty("first", first); row.addProperty("last", last); return row;
    }

    private static void optionalPorts(JsonObject row, String raw) {
        if (raw != null && !raw.isEmpty()) { row.add("sourcePorts", ports(raw)); }
    }

    private static String interfaceName(String name) {
        require(name != null && name.length() <= 15 && (name.equals("+") || INTERFACE.matcher(name).matches()), "interface name");
        return name;
    }

    private static void optionalInterface(JsonObject row, String key, String name) {
        if (name != null && !name.isEmpty()) { row.addProperty(key, interfaceName(name)); }
    }

    private static void mac(JsonObject row, String value) {
        if (value != null && !value.isEmpty()) {
            require(MAC.matcher(value).matches(), "source MAC");
            row.addProperty("sourceMac", value.toLowerCase(java.util.Locale.ROOT));
        }
    }

    private static String address(IPAddress value, boolean v6) {
        require(value != null && (v6 ? value instanceof IP6Address : value instanceof IP4Address), "address family");
        return value.getHostAddress();
    }

    private static void network(JsonObject row, String key, NetworkPair<? extends IPAddress> network, boolean v6) {
        if (network != null) {
            String value = address(network.getIpAddress(), v6);
            int bits = network.getPrefix(); require(bits >= 0 && bits <= (v6 ? 128 : 32), "prefix length");
            row.addProperty(key, value + "/" + bits);
        }
    }

    private static void prefix(JsonObject row, String key, String value, boolean v6) {
        if (value == null || value.isEmpty()) { return; }
        String[] parts = value.split("/", -1); require(parts.length <= 2, "prefix");
        require(!parts[0].isEmpty(), "prefix address");
        try {
            String host = address(IPAddress.parseHostAddress(parts[0]), v6);
            int bits = parts.length == 1 ? (v6 ? 128 : 32) : Integer.parseInt(parts[1]);
            require(bits >= 0 && bits <= (v6 ? 128 : 32), "prefix length");
            row.addProperty(key, host + "/" + bits);
        } catch (UnknownHostException | NumberFormatException e) {
            throw new IllegalArgumentException("INVALID_ARGUMENT: prefix", e);
        }
    }

    private static void require(boolean condition, String field) {
        if (!condition) { throw new IllegalArgumentException("INVALID_ARGUMENT: " + field); }
    }
}
