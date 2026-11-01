package org.eclipse.kura.netplan;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ExternalConfigurationHandler;
import org.eclipse.kura.configuration.SelfConfiguringComponent;
import org.eclipse.kura.management.bridge.LocalAgentException;
import org.eclipse.kura.management.bridge.LocalAgentService;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.configuration.NetworkConfigurationServiceCommon;
import org.eclipse.kura.net.status.NetworkInterfaceIpAddress;
import org.eclipse.kura.net.status.NetworkInterfaceIpAddressStatus;
import org.eclipse.kura.net.status.NetworkInterfaceState;
import org.eclipse.kura.net.status.NetworkInterfaceStatus;
import org.eclipse.kura.net.status.NetworkStatusService;
import org.eclipse.kura.net.status.ethernet.EthernetInterfaceStatus;
import org.eclipse.kura.net.transaction.NetworkTransactionException;
import org.eclipse.kura.net.transaction.NetworkTransactionService;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * Agent-backed confirmed mirror and explicit transaction service. No shell commands,
 * ConfigAdmin network writes, startup replay or Kura Web credentials are used.
 * Legacy field writes remain closed until the original UI can confirm transactions.
 */
public final class NetplanNetworkService implements SelfConfiguringComponent, ExternalConfigurationHandler,
        NetworkStatusService, NetplanTransactionService, NetworkTransactionService {
    public static final String PID = NetworkConfigurationServiceCommon.PID;
    private volatile LocalAgentService agent;

    public void setLocalAgentService(LocalAgentService agent) { this.agent = agent; }
    public void unsetLocalAgentService(LocalAgentService agent) { if (this.agent == agent) { this.agent = null; } }

    public void activate(BundleContext context) {
        if (!"netplan".equals(context.getProperty("kura.networking.provider"))
                || Arrays.stream(Objects.toString(context.getProperty("kura.configuration.external.pids"), "").split(","))
                        .map(String::trim).noneMatch(PID::equals)) {
            throw new IllegalStateException("Netplan profile and fixed external PID reservation are required");
        }
        for (Bundle bundle : context.getBundles()) {
            if ("org.eclipse.kura.nm".equals(bundle.getSymbolicName()) && bundle.getState() != Bundle.UNINSTALLED) {
                throw new IllegalStateException("Netplan profile must omit the old NetworkManager writer bundle");
            }
        }
    }

    private JsonObject call(String requestId, String method, JsonObject params) throws LocalAgentException {
        LocalAgentService current = this.agent;
        if (current == null) { throw new LocalAgentException("AGENT_UNAVAILABLE", requestId); }
        JsonElement result = current.request(requestId, method, params);
        if (result == null || !result.isJsonObject()) { throw new LocalAgentException("PROTOCOL_MISMATCH", requestId); }
        return result.getAsJsonObject().deepCopy();
    }

    @Override public JsonObject view() throws LocalAgentException {
        String id = UUID.randomUUID().toString();
        JsonObject result = call(id, "network.kura.view", new JsonObject());
        try {
            if (result.get("schemaVersion").getAsInt() != 1 || !result.get("configurations").isJsonArray()
                    || !result.get("interfaces").isJsonArray() || !result.has("revision") || !result.has("sourceDigest")) {
                throw new IllegalArgumentException();
            }
        } catch (RuntimeException e) { throw new LocalAgentException("PROTOCOL_MISMATCH", id); }
        return result;
    }

    @Override public JsonObject prepare(String requestId, JsonObject change) throws LocalAgentException {
        if (requestId == null || requestId.isBlank() || requestId.length() > 64 || change == null) {
            throw new LocalAgentException("INVALID_ARGUMENT", Objects.toString(requestId, ""));
        }
        return call(requestId, "network.kura.prepare", change.deepCopy());
    }

    @Override public JsonObject transaction(String transactionId) throws LocalAgentException {
        return action("network.kura.transaction", transactionId, null);
    }
    @Override public JsonObject confirm(String transactionId, String token) throws LocalAgentException {
        return action("network.kura.confirm", transactionId, token);
    }
    @Override public JsonObject rollback(String transactionId, String token) throws LocalAgentException {
        return action("network.kura.rollback", transactionId, token);
    }
    private JsonObject action(String method, String transactionId, String token) throws LocalAgentException {
        String id = UUID.randomUUID().toString();
        if (transactionId == null || transactionId.isBlank()
                || (!method.endsWith("transaction") && (token == null || token.isBlank()))) {
            throw new LocalAgentException("INVALID_ARGUMENT", id);
        }
        JsonObject params = new JsonObject();
        params.addProperty("transactionId", transactionId);
        if (token != null) { params.addProperty("confirmationToken", token); }
        return call(id, method, params);
    }

    @Override public Map<String, Object> getNetworkView() throws NetworkTransactionException {
        return publicResult(() -> view());
    }

    @Override public Map<String, Object> prepareNetworkChange(String requestId, Map<String, Object> change)
            throws NetworkTransactionException {
        final JsonObject json;
        try { json = NetworkValues.json(change); }
        catch (RuntimeException e) { throw new NetworkTransactionException("INVALID_ARGUMENT", requestId); }
        return publicResult(() -> prepare(requestId, json));
    }

    @Override public Map<String, Object> getNetworkTransaction(String transactionId) throws NetworkTransactionException {
        return publicResult(() -> transaction(transactionId));
    }

    @Override public Map<String, Object> confirmNetworkChange(String transactionId, String token)
            throws NetworkTransactionException {
        return publicResult(() -> confirm(transactionId, token));
    }

    @Override public Map<String, Object> rollbackNetworkChange(String transactionId, String token)
            throws NetworkTransactionException {
        return publicResult(() -> rollback(transactionId, token));
    }

    private interface AgentCall { JsonObject call() throws LocalAgentException; }
    private static Map<String, Object> publicResult(AgentCall call) throws NetworkTransactionException {
        try { return NetworkValues.map(call.call()); }
        catch (LocalAgentException e) { throw new NetworkTransactionException(e.getCode(), e.getRequestId()); }
        catch (RuntimeException e) { throw new NetworkTransactionException("PROTOCOL_MISMATCH", ""); }
    }

    @Override public String getPid() { return PID; }
    @Override public ComponentConfiguration getConfiguration() throws KuraException { return getConfirmedConfiguration(); }
    @Override public ComponentConfiguration getConfirmedConfiguration() throws KuraException {
        try { return NetworkConfigurationServiceCommon.getConfiguration(PID, properties(view()), Optional.empty()); }
        catch (Exception e) { throw configurationError(e); }
    }

    static Map<String, Object> properties(JsonObject view) {
        Map<String, Object> result = new HashMap<>();
        List<String> names = new ArrayList<>();
        result.put("netplan.revision", view.get("revision").getAsLong());
        result.put("netplan.sourceDigest", view.get("sourceDigest").getAsString());
        // Complete confirmed entries, including unsupported/IPv6 fields. No candidate/token in snapshots.
        result.put("netplan.confirmed", view.get("configurations").toString());
        result.put("netplan.legacyWrites", false);
        for (JsonElement value : view.getAsJsonArray("configurations")) {
            JsonObject item = value.getAsJsonObject();
            JsonObject config = item.has("config") ? item.getAsJsonObject("config") : null;
            String name = config == null ? item.get("interface").getAsString() : config.get("interface").getAsString();
            names.add(name);
            String prefix = "net.interface." + name + ".";
            result.put(prefix + "type", "ETHERNET");
            result.put(prefix + "config.ip4.status", "netIPv4StatusUnmanaged");
            result.put(prefix + "config.ip6.status", "netIPv6StatusUnmanaged");
            result.put(prefix + "netplan.writable", item.get("writable").getAsBoolean());
            if (config == null) { continue; }
            result.put(prefix + "config.dhcpClient4.enabled", config.get("dhcp4").getAsBoolean());
            result.put(prefix + "config.mtu", config.get("mtu").getAsInt());
            result.put(prefix + "config.ip4.mtu", config.get("mtu").getAsInt());
            JsonArray addresses = config.getAsJsonArray("addresses");
            if (addresses.size() == 1) {
                String[] address = addresses.get(0).getAsString().split("/");
                result.put(prefix + "config.ip4.address", address[0]);
                result.put(prefix + "config.ip4.prefix", Short.valueOf(address[1]));
            }
            List<String> gateways = new ArrayList<>();
            for (JsonElement route : config.getAsJsonArray("routes")) {
                if ("default".equals(route.getAsJsonObject().get("to").getAsString())
                        || "0.0.0.0/0".equals(route.getAsJsonObject().get("to").getAsString())) {
                    gateways.add(route.getAsJsonObject().get("via").getAsString());
                }
            }
            if (gateways.size() == 1) { result.put(prefix + "config.ip4.gateway", gateways.get(0)); }
            for (boolean ipv6 : new boolean[] { false, true }) {
                List<String> dns = new ArrayList<>();
                for (JsonElement server : config.getAsJsonArray("nameservers")) {
                    if (server.getAsString().contains(":") == ipv6) { dns.add(server.getAsString()); }
                }
                result.put(prefix + "config." + (ipv6 ? "ip6" : "ip4") + ".dnsServers", dns.toArray(new String[0]));
            }
        }
        result.put("net.interfaces", String.join(",", names));
        return result;
    }

    @Override public void validateConfiguration(Map<String, Object> properties, ChangeSource source) throws KuraException {
        Map<String, Object> confirmed = getConfirmedConfiguration().getConfigurationProperties();
        // A historical Kura snapshot never rewinds the separately confirmed system network.
        if (source == ChangeSource.SNAPSHOT_ROLLBACK) { return; }
        for (Map.Entry<String, Object> entry : properties.entrySet()) {
            if ("service.pid".equals(entry.getKey()) || "kura.service.pid".equals(entry.getKey())) { continue; }
            if (!confirmed.containsKey(entry.getKey()) || !Objects.deepEquals(confirmed.get(entry.getKey()), entry.getValue())) {
                throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,
                        "UNSUPPORTED: legacy network writes require transaction-aware UI; use NetplanTransactionService");
            }
        }
    }
    @Override public void applyConfiguration(Map<String, Object> properties, ChangeSource source) throws KuraException {
        validateConfiguration(properties, source);
    }

    @Override public List<String> getInterfaceIds() throws KuraException {
        try {
            List<String> result = new ArrayList<>();
            for (JsonElement value : view().getAsJsonArray("interfaces")) {
                JsonObject row = value.getAsJsonObject();
                if (wired(row)) { result.add(row.get("name").getAsString()); }
            }
            return result;
        } catch (Exception e) { throw configurationError(e); }
    }
    @Override public Optional<NetworkInterfaceStatus> getNetworkStatus(String id) throws KuraException {
        return getNetworkStatus(id, true);
    }
    @Override public Optional<NetworkInterfaceStatus> getNetworkStatus(String id, boolean recompute) throws KuraException {
        try {
            for (JsonElement value : view().getAsJsonArray("interfaces")) {
                JsonObject row = value.getAsJsonObject();
                if (wired(row) && row.get("name").getAsString().equals(id)) { return Optional.of(status(row)); }
            }
            return Optional.empty();
        } catch (Exception e) { throw configurationError(e); }
    }
    private static boolean wired(JsonObject row) { return row.has("wired") && row.get("wired").getAsBoolean(); }

    static NetworkInterfaceStatus status(JsonObject row) throws Exception {
        String name = row.get("name").getAsString();
        EthernetInterfaceStatus.EthernetInterfaceStatusBuilder builder = EthernetInterfaceStatus.builder()
                .withInterfaceId(name).withInterfaceName(name).withVirtual(!row.get("physical").getAsBoolean())
                .withIsLinkUp("1".equals(row.get("carrier").getAsString()));
        String mac = row.get("mac").getAsString();
        if (mac.matches("[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}")) {
            byte[] bytes = new byte[6]; String[] parts = mac.split(":");
            for (int i = 0; i < bytes.length; i++) { bytes[i] = (byte) Integer.parseInt(parts[i], 16); }
            builder.withHardwareAddress(bytes);
        }
        if (row.has("runtime") && row.get("runtime").isJsonObject()) {
            JsonObject runtime = row.getAsJsonObject("runtime");
            builder.withMtu(runtime.get("mtu").getAsInt());
            // Administrative UP and carrier are insufficient proof of end-to-end connectivity.
            if (runtime.has("link_up") && !runtime.get("link_up").isJsonNull() && !runtime.get("link_up").getAsBoolean()) {
                builder.withState(NetworkInterfaceState.DISCONNECTED);
            }
            List<NetworkInterfaceIpAddress<IP4Address>> ip4 = new ArrayList<>();
            for (JsonElement cidr : runtime.getAsJsonArray("addresses")) {
                String[] parts = cidr.getAsString().split("/");
                ip4.add(new NetworkInterfaceIpAddress<>((IP4Address) IPAddress.parseHostAddress(parts[0]), Short.parseShort(parts[1])));
            }
            builder.withInterfaceIp4Addresses(Optional.of(NetworkInterfaceIpAddressStatus.<IP4Address>builder().withAddresses(ip4).build()));
            if (runtime.has("addresses6")) {
                List<NetworkInterfaceIpAddress<IP6Address>> ip6 = new ArrayList<>();
                for (JsonElement cidr : runtime.getAsJsonArray("addresses6")) {
                    String[] parts = cidr.getAsString().split("/");
                    ip6.add(new NetworkInterfaceIpAddress<>((IP6Address) IPAddress.parseHostAddress(parts[0]), Short.parseShort(parts[1])));
                }
                builder.withInterfaceIp6Addresses(Optional.of(NetworkInterfaceIpAddressStatus.<IP6Address>builder().withAddresses(ip6).build()));
            }
        }
        return builder.build();
    }
    private static KuraException configurationError(Exception cause) {
        return new KuraException(KuraErrorCode.CONFIGURATION_ERROR, cause);
    }
}
