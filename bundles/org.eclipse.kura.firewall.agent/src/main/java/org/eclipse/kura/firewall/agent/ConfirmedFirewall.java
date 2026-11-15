/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.firewall.agent;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ExternalConfigurationHandler;
import org.eclipse.kura.configuration.SelfConfiguringComponent;
import org.eclipse.kura.core.configuration.ComponentConfigurationImpl;
import org.eclipse.kura.management.bridge.KuraFirewallCandidate;
import org.eclipse.kura.management.bridge.LocalAgentException;
import org.eclipse.kura.management.bridge.LocalAgentService;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.firewall.FirewallConfiguration;
import org.eclipse.kura.net.firewall.FirewallConfigurationService;
import org.eclipse.kura.net.firewall.FirewallConfigurationServiceIPv6;
import org.eclipse.kura.net.firewall.FirewallNatConfig;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;
import org.eclipse.kura.net.transaction.NetworkWriterStateService;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/** Optional confirmed mirror. No startup agent dependency, shell or ConfigAdmin replay. */
public abstract class ConfirmedFirewall implements FirewallConfigurationService,
        SelfConfiguringComponent, ExternalConfigurationHandler {
    private final boolean ipv6;
    private volatile LocalAgentService agent;
    private volatile NetworkWriterStateService writers;
    private volatile BundleContext profileContext;
    private volatile boolean profileChecked;
    private volatile boolean coexistence;
    protected ConfirmedFirewall(boolean ipv6) { this.ipv6 = ipv6; }
    public void setLocalAgentService(LocalAgentService value) { this.agent = value; }
    public void unsetLocalAgentService(LocalAgentService value) { if (this.agent == value) { this.agent = null; } }
    public void setNetworkWriterStateService(NetworkWriterStateService value) { this.writers = value; }
    public void unsetNetworkWriterStateService(NetworkWriterStateService value) { if (this.writers == value) { this.writers = null; } }
    public void deactivate() { this.profileChecked = true; this.profileContext = null; }

    public void activate(BundleContext context) {
        this.profileChecked = true; this.profileContext = null;
        List<String> pids = Arrays.asList(Objects.toString(context.getProperty("kura.configuration.external.pids"), "").split(","));
        if (!"agent".equals(context.getProperty("kura.firewall.provider"))
                || !pids.stream().map(String::trim).anyMatch(FirewallConfigurationService.PID::equals)
                || !pids.stream().map(String::trim).anyMatch(FirewallConfigurationServiceIPv6.PID::equals)) {
            throw new IllegalStateException("Agent firewall profile and both fixed external PID reservations are required");
        }
        boolean legacyPresent = false;
        for (Bundle bundle : context.getBundles()) {
            if ("org.eclipse.kura.net.admin.firewall".equals(bundle.getSymbolicName()) && bundle.getState() != Bundle.UNINSTALLED) {
                legacyPresent = true;
            }
        }
        if (legacyPresent) { requireCoexistence(context); }
        this.coexistence = legacyPresent; this.profileContext = context;
    }
    /** Installed legacy code may remain; it may not publish a competing facade
     * or have an un-drained writer. This observation never contacts the agent. */
    private void requireCoexistence(BundleContext context) {
        ServiceReference<NetworkWriterStateService> selected = null;
        boolean acquired = false;
        try {
            requireNoForeignFacade(context, FirewallConfigurationService.class);
            requireNoForeignFacade(context, FirewallConfigurationServiceIPv6.class);
            var references = context.getServiceReferences(NetworkWriterStateService.class, null);
            if (references == null || references.size() != 1) { throw new IllegalStateException("Unique local writer observer required"); }
            selected = references.iterator().next(); Bundle owner = selected.getBundle();
            if (owner == null || owner.getState() != Bundle.ACTIVE || !"org.eclipse.kura.nm".equals(owner.getSymbolicName())) {
                throw new IllegalStateException("Actual NetworkManager writer observer required");
            }
            NetworkWriterStateService observer = context.getService(selected); acquired = observer != null;
            if (observer == null || (this.writers != null && this.writers != observer)) {
                throw new IllegalStateException("Local writer observer binding changed");
            }
            observer.requireAgentQuiescent();
            var after = context.getServiceReferences(NetworkWriterStateService.class, null);
            if (after == null || after.size() != 1 || !selected.equals(after.iterator().next())
                    || (this.writers != null && this.writers != observer)) {
                throw new IllegalStateException("Local writer observer changed during drain");
            }
            requireNoForeignFacade(context, FirewallConfigurationService.class);
            requireNoForeignFacade(context, FirewallConfigurationServiceIPv6.class);
        } catch (Exception e) {
            throw new IllegalStateException("CONFLICT: legacy firewall profile is not exclusively suppressed", e);
        } finally { if (acquired) { context.ungetService(selected); } }
    }
    private static <T> void requireNoForeignFacade(BundleContext context, Class<T> type) throws Exception {
        var references = context.getServiceReferences(type, null);
        if (references == null || references.size() > 1) { throw new IllegalStateException("Ambiguous firewall provider"); }
        for (var reference : references) {
            Bundle owner = reference.getBundle();
            if (owner == null || !"org.eclipse.kura.firewall.agent".equals(owner.getSymbolicName())) {
                throw new IllegalStateException("Competing firewall provider is registered");
            }
        }
    }
    protected JsonObject call(String requestId, String method, JsonObject params) throws LocalAgentException {
        LocalAgentService current = this.agent;
        if (current == null) { throw new LocalAgentException("AGENT_UNAVAILABLE", requestId); }
        if (this.profileChecked) {
            BundleContext context = this.profileContext;
            if (context == null) { throw new LocalAgentException("CONFLICT", requestId); }
            if (this.coexistence) {
                try { requireCoexistence(context); }
                catch (RuntimeException e) { throw new LocalAgentException("CONFLICT", requestId); }
            }
            if (context != this.profileContext) { throw new LocalAgentException("CONFLICT", requestId); }
        }
        JsonElement result = current.request(requestId, method, params.deepCopy());
        if (result == null || !result.isJsonObject()) { throw new LocalAgentException("PROTOCOL_MISMATCH", requestId); }
        return result.getAsJsonObject().deepCopy();
    }
    protected JsonObject view() throws LocalAgentException {
        String id = UUID.randomUUID().toString();
        JsonObject view = call(id, "firewall.kura.view", new JsonObject());
        try {
            if (view.get("schemaVersion").getAsInt() != 1 || !view.has("revision") || !view.has("sourceDigest")
                    || !view.has("initialized") || !view.has("projectable") || !view.has("writeEnabled") || !view.has("candidate")) {
                throw new IllegalArgumentException();
            }
            if (view.get("projectable").getAsBoolean()) { KuraFirewallCandidate.decode(view.getAsJsonObject("candidate")); }
            FirewallValues.map(view); // Reject fractional revisions and unbounded provider data.
        } catch (RuntimeException e) { throw new LocalAgentException("PROTOCOL_MISMATCH", id); }
        return view;
    }
    protected FirewallConfiguration configuration(JsonObject view) throws LocalAgentException {
        if (!view.get("projectable").getAsBoolean()) {
            throw new LocalAgentException(view.get("initialized").getAsBoolean() ? "UNSUPPORTED" : "UNINITIALIZED", "");
        }
        KuraFirewallCandidate.Snapshot snapshot = KuraFirewallCandidate.decode(view.getAsJsonObject("candidate"));
        return this.ipv6 ? ipv6Configuration(snapshot.ipv6) : snapshot.ipv4;
    }
    static FirewallConfiguration ipv6Configuration(FirewallConfiguration source) {
        FirewallConfiguration result = new FirewallConfiguration() {
            @Override public String getOpenPortsPropertyName() { return "firewall.ipv6.open.ports"; }
            @Override public String getPortForwardingPropertyName() { return "firewall.ipv6.port.forwarding"; }
            @Override public String getNatPropertyName() { return "firewall.ipv6.nat"; }
        };
        source.getConfigs().forEach(result::addConfig);
        return result;
    }
    @Override public FirewallConfiguration getFirewallConfiguration() throws KuraException {
        try { return configuration(view()); } catch (Exception e) { throw error(e); }
    }
    @Override public String getPid() { return this.ipv6 ? FirewallConfigurationServiceIPv6.PID : FirewallConfigurationService.PID; }
    @Override public ComponentConfiguration getConfiguration() throws KuraException { return getConfirmedConfiguration(); }
    @Override public ComponentConfiguration getConfirmedConfiguration() throws KuraException {
        try {
            JsonObject view = view();
            Map<String, Object> properties = new LinkedHashMap<>();
            for (Map.Entry<String, Object> entry : configuration(view).getConfigurationProperties().entrySet()) {
                properties.put(entry.getKey(), entry.getValue());
            }
            String prefix = this.ipv6 ? "firewall.ipv6." : "firewall.";
            JsonObject policy = view.getAsJsonObject("candidate").getAsJsonObject(this.ipv6 ? "ipv6" : "ipv4");
            properties.put(prefix + "input.policy", policy.get("inputPolicy").getAsString());
            properties.put(prefix + "forward.policy", policy.get("forwardPolicy").getAsString());
            if (policy.has("outputPolicy")) { properties.put(prefix + "output.policy", policy.get("outputPolicy").getAsString()); }
            properties.put(prefix + "allow.icmp", policy.get("allowIcmp").getAsBoolean());
            properties.put("firewall.agent.revision", view.get("revision").getAsBigInteger().toString());
            properties.put("firewall.agent.sourceDigest", view.get("sourceDigest").getAsString());
            return new ComponentConfigurationImpl(getPid(), null, properties);
        } catch (Exception e) { throw error(e); }
    }
    @Override public void validateConfiguration(Map<String, Object> properties, ChangeSource source) throws KuraException {
        if (source == ChangeSource.SNAPSHOT_ROLLBACK) { return; }
        Map<String, Object> confirmed = getConfirmedConfiguration().getConfigurationProperties();
        for (Map.Entry<String, Object> entry : properties.entrySet()) {
            if (Set.of("service.pid", "kura.service.pid").contains(entry.getKey())) { continue; }
            if (!confirmed.containsKey(entry.getKey()) || !Objects.deepEquals(confirmed.get(entry.getKey()), entry.getValue())) {
                throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR, "UNSUPPORTED: explicit firewall transaction required");
            }
        }
    }
    @Override public void applyConfiguration(Map<String, Object> properties, ChangeSource source) throws KuraException {
        validateConfiguration(properties, source);
    }
    @Override public void setFirewallOpenPortConfiguration(List<FirewallOpenPortConfigIP<? extends IPAddress>> value) throws KuraException { throw legacy(); }
    @Override public void setFirewallPortForwardingConfiguration(List<FirewallPortForwardConfigIP<? extends IPAddress>> value) throws KuraException { throw legacy(); }
    @Override public void setFirewallNatConfiguration(List<FirewallNatConfig> value) throws KuraException { throw legacy(); }
    @Deprecated @Override public void addFloodingProtectionRules(Set<String> value) { throw new UnsupportedOperationException("Raw firewall rules are not supported"); }
    @Override public void addFloodingProtectionRules(Set<String> filter, Set<String> nat, Set<String> mangle) { throw new UnsupportedOperationException("Raw firewall rules are not supported"); }
    private static KuraException legacy() { return new KuraException(KuraErrorCode.CONFIGURATION_ERROR, "UNSUPPORTED: explicit firewall transaction required"); }
    private static KuraException error(Exception e) {
        return new KuraException(KuraErrorCode.CONFIGURATION_ERROR,
                e instanceof LocalAgentException ? ((LocalAgentException) e).getCode() : "PROTOCOL_MISMATCH");
    }
}
