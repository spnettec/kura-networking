/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.firewall.agent;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.eclipse.kura.management.bridge.KuraFirewallCandidate;
import org.eclipse.kura.management.bridge.LocalAgentException;
import org.eclipse.kura.net.firewall.transaction.FirewallTransactionException;
import org.eclipse.kura.net.firewall.transaction.FirewallTransactionService;
import org.eclipse.kura.net.firewall.transaction.FirewallSnapshot;
import com.google.gson.JsonObject;

public final class AgentFirewall extends ConfirmedFirewall implements FirewallTransactionService {
    public AgentFirewall() { super(false); }
    @Override public FirewallSnapshot getFirewallSnapshot() throws FirewallTransactionException {
        try {
            JsonObject view = view();
            KuraFirewallCandidate.Snapshot snapshot = view.get("projectable").getAsBoolean()
                    ? KuraFirewallCandidate.decode(view.getAsJsonObject("candidate")) : null;
            return new FirewallSnapshot(snapshot == null ? null : snapshot.ipv4,
                    snapshot == null ? null : ipv6Configuration(snapshot.ipv6), FirewallValues.map(view));
        } catch (LocalAgentException e) { throw failure(e, false); }
    }
    @Override public Map<String, Object> getFirewallView() throws FirewallTransactionException {
        try { return FirewallValues.map(view()); }
        catch (LocalAgentException e) { throw failure(e, false); }
    }
    @Override public Map<String, Object> prepareFirewallChange(String requestId, Map<String, Object> change)
            throws FirewallTransactionException {
        JsonObject params;
        try {
            if (requestId == null || !requestId.matches("[A-Za-z0-9_.:-]{1,64}")) { throw new IllegalArgumentException(); }
            params = FirewallValues.json(change);
            KuraFirewallCandidate.decode(params.getAsJsonObject("candidate"));
        } catch (RuntimeException e) { throw new FirewallTransactionException("INVALID_ARGUMENT", Objects.toString(requestId, "")); }
        try { return FirewallValues.map(call(requestId, "firewall.kura.prepare", params)); }
        catch (LocalAgentException e) { throw failure(e, true); }
        catch (RuntimeException e) { throw new FirewallTransactionException("UNKNOWN", requestId); }
    }
    @Override public Map<String, Object> getFirewallOutcome(String requestId, Map<String, Object> change)
            throws FirewallTransactionException {
        try {
            JsonObject params = new JsonObject(); params.addProperty("originalRequestId", requestId);
            params.add("change", FirewallValues.json(change));
            return FirewallValues.map(call(UUID.randomUUID().toString(), "firewall.kura.outcome", params));
        } catch (LocalAgentException e) { throw failure(e, false); }
        catch (RuntimeException e) { throw new FirewallTransactionException("INVALID_ARGUMENT", ""); }
    }
    @Override public Map<String, Object> confirmFirewallChange(String id, String owner, String token) throws FirewallTransactionException {
        return action("confirm", id, owner, token);
    }
    @Override public Map<String, Object> rollbackFirewallChange(String id, String owner, String token) throws FirewallTransactionException {
        return action("rollback", id, owner, token);
    }
    private Map<String, Object> action(String action, String id, String owner, String token) throws FirewallTransactionException {
        if (id == null || owner == null || token == null) { throw new FirewallTransactionException("INVALID_ARGUMENT", ""); }
        String requestId = UUID.randomUUID().toString();
        try {
            JsonObject params = new JsonObject(); params.addProperty("id", id); params.addProperty("ownerKey", owner); params.addProperty("token", token);
            return FirewallValues.map(call(requestId, "firewall.kura." + action, params));
        } catch (LocalAgentException e) { throw failure(e, true); }
        catch (RuntimeException e) { throw new FirewallTransactionException("UNKNOWN", requestId); }
    }
    private static FirewallTransactionException failure(LocalAgentException e, boolean mutation) {
        Set<String> known = Set.of("INVALID_ARGUMENT", "CONFLICT", "FORBIDDEN", "RESOURCE_EXHAUSTED", "UNSUPPORTED", "OUTCOME_UNKNOWN");
        String code = mutation && !known.contains(e.getCode()) ? "UNKNOWN" : e.getCode();
        return new FirewallTransactionException(code, e.getRequestId());
    }
}
