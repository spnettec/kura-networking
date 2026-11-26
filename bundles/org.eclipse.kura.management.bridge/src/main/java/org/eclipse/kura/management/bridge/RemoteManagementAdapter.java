/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import java.net.URI;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.eclipse.kura.management.RemoteManagementService;

final class RemoteManagementAdapter implements RemoteManagementService {
    private final LocalAgentService agent;
    RemoteManagementAdapter(LocalAgentService agent) { this.agent = agent; }
    @Override public Map<String,String> getStatus() throws Failure { return call("remote.status",new JsonObject(),false,false); }
    @Override public Map<String,String> setEnabled(String revision, boolean enabled) throws Failure {
        if (revision == null || !revision.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
            throw new Failure(Reason.INVALID_ARGUMENT);
        }
        JsonObject params = new JsonObject();params.addProperty("expectedRevision",revision);params.addProperty("enabled",enabled);
        return call("remote.set-enabled",params,true,false);
    }
    @Override public Map<String,String> getEnrollmentStatus() throws Failure {
        return call("remote.enrollment-status",new JsonObject(),false,true);
    }
    @Override public Map<String,String> getIdentityRenewalStatus(String operationId) throws Failure {
        return new IdentityRenewalAdapter(this.agent).status(operationId);
    }
    @Override public Map<String,String> renewIdentity(String operationId,String revision,String previousReceiptSha256,
            String requestId,String stageSha256,String centerOperationId,String previousCertificateSha256,
            String certificateSha256,long previousGeneration,long generation,String operator) throws Failure {
        return new IdentityRenewalAdapter(this.agent).renew(operationId,revision,previousReceiptSha256,requestId,
                stageSha256,centerOperationId,previousCertificateSha256,certificateSha256,previousGeneration,generation,operator);
    }
    @Override public Map<String,String> bindIdentity(String revision,String requestId,String stageSha256,String operator) throws Failure {
        if (!uuid(revision) || !uuid(requestId) || stageSha256==null || !stageSha256.matches("[0-9a-f]{64}")
                || operator==null || operator.isBlank() || operator.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>128
                || operator.chars().anyMatch(Character::isISOControl)) { throw new Failure(Reason.INVALID_ARGUMENT); }
        JsonObject params=new JsonObject();params.addProperty("expectedRevision",revision);params.addProperty("requestId",requestId);
        params.addProperty("expectedStageSha256",stageSha256);params.addProperty("operator",operator);
        return call("remote.bind",params,true,true);
    }
    private static boolean uuid(String value) {
        return value!=null && value.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }
    static Map<String,String> projectEnrollment(JsonElement value) {
        JsonObject object=value.getAsJsonObject();Map<String,String> result=new HashMap<>();
        for (String key:Set.of("bound","legacyIdentity","recoveryRequired","canEnroll")) {
            if(!object.has(key) || !object.get(key).isJsonPrimitive() || !object.getAsJsonPrimitive(key).isBoolean()) { throw new IllegalArgumentException(); }
            result.put(key,object.get(key).getAsString());
        }
        int receiptFields=0;
        for(String key:Set.of("acceptedRequestId","acceptedStageSha256","clientCertificateSha256")) {
            if(object.has(key)) {String field=text(object,key);result.put(key,field);receiptFields++;}
        }
        if(receiptFields!=0 && receiptFields!=3) { throw new IllegalArgumentException(); }
        if(receiptFields==3 && (!uuid(result.get("acceptedRequestId")) || !result.get("acceptedStageSha256").matches("[0-9a-f]{64}")
                || !result.get("clientCertificateSha256").matches("[0-9a-f]{64}"))) { throw new IllegalArgumentException(); }
        boolean bound=Boolean.parseBoolean(result.get("bound")),legacy=Boolean.parseBoolean(result.get("legacyIdentity")),fault=Boolean.parseBoolean(result.get("recoveryRequired"));
        if(Boolean.parseBoolean(result.get("canEnroll")) && (bound || legacy || fault)
                || (bound && !legacy && !fault && receiptFields!=3) || (!bound && !fault && receiptFields!=0)) { throw new IllegalArgumentException(); }
        return Map.copyOf(result);
    }
    private Map<String,String> call(String method, JsonObject params, boolean mutation,boolean enrollment) throws Failure {
        try { return enrollment ? projectEnrollment(this.agent.request(UUID.randomUUID().toString(),method,params))
                : project(this.agent.request(UUID.randomUUID().toString(),method,params)); }
        catch (LocalAgentException e) {
            Reason reason = switch(e.getCode()) {
                case "INVALID_ARGUMENT" -> Reason.INVALID_ARGUMENT;
                case "FORBIDDEN" -> Reason.FORBIDDEN;
                case "CONFLICT" -> Reason.CONFLICT;
                case "UNSUPPORTED" -> Reason.UNSUPPORTED;
                default -> mutation ? Reason.UNKNOWN : Reason.UNAVAILABLE;
            };
            throw new Failure(reason);
        } catch (RuntimeException e) { throw new Failure(mutation ? Reason.UNKNOWN : Reason.PROTOCOL_MISMATCH); }
    }
    static Map<String,String> project(JsonElement value) {
        JsonObject object = value.getAsJsonObject();Map<String,String> result = new HashMap<>();
        for (String key : Set.of("enabled","bound","canControl","recoveryRequired")) {
            if (!object.has(key) || !object.get(key).isJsonPrimitive() || !object.getAsJsonPrimitive(key).isBoolean()) { throw new IllegalArgumentException(); }
            result.put(key,object.get(key).getAsString());
        }
        for (String key : Set.of("revision","connectionState")) { result.put(key,text(object,key)); }
        if (!result.get("revision").matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
                || !Set.of("UNBOUND","DISABLED","CONNECTING","CONNECTED","DISCONNECTED","RECOVERY_REQUIRED").contains(result.get("connectionState"))) { throw new IllegalArgumentException(); }
        JsonElement active = object.get("activeRequests");
        if (active == null || !active.isJsonPrimitive() || !active.getAsJsonPrimitive().isNumber() || !active.getAsString().matches("[0-9]{1,2}") || active.getAsInt()>16) { throw new IllegalArgumentException(); }
        result.put("activeRequests",active.getAsString());
        if (Boolean.parseBoolean(result.get("bound"))) {
            String endpoint=text(object,"endpoint"), gateway=text(object,"gatewayId"), generation=text(object,"bindingGeneration");
            URI uri=URI.create(endpoint);
            if (!"https".equals(uri.getScheme()) || uri.getHost()==null || uri.getUserInfo()!=null || uri.getQuery()!=null || uri.getFragment()!=null
                    || !(uri.getPath().isEmpty() || uri.getPath().equals("/")) || uri.getPort()>65535 || uri.getPort()==0
                    || !gateway.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}") || !generation.matches("[1-9][0-9]{0,19}")) { throw new IllegalArgumentException(); }
            result.put("endpoint",endpoint);result.put("gatewayId",gateway);result.put("bindingGeneration",generation);
        }
        boolean fault=Boolean.parseBoolean(result.get("recoveryRequired"));
        if (fault != result.get("connectionState").equals("RECOVERY_REQUIRED")
                || (!fault && !Boolean.parseBoolean(result.get("bound")) && !result.get("connectionState").equals("UNBOUND"))
                || (!fault && Boolean.parseBoolean(result.get("bound")) && !Boolean.parseBoolean(result.get("enabled")) && !result.get("connectionState").equals("DISABLED"))
                || (Set.of("CONNECTING","CONNECTED","DISCONNECTED").contains(result.get("connectionState")) && !Boolean.parseBoolean(result.get("enabled")))) { throw new IllegalArgumentException(); }
        return Map.copyOf(result);
    }
    private static String text(JsonObject value,String key) {
        JsonElement text=value.get(key);
        if (text==null || !text.isJsonPrimitive() || !text.getAsJsonPrimitive().isString() || text.getAsString().length()>512) { throw new IllegalArgumentException(); }
        return text.getAsString();
    }
}
