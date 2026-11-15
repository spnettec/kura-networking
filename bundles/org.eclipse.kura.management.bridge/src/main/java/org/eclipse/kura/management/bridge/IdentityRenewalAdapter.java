/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.eclipse.kura.management.RemoteManagementService.Failure;
import org.eclipse.kura.management.RemoteManagementService.Reason;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/** Bounded public renewal protocol. Each write has exactly one local request. */
final class IdentityRenewalAdapter {
    private final LocalAgentService agent;
    IdentityRenewalAdapter(LocalAgentService agent) { this.agent=agent; }

    Map<String,String> status(String operationId) throws Failure {
        if(operationId!=null && !uuid(operationId)) { throw new Failure(Reason.INVALID_ARGUMENT); }
        JsonObject input=new JsonObject();
        if(operationId!=null) { input.addProperty("operationId",operationId); }
        return call("remote.renewal-status",input,false,operationId);
    }

    Map<String,String> renew(String operationId,String revision,String previousReceipt,String requestId,String stage,
            String centerOperation,String previousCertificate,String certificate,long previousGeneration,long generation,
            String operator) throws Failure {
        if(!uuid(operationId) || !uuid(revision) || !uuid(requestId) || !uuid(centerOperation)
                || !digest(previousReceipt) || !digest(stage) || !digest(previousCertificate) || !digest(certificate)
                || previousGeneration<1 || previousGeneration==Long.MAX_VALUE || generation!=previousGeneration+1
                || !safeText(operator,128)) { throw new Failure(Reason.INVALID_ARGUMENT); }
        JsonObject input=new JsonObject();
        input.addProperty("operationId",operationId);input.addProperty("expectedRevision",revision);
        input.addProperty("previousReceiptSha256",previousReceipt);input.addProperty("requestId",requestId);
        input.addProperty("expectedStageSha256",stage);input.addProperty("centerOperationId",centerOperation);
        input.addProperty("centerPreviousCertificateSha256",previousCertificate);
        input.addProperty("centerCertificateSha256",certificate);
        input.addProperty("centerPreviousBindingGeneration",previousGeneration);input.addProperty("centerBindingGeneration",generation);
        input.addProperty("operator",operator);
        Map<String,String> result=call("remote.renew-identity",input,true,operationId);
        if(!"UNKNOWN".equals(result.get("state"))) {
            Map<String,String> expected=Map.of("previousReceiptSha256",previousReceipt,"requestId",requestId,
                    "stageSha256",stage,"centerOperationId",centerOperation,"operator",operator);
            if(!expected.entrySet().stream().allMatch(item->item.getValue().equals(result.get(item.getKey())))) {
                throw new Failure(Reason.UNKNOWN);
            }
            if("APPLIED".equals(result.get("state")) && (!previousCertificate.equals(result.get("previousCertificateSha256"))
                    || !certificate.equals(result.get("certificateSha256"))
                    || !Long.toString(previousGeneration).equals(result.get("previousBindingGeneration"))
                    || !Long.toString(generation).equals(result.get("bindingGeneration")))) { throw new Failure(Reason.UNKNOWN); }
        }
        return result;
    }

    private Map<String,String> call(String method,JsonObject input,boolean mutation,String operationId) throws Failure {
        try {
            JsonElement value=this.agent.request(UUID.randomUUID().toString(),method,input);
            return operationId==null ? current(value) : original(value,operationId);
        } catch(LocalAgentException error) {
            Reason reason=switch(error.getCode()) {
                case "INVALID_ARGUMENT" -> Reason.INVALID_ARGUMENT;
                case "FORBIDDEN" -> Reason.FORBIDDEN;
                case "CONFLICT" -> Reason.CONFLICT;
                case "UNSUPPORTED" -> Reason.UNSUPPORTED;
                default -> mutation ? Reason.UNKNOWN : Reason.UNAVAILABLE;
            };
            throw new Failure(reason);
        } catch(RuntimeException error) { throw new Failure(mutation ? Reason.UNKNOWN : Reason.PROTOCOL_MISMATCH); }
    }

    private static Map<String,String> current(JsonElement value) {
        JsonObject object=value.getAsJsonObject();Map<String,String> result=new HashMap<>();
        if(number(object,"version",1,1)!=1) { throw new IllegalArgumentException(); }
        result.put("version","1");
        for(String key:Set.of("canRenew","recoveryRequired","legacyIdentity","remoteEnabled")) {
            result.put(key,Boolean.toString(bool(object,key)));
        }
        long active=number(object,"activeRequests",0,16);result.put("activeRequests",Long.toString(active));
        String revision=text(object,"revision",512);if(!uuid(revision)) { throw new IllegalArgumentException(); }result.put("revision",revision);
        int fields=0;
        for(String key:Set.of("currentReceiptSha256","currentRequestId","clientCertificateSha256","clientCertificateNotAfter","bindingGeneration","gatewayId","endpoint")) {
            if(object.has(key)) {
                String field=key.equals("bindingGeneration") ? Long.toString(number(object,key,1,Long.MAX_VALUE)) : text(object,key,512);
                result.put(key,field);fields++;
            }
        }
        if(fields!=0 && fields!=7) { throw new IllegalArgumentException(); }
        if(fields==7) {
            if(!digest(result.get("currentReceiptSha256")) || !uuid(result.get("currentRequestId"))
                    || !digest(result.get("clientCertificateSha256"))) { throw new IllegalArgumentException(); }
            binding(result.get("endpoint"),result.get("gatewayId"));
        }
        if(Boolean.parseBoolean(result.get("canRenew")) && (fields!=7 || bool(object,"recoveryRequired")
                || bool(object,"legacyIdentity") || bool(object,"remoteEnabled") || active!=0)) { throw new IllegalArgumentException(); }
        return Map.copyOf(result);
    }

    private static Map<String,String> original(JsonElement value,String expectedId) {
        JsonObject object=value.getAsJsonObject();Map<String,String> result=new HashMap<>();
        String id=text(object,"operationId",512),state=text(object,"state",512);
        if(!expectedId.equals(id) || !Set.of("UNKNOWN","APPLIED","REJECTED").contains(state)) { throw new IllegalArgumentException(); }
        result.put("operationId",id);result.put("state",state);
        if(state.equals("UNKNOWN")) { return Map.copyOf(result); }
        for(String key:Set.of("previousReceiptSha256","stageSha256","previousCertificateSha256","certificateSha256")) {
            String field=text(object,key,512);if(!digest(field)) { throw new IllegalArgumentException(); }result.put(key,field);
        }
        for(String key:Set.of("requestId","centerOperationId")) {
            String field=text(object,key,512);if(!uuid(field)) { throw new IllegalArgumentException(); }result.put(key,field);
        }
        result.put("operator",text(object,"operator",128));result.put("actor",text(object,"actor",160));
        long previous=number(object,"previousBindingGeneration",1,Long.MAX_VALUE);
        result.put("previousBindingGeneration",Long.toString(previous));
        if(state.equals("APPLIED")) {
            long generation=number(object,"bindingGeneration",2,Long.MAX_VALUE);
            if(previous==Long.MAX_VALUE || generation!=previous+1 || bool(object,"remoteEnabledAtCommit")
                    || present(object,"rejectionCode") || present(object,"rejectionSource")
                    || result.get("previousCertificateSha256").equals(result.get("certificateSha256"))) { throw new IllegalArgumentException(); }
            String receipt=text(object,"receiptSha256",512);if(!digest(receipt)) { throw new IllegalArgumentException(); }
            result.put("bindingGeneration",Long.toString(generation));result.put("receiptSha256",receipt);
            result.put("acceptedAtUnixMs",Long.toString(number(object,"acceptedAtUnixMs",1,Long.MAX_VALUE)));
            result.put("remoteEnabledAtCommit","false");
        } else {
            String code=text(object,"rejectionCode",512);
            if(!Set.of("INVALID_ARGUMENT","FORBIDDEN","CONFLICT").contains(code)
                    || present(object,"bindingGeneration") || present(object,"receiptSha256") || present(object,"acceptedAtUnixMs")) { throw new IllegalArgumentException(); }
            result.put("rejectionCode",code);
            if(present(object,"rejectionSource")) {
                if(!"ADMISSION".equals(text(object,"rejectionSource",512)) || present(object,"remoteEnabledAtCommit")) { throw new IllegalArgumentException(); }
                result.put("rejectionSource","ADMISSION");
            } else {
                if(bool(object,"remoteEnabledAtCommit")) { throw new IllegalArgumentException(); }
                result.put("remoteEnabledAtCommit","false");
            }
        }
        return Map.copyOf(result);
    }

    private static boolean present(JsonObject value,String key) { return value.has(key) && !value.get(key).isJsonNull(); }
    private static boolean bool(JsonObject value,String key) {
        JsonElement field=value.get(key);
        if(field==null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isBoolean()) { throw new IllegalArgumentException(); }
        return field.getAsBoolean();
    }
    private static long number(JsonObject value,String key,long min,long max) {
        JsonElement field=value.get(key);
        if(field==null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isNumber() || !field.getAsString().matches("0|[1-9][0-9]{0,18}")) { throw new IllegalArgumentException(); }
        long number=Long.parseLong(field.getAsString());if(number<min || number>max) { throw new IllegalArgumentException(); }return number;
    }
    private static String text(JsonObject value,String key,int limit) {
        JsonElement field=value.get(key);
        if(field==null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isString() || !safeText(field.getAsString(),limit)) { throw new IllegalArgumentException(); }
        return field.getAsString();
    }
    private static boolean safeText(String value,int max) {
        return value!=null && !value.isBlank() && value.getBytes(StandardCharsets.UTF_8).length<=max && value.chars().noneMatch(Character::isISOControl);
    }
    private static boolean digest(String value) { return value!=null && value.matches("[0-9a-f]{64}"); }
    private static boolean uuid(String value) { return value!=null && value.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}") && !UUID.fromString(value).equals(new UUID(0,0)); }
    private static void binding(String endpoint,String gateway) {
        URI uri=URI.create(endpoint);
        if(!"https".equals(uri.getScheme()) || uri.getHost()==null || uri.getUserInfo()!=null || uri.getQuery()!=null || uri.getFragment()!=null
                || !(uri.getPath().isEmpty() || uri.getPath().equals("/")) || uri.getPort()>65535 || uri.getPort()==0
                || !gateway.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")) { throw new IllegalArgumentException(); }
    }
}
