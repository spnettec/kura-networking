/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import org.eclipse.kura.management.RemoteManagementService;
import org.eclipse.kura.management.RemoteManagementService.Failure;
import org.eclipse.kura.management.RemoteManagementService.Reason;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

class IdentityRenewalAdapterTest {
    private static final String OP=UUID.randomUUID().toString(),REV=UUID.randomUUID().toString(),REQUEST=UUID.randomUUID().toString(),CENTER=UUID.randomUUID().toString();
    private static String digest(char letter) { return String.valueOf(letter).repeat(64); }
    static JsonObject eligibility() {
        JsonObject value=new JsonObject();value.addProperty("version",1);value.addProperty("canRenew",true);
        value.addProperty("recoveryRequired",false);value.addProperty("legacyIdentity",false);
        value.addProperty("remoteEnabled",false);value.addProperty("activeRequests",0);value.addProperty("revision",REV);
        value.addProperty("currentReceiptSha256",digest('a'));value.addProperty("currentRequestId",UUID.randomUUID().toString());
        value.addProperty("clientCertificateSha256",digest('b'));value.addProperty("clientCertificateNotAfter","Nov 15 00:00:00 2027 GMT");
        value.addProperty("bindingGeneration",4);value.addProperty("gatewayId","renewal-review");value.addProperty("endpoint","https://center.invalid:28444");
        return value;
    }
    static JsonObject applied() {
        JsonObject value=new JsonObject();value.addProperty("operationId",OP);value.addProperty("state","APPLIED");
        value.addProperty("previousReceiptSha256",digest('a'));value.addProperty("requestId",REQUEST);value.addProperty("stageSha256",digest('c'));
        value.addProperty("centerOperationId",CENTER);value.addProperty("previousCertificateSha256",digest('b'));value.addProperty("certificateSha256",digest('d'));
        value.addProperty("previousBindingGeneration",4);value.addProperty("bindingGeneration",5);value.addProperty("receiptSha256",digest('e'));
        value.addProperty("acceptedAtUnixMs",1750000000000L);value.addProperty("remoteEnabledAtCommit",false);
        value.addProperty("operator","session-admin");value.addProperty("actor","uid:501/application:admin");value.add("rejectionCode",JsonNull.INSTANCE);
        return value;
    }
    private static Map<String,String> renew(RemoteManagementService service) throws Exception {
        return service.renewIdentity(OP,REV,digest('a'),REQUEST,digest('c'),CENTER,digest('b'),digest('d'),4,5,"session-admin");
    }
    @Test void legacyProviderGetsExplicitUnsupportedWithoutImplementingNewMethods() {
        RemoteManagementService legacy=new RemoteManagementService() {
            @Override public Map<String,String> getStatus(){return Map.of();}
            @Override public Map<String,String> setEnabled(String revision,boolean enabled){return Map.of();}
        };
        assertEquals(Reason.UNSUPPORTED,assertThrows(Failure.class,()->legacy.getIdentityRenewalStatus(null)).getReason());
        assertEquals(Reason.UNSUPPORTED,assertThrows(Failure.class,()->renew(legacy)).getReason());
    }
    @Test void currentEligibilityAndOriginalReadsHaveSeparateFixedPayloadsAndNoSecrets() throws Exception {
        LocalAgentService agent=mock(LocalAgentService.class);JsonObject status=eligibility();status.addProperty("privateKey","never-return");
        when(agent.request(anyString(),eq("remote.renewal-status"),any())).thenReturn(status,applied());
        RemoteManagementService service=new RemoteManagementAdapter(agent);Map<String,String> current=service.getIdentityRenewalStatus(null);
        assertTrue(Boolean.parseBoolean(current.get("canRenew")));assertFalse(current.containsKey("privateKey"));
        assertThrows(UnsupportedOperationException.class,()->current.put("revision","fake"));
        assertEquals(OP,service.getIdentityRenewalStatus(OP).get("operationId"));
        ArgumentCaptor<JsonObject> input=ArgumentCaptor.forClass(JsonObject.class);verify(agent,times(2)).request(anyString(),eq("remote.renewal-status"),input.capture());
        assertTrue(input.getAllValues().get(0).keySet().isEmpty());assertEquals(Set.of("operationId"),input.getAllValues().get(1).keySet());
        verifyNoMoreInteractions(agent);
    }
    @Test void mutationUsesExactlyOnePublicRequestAndBindsItsOriginalResult() throws Exception {
        LocalAgentService agent=mock(LocalAgentService.class);JsonObject receipt=applied();receipt.addProperty("keyPath","/never-return");
        when(agent.request(anyString(),eq("remote.renew-identity"),any())).thenReturn(receipt);
        Map<String,String> result=renew(new RemoteManagementAdapter(agent));assertEquals("APPLIED",result.get("state"));assertFalse(result.containsKey("keyPath"));
        ArgumentCaptor<JsonObject> input=ArgumentCaptor.forClass(JsonObject.class);verify(agent,times(1)).request(anyString(),eq("remote.renew-identity"),input.capture());
        assertEquals(Set.of("operationId","expectedRevision","previousReceiptSha256","requestId","expectedStageSha256","centerOperationId","centerPreviousCertificateSha256","centerCertificateSha256","centerPreviousBindingGeneration","centerBindingGeneration","operator"),input.getValue().keySet());
        assertEquals(OP,input.getValue().get("operationId").getAsString());assertEquals("session-admin",input.getValue().get("operator").getAsString());
        assertTrue(input.getValue().getAsJsonPrimitive("centerBindingGeneration").isNumber());verifyNoMoreInteractions(agent);
    }
    @Test void contradictionsAndNumericTypeConfusionNeverBecomeEligibility() throws Exception {
        for(Consumer<JsonObject> damage:java.util.List.<Consumer<JsonObject>>of(
                value->value.addProperty("remoteEnabled",true),value->value.addProperty("activeRequests",1),
                value->value.addProperty("legacyIdentity",true),value->value.addProperty("recoveryRequired",true),
                value->value.remove("currentReceiptSha256"),value->value.addProperty("bindingGeneration","4"),
                value->value.addProperty("endpoint","https://user:private@center.invalid"),value->value.addProperty("version",2))) {
            LocalAgentService agent=mock(LocalAgentService.class);JsonObject status=eligibility();damage.accept(status);
            when(agent.request(anyString(),anyString(),any())).thenReturn(status);
            assertEquals(Reason.PROTOCOL_MISMATCH,assertThrows(Failure.class,()->new RemoteManagementAdapter(agent).getIdentityRenewalStatus(null)).getReason());
            verify(agent,times(1)).request(anyString(),eq("remote.renewal-status"),any());verifyNoMoreInteractions(agent);
        }
    }
    @Test void missingOrMismatchedAppliedEvidenceIsUnknownAndNeverTriggersReadOrRetry() throws Exception {
        for(Consumer<JsonObject> damage:java.util.List.<Consumer<JsonObject>>of(
                value->value.addProperty("operationId",UUID.randomUUID().toString()),value->value.remove("receiptSha256"),
                value->value.addProperty("remoteEnabledAtCommit",true),value->value.addProperty("bindingGeneration",7),
                value->value.addProperty("requestId",UUID.randomUUID().toString()),value->value.addProperty("operator","different-user"),
                value->value.addProperty("stageSha256",digest('f')),value->value.addProperty("acceptedAtUnixMs",0))) {
            LocalAgentService agent=mock(LocalAgentService.class);JsonObject receipt=applied();damage.accept(receipt);
            when(agent.request(anyString(),anyString(),any())).thenReturn(receipt);
            assertEquals(Reason.UNKNOWN,assertThrows(Failure.class,()->renew(new RemoteManagementAdapter(agent))).getReason());
            verify(agent,times(1)).request(anyString(),eq("remote.renew-identity"),any());verifyNoMoreInteractions(agent);
        }
    }
    @Test void rejectedAdmissionDoesNotInventACommittedOffDecisionOrNewGeneration() throws Exception {
        LocalAgentService agent=mock(LocalAgentService.class);JsonObject receipt=applied();receipt.addProperty("state","REJECTED");
        receipt.addProperty("rejectionCode","CONFLICT");receipt.addProperty("rejectionSource","ADMISSION");
        for(String key:Set.of("bindingGeneration","receiptSha256","acceptedAtUnixMs","remoteEnabledAtCommit")) { receipt.add(key,JsonNull.INSTANCE); }
        when(agent.request(anyString(),anyString(),any())).thenReturn(receipt);
        Map<String,String> result=renew(new RemoteManagementAdapter(agent));assertEquals("REJECTED",result.get("state"));
        assertFalse(result.containsKey("remoteEnabledAtCommit"));assertFalse(result.containsKey("bindingGeneration"));
        verify(agent,times(1)).request(anyString(),eq("remote.renew-identity"),any());verifyNoMoreInteractions(agent);
    }
    @Test void unknownOriginalReadDropsCurrentStateAndDoesNotQueryEligibility() throws Exception {
        LocalAgentService agent=mock(LocalAgentService.class);JsonObject response=applied();response.addProperty("state","UNKNOWN");
        response.addProperty("canRenew",true);when(agent.request(anyString(),anyString(),any())).thenReturn(response);
        assertEquals(Map.of("operationId",OP,"state","UNKNOWN"),new RemoteManagementAdapter(agent).getIdentityRenewalStatus(OP));
        verify(agent,times(1)).request(anyString(),eq("remote.renewal-status"),any());verifyNoMoreInteractions(agent);
    }
    @Test void disconnectIsUnknownForMutationAndUnsupportedIsNeverSilentlyDowngraded() throws Exception {
        LocalAgentService agent=mock(LocalAgentService.class);when(agent.request(anyString(),anyString(),any())).thenThrow(new LocalAgentException("TIMEOUT","private detail"));
        RemoteManagementService service=new RemoteManagementAdapter(agent);assertEquals(Reason.UNKNOWN,assertThrows(Failure.class,()->renew(service)).getReason());
        verify(agent,times(1)).request(anyString(),eq("remote.renew-identity"),any());verifyNoMoreInteractions(agent);
        reset(agent);when(agent.request(anyString(),anyString(),any())).thenThrow(new LocalAgentException("UNSUPPORTED","old agent"));
        assertEquals(Reason.UNSUPPORTED,assertThrows(Failure.class,()->service.getIdentityRenewalStatus(null)).getReason());
        verify(agent,times(1)).request(anyString(),eq("remote.renewal-status"),any());verifyNoMoreInteractions(agent);
    }
    @Test void invalidPublicReferencesAndOverflowNeverReachAgent() {
        LocalAgentService agent=mock(LocalAgentService.class);RemoteManagementService service=new RemoteManagementAdapter(agent);
        assertThrows(Failure.class,()->service.getIdentityRenewalStatus("../file"));
        assertThrows(Failure.class,()->service.getIdentityRenewalStatus(new UUID(0,0).toString()));
        assertEquals(Reason.INVALID_ARGUMENT,assertThrows(Failure.class,()->service.renewIdentity(OP,REV,"PRIVATE KEY",REQUEST,digest('c'),CENTER,digest('b'),digest('d'),4,5,"admin")).getReason());
        assertThrows(Failure.class,()->service.renewIdentity(OP,REV,digest('a'),REQUEST,digest('c'),CENTER,digest('b'),digest('d'),Long.MAX_VALUE,1,"admin"));
        assertThrows(Failure.class,()->service.renewIdentity(OP,REV,digest('a'),REQUEST,digest('c'),CENTER,digest('b'),digest('d'),4,5,"admin\n"));
        verifyNoInteractions(agent);
    }
}
