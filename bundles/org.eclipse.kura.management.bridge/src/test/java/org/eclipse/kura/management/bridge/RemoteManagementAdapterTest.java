/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.util.UUID;
import com.google.gson.JsonObject;
import org.eclipse.kura.management.RemoteManagementService;
import org.junit.jupiter.api.Test;

class RemoteManagementAdapterTest {
    static JsonObject status() {
        JsonObject value=new JsonObject();value.addProperty("enabled",false);value.addProperty("bound",false);
        value.addProperty("canControl",true);value.addProperty("recoveryRequired",false);
        value.addProperty("revision",UUID.randomUUID().toString());value.addProperty("connectionState","UNBOUND");value.addProperty("activeRequests",0);
        return value;
    }
    @Test void projectsOnlyPublicFieldsAndMutationHasOneExactBoundedRequest() throws Exception {
        var agent=mock(LocalAgentService.class);var value=status();value.addProperty("privateKey","never-export-this");
        when(agent.request(anyString(),eq("remote.status"),any())).thenReturn(value);
        var service=new RemoteManagementAdapter(agent);var view=service.getStatus();assertFalse(view.containsKey("privateKey"));
        assertEquals("UNBOUND",view.get("connectionState"));assertThrows(UnsupportedOperationException.class,()->view.put("enabled","true"));
        when(agent.request(anyString(),eq("remote.set-enabled"),any())).thenReturn(value);
        service.setEnabled(view.get("revision"),false);
        var params=org.mockito.ArgumentCaptor.forClass(JsonObject.class);
        verify(agent,times(1)).request(anyString(),eq("remote.set-enabled"),params.capture());
        assertEquals(java.util.Set.of("expectedRevision","enabled"),params.getValue().keySet());
        assertEquals(view.get("revision"),params.getValue().get("expectedRevision").getAsString());
        assertFalse(params.getValue().get("enabled").getAsBoolean());
    }
    @Test void malformedResponsesAreUnknownForWritesAndNeverCauseARetry() throws Exception {
        var agent=mock(LocalAgentService.class);var malformed=status();malformed.addProperty("enabled","false");
        when(agent.request(anyString(),anyString(),any())).thenReturn(malformed);
        var service=new RemoteManagementAdapter(agent);
        assertEquals(RemoteManagementService.Reason.PROTOCOL_MISMATCH,assertThrows(RemoteManagementService.Failure.class,service::getStatus).getReason());
        assertEquals(RemoteManagementService.Reason.UNKNOWN,assertThrows(RemoteManagementService.Failure.class,()->service.setEnabled(UUID.randomUUID().toString(),false)).getReason());
        verify(agent,times(1)).request(anyString(),eq("remote.set-enabled"),any());
        verify(agent,times(1)).request(anyString(),eq("remote.status"),any());
        verifyNoMoreInteractions(agent);
    }
    @Test void statusContradictionsCredentialsAndInvalidRevisionAreRejected() throws Exception {
        var value=status();value.addProperty("recoveryRequired",true);assertThrows(RuntimeException.class,()->RemoteManagementAdapter.project(value));
        value.addProperty("recoveryRequired",false);value.addProperty("bound",true);value.addProperty("connectionState","DISABLED");
        value.addProperty("endpoint","https://user:secret@example.invalid");value.addProperty("gatewayId","gw");value.addProperty("bindingGeneration","1");
        assertThrows(RuntimeException.class,()->RemoteManagementAdapter.project(value));
        var agent=mock(LocalAgentService.class);var service=new RemoteManagementAdapter(agent);
        assertEquals(RemoteManagementService.Reason.INVALID_ARGUMENT,assertThrows(RemoteManagementService.Failure.class,()->service.setEnabled("bad",true)).getReason());
        verifyNoInteractions(agent);
    }
    static JsonObject enrollment(boolean bound,String request,String digest) {
        var value=new JsonObject();value.addProperty("bound",bound);value.addProperty("legacyIdentity",false);
        value.addProperty("recoveryRequired",false);value.addProperty("canEnroll",!bound);
        if(bound) {value.addProperty("acceptedRequestId",request);value.addProperty("acceptedStageSha256",digest);value.addProperty("clientCertificateSha256","b".repeat(64));}
        return value;
    }
    @Test void enrollmentUsesOnlyFixedMethodAndScalarReferencesAndFiltersReceipt() throws Exception {
        var agent=mock(LocalAgentService.class);var service=new RemoteManagementAdapter(agent);
        String revision=UUID.randomUUID().toString(),request=UUID.randomUUID().toString(),digest="a".repeat(64);
        var receipt=enrollment(true,request,digest);receipt.addProperty("privateKey","never-export");receipt.addProperty("path","/private");
        when(agent.request(anyString(),eq("remote.enrollment-status"),any())).thenReturn(receipt);
        assertEquals(java.util.Set.of("bound","legacyIdentity","recoveryRequired","canEnroll","acceptedRequestId","acceptedStageSha256","clientCertificateSha256"),service.getEnrollmentStatus().keySet());
        when(agent.request(anyString(),eq("remote.bind"),any())).thenReturn(receipt);
        assertEquals(request,service.bindIdentity(revision,request,digest,"session-admin").get("acceptedRequestId"));
        var params=org.mockito.ArgumentCaptor.forClass(JsonObject.class);
        verify(agent,times(1)).request(anyString(),eq("remote.bind"),params.capture());
        assertEquals(java.util.Set.of("expectedRevision","requestId","expectedStageSha256","operator"),params.getValue().keySet());
        assertEquals("session-admin",params.getValue().get("operator").getAsString());
    }
    @Test void inconsistentEnrollmentOrUncertainWriteNeverRetries() throws Exception {
        var agent=mock(LocalAgentService.class);var service=new RemoteManagementAdapter(agent);String id=UUID.randomUUID().toString();
        var inconsistent=enrollment(true,id,"a".repeat(64));inconsistent.addProperty("canEnroll",true);
        when(agent.request(anyString(),eq("remote.enrollment-status"),any())).thenReturn(inconsistent);
        assertEquals(RemoteManagementService.Reason.PROTOCOL_MISMATCH,assertThrows(RemoteManagementService.Failure.class,service::getEnrollmentStatus).getReason());
        when(agent.request(anyString(),eq("remote.bind"),any())).thenThrow(new LocalAgentException("TIMEOUT","test"));
        assertEquals(RemoteManagementService.Reason.UNKNOWN,assertThrows(RemoteManagementService.Failure.class,()->service.bindIdentity(id,id,"a".repeat(64),"admin")).getReason());
        verify(agent,times(1)).request(anyString(),eq("remote.bind"),any());
        var partial=enrollment(false,id,"a".repeat(64));partial.addProperty("acceptedRequestId",id);
        assertThrows(RuntimeException.class,()->RemoteManagementAdapter.projectEnrollment(partial));
        final var bad=enrollment(true,id,"a".repeat(64));bad.addProperty("clientCertificateSha256","bad");
        assertThrows(RuntimeException.class,()->RemoteManagementAdapter.projectEnrollment(bad));
    }
    @Test void malformedEnrollmentReferencesAndOperatorAreRejectedWithoutCallingAgent() throws Exception {
        var agent=mock(LocalAgentService.class);var service=new RemoteManagementAdapter(agent);String id=UUID.randomUUID().toString();
        for(String user:new String[]{"","\nadmin","a".repeat(129)}) {
            assertEquals(RemoteManagementService.Reason.INVALID_ARGUMENT,assertThrows(RemoteManagementService.Failure.class,()->service.bindIdentity(id,id,"a".repeat(64),user)).getReason());
        }
        assertThrows(RemoteManagementService.Failure.class,()->service.bindIdentity("bad",id,"a".repeat(64),"admin"));
        assertThrows(RemoteManagementService.Failure.class,()->service.bindIdentity(id,"../path","a".repeat(64),"admin"));
        assertThrows(RemoteManagementService.Failure.class,()->service.bindIdentity(id,id,"PRIVATE KEY","admin"));verifyNoInteractions(agent);
    }

}
