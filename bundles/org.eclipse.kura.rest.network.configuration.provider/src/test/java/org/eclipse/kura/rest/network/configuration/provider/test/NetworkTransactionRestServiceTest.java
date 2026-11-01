package org.eclipse.kura.rest.network.configuration.provider.test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.math.BigDecimal;
import java.lang.reflect.Method;
import java.util.Map;

import org.eclipse.kura.internal.rest.network.configuration.NetworkTransactionRestService;
import org.eclipse.kura.net.transaction.NetworkTransactionException;
import org.eclipse.kura.net.transaction.NetworkTransactionService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.core.Response;

class NetworkTransactionRestServiceTest {
    private final NetworkTransactionService service = mock(NetworkTransactionService.class);
    private final NetworkTransactionRestService resource = new NetworkTransactionRestService();

    private NetworkTransactionRestService resource() {
        this.resource.setNetworkTransactionService(this.service);
        return this.resource;
    }
    private static JsonObject json(String source) { return JsonParser.parseString(source).getAsJsonObject(); }
    private static String error(Response response) {
        return (String) ((Map<?, ?>) ((Map<?, ?>) response.getEntity()).get("error")).get("code");
    }

    @Test void candidateIs202AndLargeRevisionIsNeverRoundedByRestDeserialization() throws Exception {
        when(this.service.prepareNetworkChange(eq("stable-id"), anyMap()))
                .thenReturn(Map.of("state", "WAIT_CONFIRM", "transactionId", "t", "confirmationToken", "secret"));
        Response response = resource().prepare(json("{\"requestId\":\"stable-id\",\"change\":{"
                + "\"expectedRevision\":9007199254740993,\"config\":{\"mtu\":1500}}}"));
        assertEquals(202, response.getStatus());
        assertEquals("no-store", response.getHeaderString("Cache-Control"));
        ArgumentCaptor<Map<String, Object>> sent = ArgumentCaptor.forClass(Map.class);
        verify(this.service).prepareNetworkChange(eq("stable-id"), sent.capture());
        assertEquals(new BigDecimal("9007199254740993"), sent.getValue().get("expectedRevision"));
    }

    @Test void unknownEnvelopeFieldsAndWrongStringTypesNeverReachTheOwner() {
        NetworkTransactionRestService resource = resource();
        for (String request : new String[] {"{}", "{\"requestId\":1,\"change\":{}}",
                "{\"requestId\":\"id\",\"change\":{},\"extra\":true}",
                "{\"requestId\":\"id\",\"change\":[]}"}) {
            Response response = resource.prepare(json(request));
            assertEquals(400, response.getStatus());
            assertEquals("INVALID_ARGUMENT", error(response));
        }
        verifyNoInteractions(this.service);
    }

    @Test void queriesNeedNoTokenAndExplicitActionsSendOnlyBodyTokens() throws Exception {
        when(this.service.getNetworkTransaction("tx-1")).thenReturn(Map.of("state", "WAIT_CONFIRM"));
        when(this.service.confirmNetworkChange("tx-1", "secret")).thenReturn(Map.of("state", "COMMITTED"));
        when(this.service.rollbackNetworkChange("tx-1", "secret")).thenReturn(Map.of("state", "ROLLED_BACK"));
        NetworkTransactionRestService resource = resource();
        assertEquals(200, resource.transaction("tx-1").getStatus());
        assertEquals(200, resource.confirm("tx-1", json("{\"confirmationToken\":\"secret\"}")).getStatus());
        assertEquals(200, resource.rollback("tx-1", json("{\"confirmationToken\":\"secret\"}")).getStatus());
        verify(this.service).getNetworkTransaction("tx-1");
        verify(this.service).confirmNetworkChange("tx-1", "secret");
        verify(this.service).rollbackNetworkChange("tx-1", "secret");
        assertEquals(400, resource.confirm("tx-1", json("{\"confirmationToken\":\"secret\",\"extra\":1}")).getStatus());
        assertEquals(400, resource.confirm("tx-1", json("{\"confirmationToken\":true}")).getStatus());
        assertEquals(400, resource.transaction("../invalid").getStatus());
        verifyNoMoreInteractions(this.service);
    }

    @Test void lostReplyReturnsTypedTimeoutOnceWithoutLeakingTokenOrRewritingConfiguration() throws Exception {
        when(this.service.confirmNetworkChange("tx", "secret-token"))
                .thenThrow(new NetworkTransactionException("TIMEOUT", "original-request"));
        Response response = resource().confirm("tx", json("{\"confirmationToken\":\"secret-token\"}"));
        assertEquals(504, response.getStatus());
        assertEquals("TIMEOUT", error(response));
        String body = new Gson().toJson(response.getEntity());
        assertTrue(body.contains("original-request"));
        assertFalse(body.contains("secret-token"));
        verify(this.service, times(1)).confirmNetworkChange("tx", "secret-token");
        verifyNoMoreInteractions(this.service);
    }

    @Test void absentOrUnboundProviderIs503AndCannotFallBackToLegacyWriter() throws Exception {
        assertEquals(503, this.resource.view().getStatus());
        NetworkTransactionRestService resource = resource();
        NetworkTransactionService other = mock(NetworkTransactionService.class);
        resource.unsetNetworkTransactionService(other);
        when(this.service.getNetworkView()).thenReturn(Map.of("schemaVersion", 1));
        assertEquals(200, resource.view().getStatus());
        resource.unsetNetworkTransactionService(this.service);
        assertEquals(503, resource.view().getStatus());
        verify(this.service, times(1)).getNetworkView();
        verifyNoMoreInteractions(this.service);
    }

    @Test void protocolErrorsRetainStatusAndResponsesCannotBeCached() throws Exception {
        NetworkTransactionRestService resource = resource();
        Map<String, Integer> errors = Map.of("FORBIDDEN", 403, "NOT_FOUND", 404, "CONFLICT", 409,
                "UNSUPPORTED", 422, "RESOURCE_EXHAUSTED", 429, "PROTOCOL_MISMATCH", 502,
                "RECOVERY_REQUIRED", 409);
        for (Map.Entry<String, Integer> entry : errors.entrySet()) {
            doThrow(new NetworkTransactionException(entry.getKey(), "safe-id")).when(this.service).getNetworkView();
            Response response = resource.view();
            assertEquals(entry.getValue(), response.getStatus());
            assertEquals(entry.getKey(), error(response));
            assertEquals("no-store", response.getHeaderString("Cache-Control"));
        }
    }

    @Test void everyEndpointKeepsTheExistingNetworkPermissionAndNoTokenInPaths() {
        int endpoints = 0;
        for (Method method : NetworkTransactionRestService.class.getDeclaredMethods()) {
            if (method.isAnnotationPresent(GET.class) || method.isAnnotationPresent(POST.class)) {
                endpoints++;
                assertArrayEquals(new String[] { "network.configuration" }, method.getAnnotation(RolesAllowed.class).value());
                jakarta.ws.rs.Path path = method.getAnnotation(jakarta.ws.rs.Path.class);
                if (path != null) { assertFalse(path.value().toLowerCase().contains("token")); }
            }
        }
        assertEquals(5, endpoints);
    }
}
