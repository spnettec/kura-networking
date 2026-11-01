package org.eclipse.kura.netplan;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.kura.management.bridge.LocalAgentException;
import org.eclipse.kura.management.bridge.LocalAgentService;
import org.eclipse.kura.net.transaction.NetworkTransactionException;
import org.eclipse.kura.net.transaction.NetworkTransactionService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

class NetplanPublicTransactionsTest {
    private final LocalAgentService agent = mock(LocalAgentService.class);
    private final NetplanNetworkService provider = new NetplanNetworkService();

    private NetworkTransactionService service() {
        this.provider.setLocalAgentService(this.agent);
        return this.provider;
    }

    @Test void revisionPrecisionAndDetachedNestedValuesSurviveThePublicBoundary() throws Exception {
        JsonObject response = JsonParser.parseString("{\"transactionId\":\"t1\",\"state\":\"WAIT_CONFIRM\","
                + "\"revision\":9007199254740993,\"large\":18446744073709551615,\"items\":[{\"mtu\":1500}]}" ).getAsJsonObject();
        when(this.agent.request(eq("same-request"), eq("network.kura.prepare"), any())).thenReturn(response);
        NetworkTransactionService service = service();
        Map<String, Object> input = Map.of("expectedRevision", new BigDecimal("9007199254740993"),
                "sourceDigest", "digest", "confirmSeconds", 120, "config", Map.of("interface", "eth0"));
        Map<String, Object> result = service.prepareNetworkChange("same-request", input);
        assertEquals(9007199254740993L, result.get("revision"));
        assertEquals(new BigInteger("18446744073709551615"), result.get("large"));
        ArgumentCaptor<JsonObject> sent = ArgumentCaptor.forClass(JsonObject.class);
        verify(this.agent).request(eq("same-request"), eq("network.kura.prepare"), sent.capture());
        assertEquals("9007199254740993", sent.getValue().get("expectedRevision").toString());
        ((List<?>) result.get("items")).clear();
        assertEquals(1, response.getAsJsonArray("items").size());
        assertEquals("eth0", ((Map<?, ?>) input.get("config")).get("interface"));
    }

    @Test void fractionalAndArbitraryValuesAreRejectedBeforeCallingAgent() {
        NetworkTransactionService service = service();
        for (Object bad : List.of(3.0d, new BigDecimal("1.5"), new Object(), new int[] { 1 })) {
            NetworkTransactionException error = assertThrows(NetworkTransactionException.class,
                    () -> service.prepareNetworkChange("id", Map.of("expectedRevision", bad)));
            assertEquals("INVALID_ARGUMENT", error.getCode());
        }
        verifyNoInteractions(this.agent);
    }

    @Test void cyclicInputIsBoundedAndDoesNotReachTheSocket() {
        NetworkTransactionService service = service();
        List<Object> cycle = new ArrayList<>(); cycle.add(cycle);
        assertEquals("INVALID_ARGUMENT", assertThrows(NetworkTransactionException.class,
                () -> service.prepareNetworkChange("id", Map.of("config", cycle))).getCode());
        verifyNoInteractions(this.agent);
    }

    @Test void timeoutPreservesCorrelationAndNeverRetriesOrFallsBack() throws Exception {
        when(this.agent.request(eq("durable-id"), eq("network.kura.prepare"), any()))
                .thenThrow(new LocalAgentException("TIMEOUT", "durable-id"));
        NetworkTransactionException error = assertThrows(NetworkTransactionException.class,
                () -> service().prepareNetworkChange("durable-id", Map.of()));
        assertEquals("TIMEOUT", error.getCode());
        assertEquals("durable-id", error.getRequestId());
        verify(this.agent, times(1)).request(eq("durable-id"), eq("network.kura.prepare"), any());
        verifyNoMoreInteractions(this.agent);
    }

    @Test void queriesHaveNoTokenAndExplicitActionsKeepTokensInParameters() throws Exception {
        when(this.agent.request(anyString(), anyString(), any()))
                .thenReturn(JsonParser.parseString("{\"state\":\"COMMITTED\"}").getAsJsonObject());
        NetworkTransactionService service = service();
        service.getNetworkTransaction("transaction");
        service.confirmNetworkChange("transaction", "secret-token");
        service.rollbackNetworkChange("transaction", "secret-token");
        verify(this.agent).request(anyString(), eq("network.kura.transaction"),
                argThat(p -> p.getAsJsonObject().keySet().equals(java.util.Set.of("transactionId"))));
        for (String method : List.of("network.kura.confirm", "network.kura.rollback")) {
            verify(this.agent).request(anyString(), eq(method),
                    argThat(p -> "secret-token".equals(p.getAsJsonObject().get("confirmationToken").getAsString())));
        }
    }

    @Test void missingAgentAndMalformedReplyRemainTypedFailures() throws Exception {
        assertEquals("AGENT_UNAVAILABLE", assertThrows(NetworkTransactionException.class,
                () -> this.provider.getNetworkTransaction("transaction")).getCode());
        when(this.agent.request(anyString(), anyString(), any()))
                .thenReturn(JsonParser.parseString("{\"revision\":1.5}").getAsJsonObject());
        assertEquals("PROTOCOL_MISMATCH", assertThrows(NetworkTransactionException.class,
                () -> service().getNetworkTransaction("transaction")).getCode());
    }
}
