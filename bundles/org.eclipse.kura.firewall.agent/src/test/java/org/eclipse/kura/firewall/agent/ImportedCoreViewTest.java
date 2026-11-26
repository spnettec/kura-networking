package org.eclipse.kura.firewall.agent;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.eclipse.kura.management.bridge.LocalAgentService;
import org.junit.jupiter.api.Test;

/** Cross-language contract from the actual Rust Core request against a fresh
 * original journal and synthetic kernel/Java transports. No live acceptance. */
class ImportedCoreViewTest {
    @Test void actualRustImportedResponsePreservesBothCoreConfigurationsAndOriginalLayout() throws Exception {
        JsonObject response = JsonParser.parseString(new String(getClass()
                .getResourceAsStream("/imported-core-view-v39.json").readAllBytes(), StandardCharsets.UTF_8))
                .getAsJsonObject();
        LocalAgentService transport = mock(LocalAgentService.class);
        when(transport.request(anyString(), eq("firewall.kura.view"), any())).thenAnswer(c -> response.deepCopy());
        AgentFirewall four = new AgentFirewall(); four.setLocalAgentService(transport);
        var snapshot = four.getFirewallSnapshot();
        assertEquals(2, snapshot.getIpv4().getOpenPortConfigs().size());
        assertEquals(2, snapshot.getIpv6().getOpenPortConfigs().size());
        assertEquals(1, snapshot.getIpv4().getPortForwardConfigs().size());
        assertEquals(1, snapshot.getIpv6().getPortForwardConfigs().size());
        assertEquals(2, snapshot.getIpv4().getNatConfigs().size());
        assertEquals(2, snapshot.getIpv6().getNatConfigs().size());
        assertEquals(2, snapshot.getIpv4().getAutoNatConfigs().size());
        assertEquals(2, snapshot.getIpv6().getAutoNatConfigs().size());
        assertEquals(response, FirewallValues.json(snapshot.getView()));
        verify(transport, times(1)).request(anyString(), eq("firewall.kura.view"), any());

        assertEquals("nft.imported.confirmed.v1", snapshot.getView().get("sourceKind"));
        assertEquals(false, snapshot.getView().get("writeEnabled"));
        assertEquals("IMPORTED_LAYOUT_UPDATE_UNAVAILABLE", snapshot.getView().get("writeRestriction"));
        assertEquals("structuredKuraConfiguration", snapshot.getView().get("policyScope"));
        JsonObject source = response.getAsJsonObject("preservedSource");
        assertEquals("initializationAcknowledgement", source.get("kernelObservation").getAsString());
        JsonObject originalFour = source.getAsJsonObject("families").getAsJsonObject("ipv4");
        assertEquals(3, originalFour.getAsJsonObject("additionalRules").size());
        assertEquals(3, originalFour.getAsJsonObject("layout").getAsJsonArray("tables").size());
        assertTrue(originalFour.getAsJsonObject("layout").getAsJsonArray("tables").get(0)
                .getAsJsonObject().getAsJsonArray("rules").asList().stream()
                .anyMatch(rule -> "-j RETURN".equals(rule.getAsJsonObject().get("specification").getAsString())));

        Map<String, Object> p4 = four.getConfirmedConfiguration().getConfigurationProperties();
        AgentFirewallIPv6 six = new AgentFirewallIPv6(); six.setLocalAgentService(transport);
        Map<String, Object> p6 = six.getConfirmedConfiguration().getConfigurationProperties();
        for (var item : Map.of("firewall.", p4, "firewall.ipv6.", p6).entrySet()) {
            assertEquals("drop", item.getValue().get(item.getKey() + "input.policy"));
            assertEquals("drop", item.getValue().get(item.getKey() + "forward.policy"));
            assertEquals("accept", item.getValue().get(item.getKey() + "output.policy"));
            assertEquals(true, item.getValue().get(item.getKey() + "allow.icmp"));
            assertEquals("1", item.getValue().get("firewall.agent.revision"));
            assertEquals(response.get("sourceDigest").getAsString(), item.getValue().get("firewall.agent.sourceDigest"));
        }
        assertTrue(p4.containsKey("firewall.open.ports")); assertTrue(p6.containsKey("firewall.ipv6.open.ports"));
        assertFalse(p6.containsKey("firewall.open.ports"));
        verify(transport, never()).request(anyString(), eq("firewall.kura.prepare"), any());
        verify(transport, never()).request(anyString(), eq("firewall.kura.confirm"), any());
        verify(transport, never()).request(anyString(), eq("firewall.kura.rollback"), any());
    }
}
