package org.eclipse.kura.netplan;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.util.HashMap;
import java.util.Map;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ExternalConfigurationHandler.ChangeSource;
import org.eclipse.kura.management.bridge.LocalAgentException;
import org.eclipse.kura.management.bridge.LocalAgentService;
import org.eclipse.kura.net.status.NetworkInterfaceState;
import org.eclipse.kura.net.status.ethernet.EthernetInterfaceStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

class NetplanNetworkServiceTest {
    private final LocalAgentService agent = mock(LocalAgentService.class);
    private final NetplanNetworkService service = new NetplanNetworkService();
    private JsonObject view;

    @BeforeEach void setup() throws Exception {
        service.setLocalAgentService(agent);
        view = JsonParser.parseString("""
            {"schemaVersion":1,"revision":7,"sourceDigest":"source-7",
             "transaction":{"id":"candidate","state":"WAIT_CONFIRM","confirmationToken":"private-token"},
             "configurations":[{"writable":true,"preserved":{"dhcp6":true,"ipv6-privacy":true},
               "config":{"interface":"test0","dhcp4":false,"addresses":["192.0.2.10/24"],
               "routes":[{"to":"default","via":"192.0.2.1","metric":12}],
               "nameservers":["192.0.2.53","2001:db8::53"],"searchDomains":["example.test"],
               "mtu":1490,"optional":true,"dhcpMetric":100}}],
             "interfaces":[{"name":"test0","wired":true,"physical":false,"mac":"02:00:00:00:00:01","carrier":"1",
               "runtime":{"addresses":["192.0.2.20/24"],"addresses6":["2001:db8::20/64"],"mtu":1490,"link_up":true}},
               {"name":"wlan0","wired":false,"physical":true,"mac":"","carrier":"1","runtime":null}]}
            """).getAsJsonObject();
        when(agent.request(anyString(), eq("network.kura.view"), any())).thenAnswer(call -> view.deepCopy());
    }

    @Test void fixed_original_pid_and_confirmed_projection_do_not_capture_candidate_or_token() throws Exception {
        assertEquals("org.eclipse.kura.net.admin.NetworkConfigurationService", service.getPid());
        Map<String,Object> properties = service.getConfirmedConfiguration().getConfigurationProperties();
        assertEquals(7L, properties.get("netplan.revision"));
        assertEquals("test0", properties.get("net.interfaces"));
        assertEquals("192.0.2.10", properties.get("net.interface.test0.config.ip4.address"));
        assertEquals((short)24, properties.get("net.interface.test0.config.ip4.prefix"));
        assertEquals(1490, properties.get("net.interface.test0.config.mtu"));
        assertFalse(properties.containsKey("net.interface.test0.config.autoconnect"));
        assertArrayEquals(new String[]{"192.0.2.53"}, (String[])properties.get("net.interface.test0.config.ip4.dnsServers"));
        assertArrayEquals(new String[]{"2001:db8::53"}, (String[])properties.get("net.interface.test0.config.ip6.dnsServers"));
        String complete = (String)properties.get("netplan.confirmed");
        assertTrue(complete.contains("ipv6-privacy"));
        assertFalse(complete.contains("private-token"));
        assertFalse(properties.toString().contains("192.0.2.20"));
        // A caller cannot mutate a subsequent authoritative read.
        properties.put("net.interfaces", "forged");
        assertEquals("test0", service.getConfiguration().getConfigurationProperties().get("net.interfaces"));
    }

    @Test void snapshot_rollback_preserves_current_network_and_legacy_mutation_is_rejected() throws Exception {
        service.validateConfiguration(Map.of("netplan.revision",1L),ChangeSource.SNAPSHOT_ROLLBACK);
        service.applyConfiguration(Map.of("net.interface.test0.config.ip4.address","203.0.113.3"),ChangeSource.SNAPSHOT_ROLLBACK);
        Map<String,Object> same = new HashMap<>(service.getConfiguration().getConfigurationProperties());
        service.applyConfiguration(same,ChangeSource.CONFIGURATION_UPDATE);
        assertThrows(KuraException.class,()->service.validateConfiguration(
            Map.of("net.interface.test0.config.ip4.address","203.0.113.3"),ChangeSource.CONFIGURATION_UPDATE));
        assertThrows(KuraException.class,()->service.applyConfiguration(Map.of("new.unknown",true),ChangeSource.CONFIGURATION_UPDATE));
        verify(agent,never()).request(anyString(),eq("network.kura.prepare"),any());
    }

    @Test void unavailable_authority_does_not_fall_back_to_old_mirror() throws Exception {
        service.getConfiguration();
        when(agent.request(anyString(),eq("network.kura.view"),any())).thenThrow(new LocalAgentException("KURA_UNAVAILABLE","x"));
        assertThrows(KuraException.class,service::getConfiguration);
        assertThrows(KuraException.class,()->service.applyConfiguration(Map.of(),ChangeSource.SNAPSHOT_ROLLBACK));
    }

    @Test void adapter_can_start_before_bridge_and_survives_its_lifecycle() throws Exception {
        service.unsetLocalAgentService(agent);
        assertEquals("AGENT_UNAVAILABLE",assertThrows(LocalAgentException.class,service::view).getCode());
        service.setLocalAgentService(agent);
        assertEquals(7L,service.view().get("revision").getAsLong());
        service.unsetLocalAgentService(mock(LocalAgentService.class));
        assertEquals(7L,service.view().get("revision").getAsLong());
    }

    @Test void transaction_service_preserves_request_id_and_pending_outcome_and_does_not_retry() throws Exception {
        JsonObject change = JsonParser.parseString("{\"expectedRevision\":7,\"sourceDigest\":\"source-7\"}").getAsJsonObject();
        JsonObject pending = JsonParser.parseString("{\"id\":\"tx\",\"state\":\"WAIT_CONFIRM\"}").getAsJsonObject();
        when(agent.request(eq("stable-id"),eq("network.kura.prepare"),eq(change))).thenReturn(pending);
        assertEquals("WAIT_CONFIRM",service.prepare("stable-id",change).get("state").getAsString());
        verify(agent,times(1)).request(eq("stable-id"),eq("network.kura.prepare"),eq(change));
        when(agent.request(eq("uncertain"),eq("network.kura.prepare"),any())).thenThrow(new LocalAgentException("TIMEOUT","uncertain"));
        LocalAgentException error=assertThrows(LocalAgentException.class,()->service.prepare("uncertain",change));
        assertEquals("uncertain",error.getRequestId());assertEquals("TIMEOUT",error.getCode());
        verify(agent,times(1)).request(eq("uncertain"),eq("network.kura.prepare"),any());
        verify(agent,never()).request(anyString(),eq("network.kura.confirm"),any());
    }

    @Test void action_methods_use_only_the_delegated_names_and_require_tokens() throws Exception {
        when(agent.request(anyString(),startsWith("network.kura."),any())).thenReturn(new JsonObject());
        service.transaction("tx"); service.confirm("tx","token");service.rollback("tx","token");
        verify(agent).request(anyString(),eq("network.kura.transaction"),argThat(p -> p.size()==1 && p.get("transactionId").getAsString().equals("tx")));
        verify(agent).request(anyString(),eq("network.kura.confirm"),argThat(p -> p.get("confirmationToken").getAsString().equals("token")));
        assertThrows(LocalAgentException.class,()->service.confirm("tx",""));
        assertThrows(LocalAgentException.class,()->service.rollback("tx",null));
        assertThrows(LocalAgentException.class,()->service.transaction(""));
    }

    @Test void status_reports_observed_addresses_instead_of_confirmed_or_candidate_values() throws Exception {
        assertEquals(java.util.List.of("test0"),service.getInterfaceIds());
        EthernetInterfaceStatus status=(EthernetInterfaceStatus)service.getNetworkStatus("test0").orElseThrow();
        assertEquals(NetworkInterfaceState.UNKNOWN,status.getState());
        assertTrue(status.isLinkUp());assertTrue(status.isVirtual());assertEquals(1490,status.getMtu());
        assertEquals("192.0.2.20",status.getInterfaceIp4Addresses().orElseThrow().getAddresses().get(0).getAddress().getHostAddress());
        assertEquals((short)64,status.getInterfaceIp6Addresses().orElseThrow().getAddresses().get(0).getPrefix());
        assertTrue(service.getNetworkStatus("wlan0").isEmpty());
        assertTrue(service.getNetworkStatus("missing").isEmpty());
    }

    @Test void incompatible_view_is_rejected_instead_of_cached() throws Exception {
        view.addProperty("schemaVersion",2);
        assertEquals("PROTOCOL_MISMATCH",assertThrows(LocalAgentException.class,service::view).getCode());
    }

    @Test void profile_requires_reservation_and_absence_of_old_writer() {
        BundleContext context=mock(BundleContext.class);when(context.getBundles()).thenReturn(new Bundle[0]);
        assertThrows(IllegalStateException.class,()->service.activate(context));
        when(context.getProperty("kura.networking.provider")).thenReturn("netplan");
        assertThrows(IllegalStateException.class,()->service.activate(context));
        when(context.getProperty("kura.configuration.external.pids")).thenReturn(service.getPid());
        assertDoesNotThrow(()->service.activate(context));
        Bundle nm=mock(Bundle.class);when(nm.getSymbolicName()).thenReturn("org.eclipse.kura.nm");when(nm.getState()).thenReturn(Bundle.RESOLVED);
        when(context.getBundles()).thenReturn(new Bundle[]{nm});
        assertThrows(IllegalStateException.class,()->service.activate(context));
    }
}
