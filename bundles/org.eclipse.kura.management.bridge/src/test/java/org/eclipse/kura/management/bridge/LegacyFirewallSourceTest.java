/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.util.*;
import org.eclipse.kura.configuration.*;
import org.junit.jupiter.api.Test;

class LegacyFirewallSourceTest {
    private static final String V4=NetworkRolesCommand.V4,V6=NetworkRolesCommand.V6;
    private static final String REV="network-original";
    private static ConfigurationRevisionService.StoredReadView view(String pid,boolean present,Map<String,Object> values) {
        var configuration=mock(ComponentConfiguration.class);when(configuration.getPid()).thenReturn(pid);
        when(configuration.getConfigurationProperties()).thenReturn(values);
        return new ConfigurationRevisionService.StoredRead(configuration,"stored:"+(pid.equals(V4)?"a":"b").repeat(64),present);
    }
    private static Map<String,ConfigurationRevisionService.StoredReadView> views(Map<String,Object> v4,Map<String,Object> v6) {
        return Map.of(V4,view(V4,true,v4),V6,view(V6,true,v6));
    }
    private static JsonObject project(Map<String,Object> v4,Map<String,Object> v6) {
        return LegacyFirewallSource.project(REV,views(v4,v6));
    }
    private static Map<String,Object> closed(boolean v6) {
        String p=v6?"firewall.ipv6.":"firewall.";
        return new HashMap<>(Map.of(p+"open.ports","",p+"port.forwarding","",p+"nat",""));
    }
    @Test void absencePreservesTheActualIpv4SafetyDefaultWhileExplicitEmptyStaysClosed() {
        var absent=LegacyFirewallSource.project(REV,Map.of(V4,view(V4,false,Map.of()),V6,view(V6,false,Map.of())));
        assertEquals(2,absent.getAsJsonObject("rules").getAsJsonArray("input").size());
        assertEquals(22,absent.getAsJsonObject("rules").getAsJsonArray("input").get(0).getAsJsonObject().getAsJsonObject("ports").get("first").getAsInt());
        assertFalse(absent.getAsJsonArray("families").get(0).getAsJsonObject().get("present").getAsBoolean());
        assertTrue(absent.getAsJsonArray("families").get(0).getAsJsonObject().getAsJsonObject("properties").isEmpty());
        assertEquals(3,absent.getAsJsonArray("families").get(0).getAsJsonObject().getAsJsonArray("defaultedProperties").size());
        var explicit=project(closed(false),closed(true));assertTrue(explicit.getAsJsonObject("rules").getAsJsonArray("input").isEmpty());
        assertFalse(explicit.get("backendPolicyObserved").getAsBoolean());
        assertFalse(explicit.getAsJsonObject("rules").has("ipv4"));assertFalse(explicit.getAsJsonObject("rules").has("ipv6"));
    }
    @Test void bothFamiliesAndAllStaticRuleFieldsArePreservedWithoutAutomaticNatOrPolicyClaims() {
        var a=closed(false);var b=closed(true);
        a.put("firewall.open.ports","1200:1202,tcp,192.0.2.7/24,eth+, ,aa:bb:cc:dd:ee:ff,2000:2002,#;".replace(", ,",",,"));
        b.put("firewall.ipv6.open.ports","443,udp,2001:db8::/64,,,aa:bb:cc:dd:ee:ff,,#;");
        a.put("firewall.port.forwarding","wan0,lan0,192.0.2.2,tcp,8080,80,TRUE,198.51.100.0/24,aa:bb:cc:dd:ee:ff,1024:2048,#;");
        b.put("firewall.ipv6.port.forwarding","wan0,lan0,2001:db8::2,udp,8081,81,false,2001:db8:1::/64,,,#;");
        a.put("firewall.nat","lan0,wan0,tcp,192.0.2.0/24,198.51.100.0/24,true,#;");
        b.put("firewall.ipv6.nat","lan0,wan0,58,2001:db8::/64,,false,#;");
        var result=project(a,b);var rules=result.getAsJsonObject("rules");
        assertEquals(2,rules.getAsJsonArray("input").size());assertEquals(2,rules.getAsJsonArray("portForward").size());assertEquals(2,rules.getAsJsonArray("nat").size());
        assertEquals(a.get("firewall.port.forwarding"),result.getAsJsonArray("families").get(0).getAsJsonObject().getAsJsonObject("properties").get("firewall.port.forwarding").getAsString());
        for(var value:rules.getAsJsonArray("nat")) {assertFalse(value.getAsJsonObject().get("automatic").getAsBoolean());assertEquals("IP_FORWARDING",value.getAsJsonObject().get("ruleType").getAsString());}
    }
    @Test void malformedOrUnsupportedClausesNeverBecomeAPartialPolicy() {
        String[] invalid={"junk","22,tcp,,,,,,bad;","22,tcp,,,,,,#;;","22,tcp,,,,,,#;bad;",
            "0,tcp,,,,,,#;","65536,tcp,,,,,,#;","200:100,tcp,,,,,,#;","22,TCP,,,,,,#;",
            "22,tcp,example.invalid/24,,,,,#;","22,tcp,192.0.2.7,,,,,#;","22,tcp,2001:db8::/64,,,,,#;"};
        for(String raw:invalid) {
            var values=closed(false);values.put("firewall.open.ports",raw);
            assertThrows(IllegalArgumentException.class,()->project(values,closed(true)),raw);
        }
        for(String invalidBoolean:List.of("ture","1","","yes")) {
            var values=closed(false);values.put("firewall.nat","lan0,wan0,tcp,,,"+invalidBoolean+",#;");
            assertThrows(IllegalArgumentException.class,()->project(values,closed(true)));
        }
    }
    @Test void rawTypesUnknownPropertiesAndPidAliasesAreRejectedWithoutDiscardingAnything() {
        for(var entry:List.of(Map.entry("firewall.open.ports",(Object)new String[]{"22,tcp,,,,,,#;"}),
                Map.entry("firewall.input.policy",(Object)"accept"),Map.entry("kura.service.pid",(Object)"different"),
                Map.entry("secret",(Object)new Password("not-exportable")))) {
            var values=closed(false);values.put(entry.getKey(),entry.getValue());
            assertThrows(IllegalArgumentException.class,()->project(values,closed(true)));
        }
    }
    @Test void legacyNumericZeroMeansAllWhileItsExactOriginalTextIsRetained() {
        var values=closed(false);String raw="lan0,wan0,0,192.0.2.0/24,,true,#;";values.put("firewall.nat",raw);
        var result=project(values,closed(true));
        assertEquals("all",result.getAsJsonObject("rules").getAsJsonArray("nat").get(0).getAsJsonObject().get("protocol").getAsString());
        assertEquals(raw,result.getAsJsonArray("families").get(0).getAsJsonObject().getAsJsonObject("properties").get("firewall.nat").getAsString());
    }
    @Test void wrongCohortPresenceOrStoredRevisionDomainCannotBecomeAStoredSource() {
        assertThrows(IllegalArgumentException.class,()->LegacyFirewallSource.project(REV,Map.of(V4,view(V4,true,closed(false)))));
        assertThrows(IllegalArgumentException.class,()->LegacyFirewallSource.project(REV,Map.of(V4,view(V4,false,closed(false)),V6,view(V6,true,closed(true)))));
        var original=view(V4,true,closed(false));
        var invalid=mock(ConfigurationRevisionService.StoredReadView.class);when(invalid.configuration()).thenReturn(original.configuration());when(invalid.revision()).thenReturn("generic-revision");
        assertThrows(IllegalArgumentException.class,()->LegacyFirewallSource.project(REV,Map.of(V4,invalid,V6,view(V6,true,closed(true)))));
    }
    @Test void readUsesStoredApiAndRefusesChangedStoredOrNetworkRevisionsBeforeReturning() throws Exception {
        var revisions=mock(ConfigurationRevisionService.class);var network=mock(ComponentConfiguration.class);when(network.getPid()).thenReturn(NetworkRolesCommand.PID);
        when(revisions.readRevision(NetworkRolesCommand.PID)).thenReturn(new ConfigurationRevisionService.Read(network,REV));
        var before=views(closed(false),closed(true));when(revisions.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenReturn(before);
        assertEquals("stored.cm.rules.v1",LegacyFirewallSource.read(revisions,REV).get("sourceKind").getAsString());
        verify(revisions,never()).readRevision(V4);verify(revisions,never()).readRevision(V6);
        var changed=new HashMap<>(before);var original=before.get(V4);changed.put(V4,new ConfigurationRevisionService.StoredRead(original.configuration(),"stored:"+"c".repeat(64),true));
        when(revisions.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenReturn(before,changed);
        assertThrows(IllegalArgumentException.class,()->LegacyFirewallSource.read(revisions,REV));
        when(revisions.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenReturn(before);
        when(revisions.readRevision(NetworkRolesCommand.PID)).thenReturn(new ConfigurationRevisionService.Read(network,REV),new ConfigurationRevisionService.Read(network,"changed"));
        assertThrows(IllegalArgumentException.class,()->LegacyFirewallSource.read(revisions,REV));
    }
    @Test void ruleBoundsAndInjectionRefuseBeforeAnyTargetOrBackendOperation() {
        var values=closed(false);values.put("firewall.open.ports","22,tcp,,,,,,#;".repeat(257));
        assertThrows(IllegalArgumentException.class,()->project(values,closed(true)));
        values.put("firewall.open.ports","22,tcp,,eth0\";flush ruleset,,, ,#;".replace(", ,",",,"));
        assertThrows(IllegalArgumentException.class,()->project(values,closed(true)));
    }
}
