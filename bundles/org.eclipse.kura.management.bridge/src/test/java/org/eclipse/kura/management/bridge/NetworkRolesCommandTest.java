package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.util.Map;
import org.eclipse.kura.configuration.*;
import org.junit.jupiter.api.Test;

class NetworkRolesCommandTest {
    private static final String PID="org.eclipse.kura.net.admin.NetworkConfigurationService";
    private static JsonObject request() {
        var f=new JsonObject();f.addProperty("version",1);f.addProperty("kind","request");
        f.addProperty("requestId","roles");f.addProperty("method","kura.network.roles");f.add("params",new JsonObject());return f;
    }
    @Test void readsOnlyTheFixedPairedCmRoleViewAndNeverExportsOtherValues() throws Exception {
        var configuration=mock(ConfigurationService.class);var revisions=mock(ConfigurationRevisionService.class);
        var component=mock(ComponentConfiguration.class);when(component.getPid()).thenReturn(PID);
        when(component.getConfigurationProperties()).thenReturn(Map.of("net.interfaces","eth0,eth1",
            "net.interface.eth0.type","ETHERNET","net.interface.eth0.config.ip4.status","netIPv4StatusEnabledWAN",
            "net.interface.eth1.type","ETHERNET","net.interface.eth1.config.ip4.status","netIPv4StatusEnabledLAN",
            "net.interface.eth1.config.nat.enabled",true,"password","must-not-export"));
        when(revisions.readRevision(PID)).thenReturn(new ConfigurationRevisionService.Read(component,"opaque-paired-revision"));
        var bridge=new ManagementBridge();bridge.setConfigurationService(configuration);bridge.setConfigurationRevisionService(revisions);
        var reply=bridge.handle(request());assertFalse(reply.has("error"),reply.toString());
        var value=reply.getAsJsonObject("result");assertEquals("opaque-paired-revision",value.get("revision").getAsString());
        assertEquals(PID,value.get("pid").getAsString());assertEquals(2,value.getAsJsonArray("interfaces").size());
        assertFalse(reply.toString().contains("must-not-export"));verify(revisions).readRevision(PID);verifyNoInteractions(configuration);
    }
    @Test void callerCannotSelectAnotherConfigurationOrSupplyAClaimedRole() {
        var bridge=new ManagementBridge();var f=request();f.getAsJsonObject("params").addProperty("pid","another.pid");
        assertEquals("INVALID_ARGUMENT",bridge.handle(f).get("error").getAsString());
    }
    @Test void fenceNeedsTheOptionalActualWriterAndChecksItOnBothSidesOfThePairedRead() throws Exception {
        var bridge=new ManagementBridge();var revisions=mock(ConfigurationRevisionService.class);bridge.setConfigurationRevisionService(revisions);
        var f=request();f.addProperty("method","kura.network.fence");
        assertEquals("UNSUPPORTED",bridge.handle(f).get("error").getAsString());verifyNoInteractions(revisions);
        var writer=mock(org.eclipse.kura.net.transaction.NetworkWriterStateService.class);bridge.setNetworkWriterStateService(writer);
        var component=mock(ComponentConfiguration.class);when(component.getPid()).thenReturn(PID);when(component.getConfigurationProperties()).thenReturn(Map.of());
        when(revisions.readRevision(PID)).thenReturn(new ConfigurationRevisionService.Read(component,"paired-fence-revision"));
        var reply=bridge.handle(f);assertFalse(reply.has("error"),reply.toString());assertTrue(reply.getAsJsonObject("result").get("fenced").getAsBoolean());
        var order=inOrder(writer,revisions);order.verify(writer).requireAgentQuiescent();order.verify(revisions).readRevision(PID);order.verify(writer).requireAgentQuiescent();
        verify(revisions,times(1)).readRevision(PID);
    }
    @Test void lostWriterBindingCannotBecomeAQuiescenceReceipt() throws Exception {
        var bridge=new ManagementBridge();var revisions=mock(ConfigurationRevisionService.class);bridge.setConfigurationRevisionService(revisions);
        var writer=mock(org.eclipse.kura.net.transaction.NetworkWriterStateService.class);bridge.setNetworkWriterStateService(writer);
        var component=mock(ComponentConfiguration.class);when(component.getPid()).thenReturn(PID);when(component.getConfigurationProperties()).thenReturn(Map.of());
        when(revisions.readRevision(PID)).thenAnswer(invocation->{bridge.unsetNetworkWriterStateService(writer);return new ConfigurationRevisionService.Read(component,"paired-revision");});
        var f=request();f.addProperty("method","kura.network.fence");assertEquals("CONFLICT",bridge.handle(f).get("error").getAsString());
    }
    @Test void malformedCmTypesMissingTypeAndWrongIpv4FamilyAreNotInventedDefaults() throws Exception {
        for(Map<String,Object> properties:java.util.List.<Map<String,Object>>of(
                Map.of("net.interfaces",java.util.List.of("eth0")),Map.of("net.interfaces","eth0"),
                Map.of("net.interfaces","eth0","net.interface.eth0.type","ETHERNET","net.interface.eth0.config.nat.enabled","true"),
                Map.of("net.interfaces","eth0","net.interface.eth0.type","ETHERNET","net.interface.eth0.config.ip4.status","netIPv6StatusEnabledWAN"))) {
            var revisions=mock(ConfigurationRevisionService.class);var component=mock(ComponentConfiguration.class);
            when(component.getPid()).thenReturn(PID);when(component.getConfigurationProperties()).thenReturn(properties);
            when(revisions.readRevision(PID)).thenReturn(new ConfigurationRevisionService.Read(component,"paired-revision"));
            var bridge=new ManagementBridge();bridge.setConfigurationRevisionService(revisions);
            assertEquals("CONFLICT",bridge.handle(request()).get("error").getAsString());
        }
    }

    private static ComponentConfiguration owned() {
        var component=mock(ComponentConfiguration.class);when(component.getPid()).thenReturn(PID);
        when(component.getConfigurationProperties()).thenReturn(new java.util.HashMap<>(Map.of(
            "net.interfaces","eth0","net.interface.eth0.type","ETHERNET",
            "net.interface.eth0.config.ip4.status","netIPv4StatusEnabledWAN",
            "nm.delegation.operationId","12345678-1234-4123-8123-123456789abc",
            "nm.delegation.planSha256","a".repeat(64),"nm.delegation.mirrorSha256","b".repeat(64),
            "nm.delegation.confirmedRevision","confirmed-delegation-revision","password","must-not-export")));
        return component;
    }
    private static Map<String,ComponentConfiguration> cohort(ComponentConfiguration network) {
        var result=new java.util.HashMap<String,ComponentConfiguration>();result.put(PID,network);
        for(String pid:java.util.List.of(NetworkRolesCommand.V4,NetworkRolesCommand.V6)) {
            String prefix=pid.equals(NetworkRolesCommand.V4)?"firewall.":"firewall.ipv6.";
            var properties=new java.util.HashMap<String,Object>();
            properties.put("firewall.agent.revision","4");properties.put("firewall.agent.sourceDigest","c".repeat(64));
            properties.put(prefix+"open.ports","");properties.put(prefix+"port.forwarding","");properties.put(prefix+"nat","");
            properties.put(prefix+"input.policy","accept");properties.put(prefix+"forward.policy","drop");properties.put(prefix+"allow.icmp",true);
            var component=mock(ComponentConfiguration.class);when(component.getPid()).thenReturn(pid);
            when(component.getConfigurationProperties()).thenReturn(properties);result.put(pid,component);
        }
        return result;
    }
    @Test void actualExternalOwnerProjectionUsesOnlyTheConfirmedCoreReaderBetweenTwoWriterChecks() throws Exception {
        var bridge=new ManagementBridge();var revisions=mock(ConfigurationRevisionService.class);
        var writer=mock(org.eclipse.kura.net.transaction.NetworkWriterStateService.class);
        bridge.setConfigurationRevisionService(revisions);bridge.setNetworkWriterStateService(writer);
        var component=owned();var cohort=cohort(component);
        when(revisions.readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS)).thenReturn(cohort);
        var f=request();f.addProperty("method","kura.network.owner");var reply=bridge.handle(f);
        assertFalse(reply.has("error"),reply.toString());var result=reply.getAsJsonObject("result");
        assertEquals(7,result.size());assertEquals(2,result.get("schemaVersion").getAsInt());
        assertEquals("a".repeat(64),result.get("planSha256").getAsString());
        assertEquals("4",result.getAsJsonObject("firewall").get("revision").getAsString());
        assertEquals("c".repeat(64),result.getAsJsonObject("firewall").get("sourceDigest").getAsString());
        assertEquals("confirmed-delegation-revision",result.getAsJsonObject("roles").get("revision").getAsString());
        assertFalse(result.toString().contains("must-not-export"));
        var order=inOrder(writer,revisions);order.verify(writer).requireAgentQuiescent();
        order.verify(revisions).readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS);order.verify(writer).requireAgentQuiescent();
        verify(revisions,never()).readRevision(anyString());
        verify(revisions,never()).readExternalConfirmedConfiguration(anyString());
    }
    @Test void oldProviderAndMissingWriterCannotBeReplacedWithCmClaimsOrAReadinessBoolean() throws Exception {
        var bridge=new ManagementBridge();var revisions=mock(ConfigurationRevisionService.class,org.mockito.Answers.CALLS_REAL_METHODS);
        bridge.setConfigurationRevisionService(revisions);var f=request();f.addProperty("method","kura.network.owner");
        assertEquals("UNSUPPORTED",bridge.handle(f).get("error").getAsString());
        bridge.setNetworkWriterStateService(mock(org.eclipse.kura.net.transaction.NetworkWriterStateService.class));
        assertEquals("UNSUPPORTED",bridge.handle(f).get("error").getAsString());
        verify(revisions,never()).readRevision(anyString());
        f.getAsJsonObject("params").addProperty("ready",true);
        assertEquals("INVALID_ARGUMENT",bridge.handle(f).get("error").getAsString());
    }
    @Test void forgedMissingAndMalformedExternalBindingMetadataIsRefused() throws Exception {
        for(String key:java.util.List.of("nm.delegation.operationId","nm.delegation.planSha256",
                "nm.delegation.mirrorSha256","nm.delegation.confirmedRevision")) {
            var component=owned();component.getConfigurationProperties().put(key,
                key.endsWith("confirmedRevision")?"":"forged");
            var revisions=mock(ConfigurationRevisionService.class);var cohort=cohort(component);
            when(revisions.readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS)).thenReturn(cohort);
            assertThrows(IllegalArgumentException.class,()->NetworkRolesCommand.owner(revisions));
            component.getConfigurationProperties().remove(key);
            assertThrows(IllegalArgumentException.class,()->NetworkRolesCommand.owner(revisions));
        }
    }
    @Test void changingTheCoreBindingDuringOwnerObservationRefusesTheProof() throws Exception {
        var bridge=new ManagementBridge();var revisions=mock(ConfigurationRevisionService.class);
        bridge.setConfigurationRevisionService(revisions);
        bridge.setNetworkWriterStateService(mock(org.eclipse.kura.net.transaction.NetworkWriterStateService.class));
        var cohort=cohort(owned());
        when(revisions.readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS)).thenAnswer(call->{
            bridge.unsetConfigurationRevisionService(revisions);return cohort;
        });
        var f=request();f.addProperty("method","kura.network.owner");
        assertEquals("CONFLICT",bridge.handle(f).get("error").getAsString());
    }

    @Test void networkOnlyOwnerCannotAttestTheTwoAbsentFirewallHandlers() throws Exception {
        var revisions=mock(ConfigurationRevisionService.class);
        var network=owned();
        when(revisions.readExternalConfirmedConfiguration(PID)).thenReturn(network);
        assertThrows(IllegalArgumentException.class,()->NetworkRolesCommand.owner(revisions));
    }

    @Test void confirmedRoleReadUsesTheWholeCohortWhenGenericRevisionIsForbidden() throws Exception {
        var revisions=mock(ConfigurationRevisionService.class);var cohort=cohort(owned());
        when(revisions.readRevision(PID)).thenThrow(new ConfigurationRevisionService.Rejected(ConfigurationRevisionService.Reason.UNSUPPORTED));
        when(revisions.readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS)).thenReturn(cohort);
        assertEquals("confirmed-delegation-revision",NetworkRolesCommand.read(revisions).get("revision").getAsString());
        verify(revisions).readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS);
        verify(revisions,never()).readExternalConfirmedConfiguration(anyString());
    }

    @Test void familyMismatchMissingPidAndMalformedConfirmedPolicyCannotAttestACompleteOwner() throws Exception {
        for(int mode=0;mode<7;mode++) {
            var revisions=mock(ConfigurationRevisionService.class);var cohort=cohort(owned());
            var properties=cohort.get(NetworkRolesCommand.V6).getConfigurationProperties();
            switch(mode) {
                case 0 -> cohort.remove(NetworkRolesCommand.V6);
                case 1 -> properties.put("firewall.agent.revision","5");
                case 2 -> properties.put("firewall.agent.sourceDigest","d".repeat(64));
                case 3 -> properties.put("firewall.agent.revision","0");
                case 4 -> properties.put("firewall.agent.revision","18446744073709551616");
                case 5 -> properties.put("firewall.ipv6.allow.icmp","true");
                case 6 -> properties.put("firewall.ipv6.input.policy","invented");
            }
            when(revisions.readExternalConfirmedConfigurations(NetworkRolesCommand.OWNER_PIDS)).thenReturn(cohort);
            assertThrows(IllegalArgumentException.class,()->NetworkRolesCommand.owner(revisions));
        }
    }

}
