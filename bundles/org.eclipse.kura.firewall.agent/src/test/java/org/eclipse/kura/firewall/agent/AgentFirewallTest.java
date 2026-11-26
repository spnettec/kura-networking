package org.eclipse.kura.firewall.agent;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.jupiter.api.*;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ExternalConfigurationHandler.ChangeSource;
import org.eclipse.kura.management.bridge.*;
import org.eclipse.kura.net.firewall.*;
import org.eclipse.kura.net.firewall.transaction.*;
import org.eclipse.kura.net.transaction.NetworkWriterStateService;
import org.osgi.framework.*;
import com.google.gson.*;

class AgentFirewallTest {
    private LocalAgentService agent;
    private AgentFirewall provider;
    private JsonObject candidate;
    private JsonObject view;
    @BeforeEach void setup() throws Exception {
        agent=mock(LocalAgentService.class);provider=new AgentFirewall();provider.setLocalAgentService(agent);
        candidate=JsonParser.parseString(new String(getClass().getResourceAsStream("/candidate.json").readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();
        view=new JsonObject();view.addProperty("schemaVersion",1);view.addProperty("revision",9007199254740993L);
        view.addProperty("sourceDigest","a".repeat(64));view.addProperty("initialized",true);view.addProperty("projectable",true);
        view.addProperty("writeEnabled",false);view.add("candidate",candidate);view.add("transaction",JsonNull.INSTANCE);
        when(agent.request(anyString(),eq("firewall.kura.view"),any())).thenAnswer(call->view.deepCopy());
    }
    Map<String,Object> change() { return Map.of("ownerKey","b".repeat(64),"expectedRevision",9007199254740993L,
        "sourceDigest","a".repeat(64),"confirmSeconds",60,"candidate",FirewallValues.map(candidate)); }
    private BundleContext coexistingProfile(NetworkWriterStateService writer) throws Exception {
        BundleContext context=mock(BundleContext.class);Bundle old=mock(Bundle.class),nm=mock(Bundle.class);
        when(old.getSymbolicName()).thenReturn("org.eclipse.kura.net.admin.firewall");when(old.getState()).thenReturn(Bundle.ACTIVE);
        when(nm.getSymbolicName()).thenReturn("org.eclipse.kura.nm");when(nm.getState()).thenReturn(Bundle.ACTIVE);
        when(context.getBundles()).thenReturn(new Bundle[]{old,nm});
        when(context.getProperty("kura.firewall.provider")).thenReturn("agent");
        when(context.getProperty("kura.configuration.external.pids")).thenReturn(FirewallConfigurationService.PID+","+FirewallConfigurationServiceIPv6.PID);
        @SuppressWarnings("unchecked") ServiceReference<NetworkWriterStateService> reference=mock(ServiceReference.class);
        when(reference.getBundle()).thenReturn(nm);when(context.getServiceReferences(NetworkWriterStateService.class,null)).thenReturn(List.of(reference));
        when(context.getService(reference)).thenReturn(writer);return context;
    }
    @Test void installedLegacyBundleCanRemainWhenBothWritersAreDurablyDrainedAndNoLegacyFacadeIsRegistered() throws Exception {
        NetworkWriterStateService writer=mock(NetworkWriterStateService.class);BundleContext context=coexistingProfile(writer);
        assertDoesNotThrow(()->provider.activate(context));
        verify(writer).requireAgentQuiescent();verifyNoInteractions(agent);
    }
    @Test void propertySelectionAndInstalledBundlesNeverSubstituteForDrainOrAUniqueObserver() throws Exception {
        NetworkWriterStateService writer=mock(NetworkWriterStateService.class);BundleContext context=coexistingProfile(writer);
        doThrow(new org.eclipse.kura.KuraException(org.eclipse.kura.KuraErrorCode.CONFIGURATION_ERROR,"not drained")).when(writer).requireAgentQuiescent();
        assertThrows(IllegalStateException.class,()->provider.activate(context));verifyNoInteractions(agent);
        reset(writer);when(context.getServiceReferences(NetworkWriterStateService.class,null)).thenReturn(List.of());
        assertThrows(IllegalStateException.class,()->provider.activate(context));verifyNoInteractions(agent);
    }
    @Test void registeredLegacyOrForeignFacadeIsRefusedEvenAfterDrain() throws Exception {
        for(boolean ipv6:List.of(false,true)) {
            NetworkWriterStateService writer=mock(NetworkWriterStateService.class);BundleContext context=coexistingProfile(writer);
            Bundle old=context.getBundles()[0];
            if(ipv6) {
                @SuppressWarnings("unchecked") ServiceReference<FirewallConfigurationServiceIPv6> ref=mock(ServiceReference.class);
                when(ref.getBundle()).thenReturn(old);when(context.getServiceReferences(FirewallConfigurationServiceIPv6.class,null)).thenReturn(List.of(ref));
            }else {
                @SuppressWarnings("unchecked") ServiceReference<FirewallConfigurationService> ref=mock(ServiceReference.class);
                when(ref.getBundle()).thenReturn(old);when(context.getServiceReferences(FirewallConfigurationService.class,null)).thenReturn(List.of(ref));
            }
            assertThrows(IllegalStateException.class,()->provider.activate(context));verifyNoInteractions(agent);
        }
    }
    @Test void observerReplacementDuringDrainAndLostBindingsRefuseFurtherAgentCalls() throws Exception {
        NetworkWriterStateService writer=mock(NetworkWriterStateService.class);BundleContext context=coexistingProfile(writer);
        var before=context.getServiceReferences(NetworkWriterStateService.class,null).iterator().next();
        @SuppressWarnings("unchecked") ServiceReference<NetworkWriterStateService> replacement=mock(ServiceReference.class);
        when(context.getServiceReferences(NetworkWriterStateService.class,null)).thenReturn(List.of(before),List.of(replacement));
        assertThrows(IllegalStateException.class,()->provider.activate(context));verify(context).ungetService(before);verifyNoInteractions(agent);
        BundleContext later=coexistingProfile(writer);provider.activate(later);provider.deactivate();
        assertEquals("CONFLICT",assertThrows(FirewallTransactionException.class,()->provider.getFirewallView()).getCode());verifyNoInteractions(agent);
    }
    @Test void coexistenceIsRecheckedBeforeEveryReadWithoutCallingAgentOnFailedDrain() throws Exception {
        NetworkWriterStateService writer=mock(NetworkWriterStateService.class);BundleContext context=coexistingProfile(writer);provider.activate(context);
        doThrow(new org.eclipse.kura.KuraException(org.eclipse.kura.KuraErrorCode.CONFIGURATION_ERROR,"fence lost")).when(writer).requireAgentQuiescent();
        assertEquals("CONFLICT",assertThrows(FirewallTransactionException.class,()->provider.getFirewallView()).getCode());verifyNoInteractions(agent);
    }
    @Test void completeNullableKuraCandidateSurvivesJdkMapBoundary() throws Exception {
        JsonObject full=JsonParser.parseString(new String(getClass().getResourceAsStream("/full-candidate.json").readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();
        Gson gson=new GsonBuilder().setObjectToNumberStrategy(ToNumberPolicy.BIG_DECIMAL).create();
        Map<String,Object> raw=gson.fromJson(full,Map.class);
        assertEquals(full,FirewallValues.json(raw));
        assertDoesNotThrow(()->KuraFirewallCandidate.decode(FirewallValues.json(raw)));
    }
    @Test void defaultProfileFailsClosedAndNmIsNotRejected() {
        BundleContext ctx=mock(BundleContext.class);when(ctx.getBundles()).thenReturn(new Bundle[0]);
        assertThrows(IllegalStateException.class,()->provider.activate(ctx));
        when(ctx.getProperty("kura.firewall.provider")).thenReturn("agent");
        when(ctx.getProperty("kura.configuration.external.pids")).thenReturn(FirewallConfigurationService.PID+","+FirewallConfigurationServiceIPv6.PID);
        Bundle nm=mock(Bundle.class);when(nm.getSymbolicName()).thenReturn("org.eclipse.kura.nm");when(nm.getState()).thenReturn(Bundle.ACTIVE);
        when(ctx.getBundles()).thenReturn(new Bundle[]{nm});assertDoesNotThrow(()->provider.activate(ctx));
        Bundle old=mock(Bundle.class);when(old.getSymbolicName()).thenReturn("org.eclipse.kura.net.admin.firewall");when(old.getState()).thenReturn(Bundle.RESOLVED);
        when(ctx.getBundles()).thenReturn(new Bundle[]{nm,old});assertThrows(IllegalStateException.class,()->provider.activate(ctx));
    }
    @Test void missingAgentNeverBecomesAStartupReferenceOrAnEmptyFirewall() {
        provider.unsetLocalAgentService(agent);
        assertEquals("AGENT_UNAVAILABLE",assertThrows(FirewallTransactionException.class,()->provider.getFirewallView()).getCode());
        assertThrows(KuraException.class,()->provider.getFirewallConfiguration());
    }
    @Test void typedSnapshotAndPropertiesUseOneConfirmedViewAndKeepIntegerPrecision() throws Exception {
        FirewallSnapshot snap=provider.getFirewallSnapshot();assertEquals(9007199254740993L,snap.getView().get("revision"));
        assertEquals(1,snap.getIpv4().getOpenPortConfigs().size());assertEquals(1,snap.getIpv6().getPortForwardConfigs().size());
        verify(agent,times(1)).request(anyString(),eq("firewall.kura.view"),any());
        snap.getView().clear();assertEquals(9007199254740993L,provider.getFirewallView().get("revision"));
        Map<String,Object> props=provider.getConfirmedConfiguration().getConfigurationProperties();
        assertEquals("9007199254740993",props.get("firewall.agent.revision"));assertFalse(props.toString().contains("ownerKey"));
        AgentFirewallIPv6 six=new AgentFirewallIPv6();six.setLocalAgentService(agent);
        Map<String,Object> p6=six.getConfirmedConfiguration().getConfigurationProperties();assertTrue(p6.containsKey("firewall.ipv6.port.forwarding"));
        assertFalse(p6.containsKey("firewall.port.forwarding"));
    }
    @Test void confirmedIpv6PropertiesExportTheTypedDestinationForCoreSnapshots() throws Exception {
        JsonObject full=JsonParser.parseString(new String(getClass().getResourceAsStream("/full-candidate.json").readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();
        view.add("candidate",full);
        AgentFirewallIPv6 six=new AgentFirewallIPv6();six.setLocalAgentService(agent);
        String typed=six.getFirewallConfiguration().getPortForwardConfigs().get(0).getIPAddress().getHostAddress();
        Map<String,Object> properties=six.getConfirmedConfiguration().getConfigurationProperties();
        String exported=(String)properties.get("firewall.ipv6.port.forwarding");
        assertEquals(typed,exported.split(",")[2]);
        assertEquals("wan0,lan0,2001:db8:2:0:0:0:0:2,tcp,18088,18089,true,2001:db8:1:0:0:0:0:2/128,02:00:00:00:00:02,20005:20006,#",exported);
        six.validateConfiguration(properties,ChangeSource.CONFIGURATION_UPDATE);
        verify(agent,never()).request(anyString(),eq("firewall.kura.prepare"),any());
    }
    @Test void uninitializedAndOldSchemasAreNeverFabricatedAsEmptyConfirmedRules() throws Exception {
        view.add("candidate",JsonNull.INSTANCE);view.addProperty("projectable",false);view.addProperty("initialized",false);
        assertNull(provider.getFirewallSnapshot().getIpv4());assertThrows(KuraException.class,()->provider.getFirewallConfiguration());
        view.addProperty("initialized",true);assertThrows(KuraException.class,()->provider.getConfirmedConfiguration());
    }
    @Test void snapshotRollbackDoesNotReadOrRewindTheIndependentOwner() throws Exception {
        provider.unsetLocalAgentService(agent);provider.applyConfiguration(Map.of("firewall.open.ports",""),ChangeSource.SNAPSHOT_ROLLBACK);
        verifyNoInteractions(agent);
    }
    @Test void matchingPropertiesAreReadOnlyAndLegacyChangesAreRefused() throws Exception {
        var props=provider.getConfirmedConfiguration().getConfigurationProperties();
        provider.validateConfiguration(props,ChangeSource.CONFIGURATION_UPDATE);
        assertThrows(KuraException.class,()->provider.applyConfiguration(Map.of("firewall.open.ports",""),ChangeSource.CONFIGURATION_UPDATE));
        assertThrows(KuraException.class,()->provider.setFirewallNatConfiguration(List.of()));
        assertThrows(UnsupportedOperationException.class,()->provider.addFloodingProtectionRules(Set.of(),Set.of(),Set.of()));
        verify(agent,atLeastOnce()).request(anyString(),eq("firewall.kura.view"),any());
    }
    @Test void lostPrepareReplyIsUnknownAndIsNeverRetried() throws Exception {
        when(agent.request(eq("original"),eq("firewall.kura.prepare"),any())).thenThrow(new LocalAgentException("TIMEOUT","original"));
        assertEquals("UNKNOWN",assertThrows(FirewallTransactionException.class,()->provider.prepareFirewallChange("original",change())).getCode());
        verify(agent,times(1)).request(eq("original"),eq("firewall.kura.prepare"),any());
    }
    @Test void malformedMutationReplyIsUnknownRatherThanInvalidInput() throws Exception {
        JsonObject broken=new JsonObject();broken.addProperty("revision",1.5);
        when(agent.request(anyString(),eq("firewall.kura.prepare"),any())).thenReturn(broken);
        assertEquals("UNKNOWN",assertThrows(FirewallTransactionException.class,()->provider.prepareFirewallChange("bad-reply",change())).getCode());
    }
    @Test void malformedActionReplyRetainsTheIdSentToTheAgent() throws Exception {
        for (String action : List.of("confirm", "rollback")) {
            String method = "firewall.kura." + action;
            JsonObject malformed = new JsonObject();
            malformed.addProperty("revision", 1.5);
            when(agent.request(anyString(), eq(method), any())).thenReturn(malformed);
            FirewallTransactionException failure = assertThrows(FirewallTransactionException.class, () -> {
                if ("confirm".equals(action)) {
                    provider.confirmFirewallChange("transaction", "owner", "token");
                } else {
                    provider.rollbackFirewallChange("transaction", "owner", "token");
                }
            });
            var sent = org.mockito.ArgumentCaptor.forClass(String.class);
            verify(agent, times(1)).request(sent.capture(), eq(method), any());
            assertEquals("UNKNOWN", failure.getCode());
            assertEquals(sent.getValue(), failure.getRequestId());
        }
    }
    @Test void outcomeUsesANewReadIdAndTheExactOriginalChange() throws Exception {
        when(agent.request(anyString(),eq("firewall.kura.outcome"),any())).thenAnswer(c->{
            assertNotEquals("original",c.getArgument(0));JsonObject p=c.getArgument(2);
            assertEquals("original",p.get("originalRequestId").getAsString());
            assertEquals(FirewallValues.json(change()),p.getAsJsonObject("change"));return new JsonObject();});
        provider.getFirewallOutcome("original",change());verify(agent,times(1)).request(anyString(),eq("firewall.kura.outcome"),any());
        verify(agent,never()).request(anyString(),eq("firewall.kura.prepare"),any());
    }
    @Test void badLocalInputMakesNoTransportCall() {
        assertEquals("INVALID_ARGUMENT",assertThrows(FirewallTransactionException.class,()->provider.prepareFirewallChange("bad id",change())).getCode());
        verifyNoInteractions(agent);
    }
    @Test void structuredConflictRemainsKnownAndDoesNotTriggerReadOrResubmit() throws Exception {
        when(agent.request(anyString(),eq("firewall.kura.confirm"),any())).thenThrow(new LocalAgentException("CONFLICT","confirm"));
        assertEquals("CONFLICT",assertThrows(FirewallTransactionException.class,()->provider.confirmFirewallChange("id","b".repeat(64),"token")).getCode());
        verify(agent,times(1)).request(anyString(),eq("firewall.kura.confirm"),any());
    }
    @Test void exactOutputPolicyAppearsInBothCoreConfirmedPropertyViewsAndCannotBeSilentlyEdited() throws Exception {
        candidate.addProperty("schemaVersion",4);candidate.getAsJsonObject("ipv4").addProperty("outputPolicy","drop");candidate.getAsJsonObject("ipv6").addProperty("outputPolicy","accept");view.add("candidate",candidate);
        Map<String,Object> four=provider.getConfirmedConfiguration().getConfigurationProperties();assertEquals("drop",four.get("firewall.output.policy"));
        AgentFirewallIPv6 six=new AgentFirewallIPv6();six.setLocalAgentService(agent);Map<String,Object> other=six.getConfirmedConfiguration().getConfigurationProperties();assertEquals("accept",other.get("firewall.ipv6.output.policy"));assertFalse(other.containsKey("firewall.output.policy"));
        provider.validateConfiguration(four,ChangeSource.CONFIGURATION_UPDATE);four.put("firewall.output.policy","accept");assertThrows(KuraException.class,()->provider.validateConfiguration(four,ChangeSource.CONFIGURATION_UPDATE));
        verify(agent,never()).request(anyString(),eq("firewall.kura.prepare"),any());
    }

}
