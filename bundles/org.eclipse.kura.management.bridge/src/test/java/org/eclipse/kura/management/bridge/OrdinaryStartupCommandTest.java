/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import org.eclipse.kura.configuration.*;
import org.junit.jupiter.api.Test;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;
import org.osgi.framework.startlevel.FrameworkStartLevel;

class OrdinaryStartupCommandTest {
    static final String PROFILE="profile-11111111-1111-1111-1111-111111111111";
    JsonObject params(){var p=new JsonObject();p.addProperty("handoffId","handoff-22222222-2222-2222-2222-222222222222");p.addProperty("profileId",PROFILE);p.addProperty("nonce","a".repeat(64));p.addProperty("snapshotSha256","b".repeat(64));var pids=new JsonArray();pids.add("business");p.add("componentPids",pids);var checks=new JsonArray();checks.add("business.check");p.add("checkIds",checks);return p;}
    record Fixture(BundleContext context,ConfigurationService configuration,FrameworkStartLevel level,ServiceReference<RecoveryHealthCheck> ref,RecoveryHealthCheck provider) { }
    @SuppressWarnings("unchecked") Fixture fixture() throws Exception {
        var context=mock(BundleContext.class);var configuration=mock(ConfigurationService.class);var bundle=mock(Bundle.class);var level=mock(FrameworkStartLevel.class);
        when(context.getBundle(0)).thenReturn(bundle);when(bundle.adapt(FrameworkStartLevel.class)).thenReturn(level);when(level.getStartLevel()).thenReturn(5);when(configuration.getConfigurableComponentPids()).thenReturn(Set.of("business"));
        ServiceReference<RecoveryHealthCheck> ref=mock(ServiceReference.class);var provider=mock(RecoveryHealthCheck.class);when(ref.getProperty(RecoveryHealthCheck.ID_PROPERTY)).thenReturn("business.check");when(context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of(ref));when(context.getService(ref)).thenReturn(provider);when(provider.verify(any())).thenReturn(true);
        return new Fixture(context,configuration,level,ref,provider);
    }
    @Test void readsActualProcessAndSelectedProvidersWithoutRequiringRecoveryBootstrap() throws Exception {
        var f=fixture();try(var command=new OrdinaryStartupCommand(f.context,PROFILE)){
            var report=command.read(f.configuration,params());assertTrue(report.get("ready").getAsBoolean());assertTrue(report.get("ordinaryLoad").getAsBoolean());assertEquals(ProcessHandle.current().pid(),report.get("processId").getAsLong());assertTrue(report.getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean());
            verify(f.provider).verify(new RecoveryVerificationService.Context(params().get("handoffId").getAsString(),"b".repeat(64)));verify(f.context).ungetService(f.ref);
        }
    }
    @Test void ordinaryProfileAboveControlledLevelStillRequiresRegisteredProviders() throws Exception {
        var f=fixture();when(f.level.getStartLevel()).thenReturn(6);
        try(var command=new OrdinaryStartupCommand(f.context,PROFILE)){
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of());
            var absent=command.read(f.configuration,params());assertFalse(absent.get("ready").getAsBoolean());verifyNoInteractions(f.provider);
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of(f.ref));
            var ready=command.read(f.configuration,params());assertEquals(6,ready.get("frameworkStartLevel").getAsInt());
            assertTrue(ready.get("ready").getAsBoolean());assertTrue(ready.getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean());
            when(f.level.getStartLevel()).thenReturn(4);
            assertFalse(command.read(f.configuration,params()).get("ready").getAsBoolean());verify(f.provider,times(1)).verify(any());
        }
    }
    @Test void unregisteredProviderIsExplicitlyNotReadyEvenWhenAllComponentPidsAreRegistered() throws Exception {
        var f=fixture();try(var command=new OrdinaryStartupCommand(f.context,PROFILE)){
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of());
            var report=command.read(f.configuration,params());assertEquals(2,report.get("schema").getAsInt());assertFalse(report.get("ready").getAsBoolean());
            assertTrue(report.getAsJsonArray("components").get(0).getAsJsonObject().get("registered").getAsBoolean());
            var provider=report.getAsJsonArray("providers").get(0).getAsJsonObject();assertEquals("business.check",provider.get("id").getAsString());assertFalse(provider.get("available").getAsBoolean());verifyNoInteractions(f.provider);
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of(f.ref));
            assertTrue(command.read(f.configuration,params()).get("ready").getAsBoolean());verify(f.provider,times(1)).verify(any());
        }
    }
    @Test void rejectsExtraFieldsWrongProfileAndRecoveryModeAndWaitsForRegisteredComponents() throws Exception {
        var f=fixture();try(var command=new OrdinaryStartupCommand(f.context,PROFILE)){
            var extra=params();extra.addProperty("expectedValue","secret");assertThrows(IllegalArgumentException.class,()->command.read(f.configuration,extra));
            var wrong=params();wrong.addProperty("profileId","profile-33333333-3333-3333-3333-333333333333");assertThrows(IllegalStateException.class,()->command.read(f.configuration,wrong));
            when(f.level.getStartLevel()).thenReturn(4);assertFalse(command.read(f.configuration,params()).get("ready").getAsBoolean());verifyNoInteractions(f.provider);
            when(f.level.getStartLevel()).thenReturn(5);when(f.configuration.getConfigurableComponentPids()).thenReturn(Set.of());assertFalse(command.read(f.configuration,params()).get("ready").getAsBoolean());verifyNoInteractions(f.provider);
            String prior=System.getProperty("kura.recovery.request");try{System.setProperty("kura.recovery.request","/retained-request");var report=command.read(f.configuration,params());assertFalse(report.get("ordinaryLoad").getAsBoolean());assertFalse(report.get("ready").getAsBoolean());}finally{if(prior==null)System.clearProperty("kura.recovery.request");else System.setProperty("kura.recovery.request",prior);}
        }
    }
    @Test void missingDuplicateThrowingAndHungProvidersFailWithinBoundedWorker() throws Exception {
        var f=fixture();try(var command=new OrdinaryStartupCommand(f.context,PROFILE)){
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of());assertFalse(command.read(f.configuration,params()).getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean());
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of(f.ref,f.ref));assertFalse(command.read(f.configuration,params()).getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean());verifyNoInteractions(f.provider);
            when(f.context.getServiceReferences(RecoveryHealthCheck.class,null)).thenReturn(List.of(f.ref));when(f.provider.verify(any())).thenThrow(new IllegalStateException());assertFalse(command.read(f.configuration,params()).getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean());
            var release=new CountDownLatch(1);doAnswer(c->{while(true){try{release.await();return true;}catch(InterruptedException ignored){}}}).when(f.provider).verify(any());
            try{assertTimeoutPreemptively(java.time.Duration.ofSeconds(2),()->assertFalse(command.read(f.configuration,params()).getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean()));assertTimeoutPreemptively(java.time.Duration.ofSeconds(2),()->assertFalse(command.read(f.configuration,params()).getAsJsonArray("checks").get(0).getAsJsonObject().get("passed").getAsBoolean()));}finally{release.countDown();}
        }
    }
    @Test void bridgeDefaultsOffAndEnablesOnlyExplicitReadObserver() throws Exception {
        String key="kura.management.ordinary.verification.enabled",prior=System.getProperty(key);try{
            var f=fixture();var request=new JsonObject();request.addProperty("method","kura.ordinary.verify");request.add("params",params());System.clearProperty(key);var bridge=new ManagementBridge();bridge.setConfigurationService(f.configuration);assertEquals("FORBIDDEN",bridge.handle(request).get("error").getAsString());
            System.setProperty(key,"true");bridge=new ManagementBridge();bridge.setConfigurationService(f.configuration);try(var command=new OrdinaryStartupCommand(f.context,PROFILE)){bridge.setOrdinaryStartupCommand(command);assertTrue(bridge.handle(request).has("result"));}
            System.setProperty(key,"maybe");assertThrows(IllegalArgumentException.class,ManagementBridge::new);
        }finally{if(prior==null)System.clearProperty(key);else System.setProperty(key,prior);}
    }
}
