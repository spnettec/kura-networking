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
    static JsonObject associationParams(){var params=new JsonObject();params.addProperty("operationId","22222222-2222-4222-8222-222222222222");params.addProperty("planSha256","a".repeat(64));params.addProperty("nonce","b".repeat(64));return params;}
    static List<String> profileArgs(){return List.of("-Dkura.management.ordinary.profile.id="+PROFILE,"-Dkura.management.ordinary.verification.enabled=true","-Dfixture.private.key=not-a-real-secret");}
    static OrdinaryStartupCommand.RuntimeView runtime(List<String> args,String recovery){return new OrdinaryStartupCommand.RuntimeView(){public long pid(){return 1234;}public List<String> arguments(){return args;}public String recoveryRequest(){return recovery;}};}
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
    @Test void networkAssociationReadsJvmIdentityWithoutCmOrBusinessCallbacksOrArgumentDisclosure() throws Exception {
        var f=fixture();when(f.level.getStartLevel()).thenReturn(6);
        try(var command=new OrdinaryStartupCommand(f.context,PROFILE,runtime(profileArgs(),null))){
            var result=command.association(associationParams());assertEquals(9,result.size());assertEquals(1,result.get("schemaVersion").getAsInt());
            assertEquals(1234,result.get("processId").getAsInt());assertEquals(PROFILE,result.get("profileId").getAsString());
            assertEquals(6,result.get("frameworkStartLevel").getAsInt());assertTrue(result.get("ordinaryLoad").getAsBoolean());
            assertEquals(associationParams().get("nonce"),result.get("nonce"));assertFalse(result.toString().contains("not-a-real-secret"));
            verifyNoInteractions(f.configuration,f.provider);verify(f.context,never()).getServiceReferences(RecoveryHealthCheck.class,null);
        }
    }
    @Test void networkAssociationBridgeRequiresExplicitObserverAndSanitizesCallerFailures() throws Exception {
        String key="kura.management.ordinary.verification.enabled",prior=System.getProperty(key);
        try {
            var f=fixture();var request=new JsonObject();request.addProperty("method","kura.network.startup.profile");request.add("params",associationParams());
            System.clearProperty(key);var bridge=new ManagementBridge();bridge.setConfigurationService(f.configuration);
            assertEquals("FORBIDDEN",bridge.handle(request).get("error").getAsString());
            System.setProperty(key,"true");bridge=new ManagementBridge();bridge.setConfigurationService(f.configuration);
            try(var command=new OrdinaryStartupCommand(f.context,PROFILE,runtime(profileArgs(),null))){
                bridge.setOrdinaryStartupCommand(command);assertEquals(1234,bridge.handle(request).getAsJsonObject("result").get("processId").getAsInt());
                request.getAsJsonObject("params").addProperty("processId","caller-secret-canary");var refused=bridge.handle(request);
                assertTrue(refused.has("error"));assertFalse(refused.toString().contains("caller-secret-canary"));
            }
            verifyNoInteractions(f.configuration,f.provider);
        }finally{if(prior==null)System.clearProperty(key);else System.setProperty(key,prior);}
    }
    @Test void networkAssociationRefusesCallerReadinessAndDuplicateOrOverriddenJvmFlags() throws Exception {
        var f=fixture();
        try(var command=new OrdinaryStartupCommand(f.context,PROFILE,runtime(profileArgs(),null))){
            for(String field:List.of("profileId","processId","ready","snapshotSha256")){
                var params=associationParams();params.addProperty(field,"caller-value");assertThrows(IllegalArgumentException.class,()->command.association(params));
            }
        }
        for(List<String> args:List.of(List.<String>of(),List.of("-Dkura.management.ordinary.profile.id="+PROFILE,"-Dkura.management.ordinary.verification.enabled=false"),
                List.of("-Dkura.management.ordinary.profile.id="+PROFILE,"-Dkura.management.ordinary.profile.id="+PROFILE,"-Dkura.management.ordinary.verification.enabled=true"))){
            try(var command=new OrdinaryStartupCommand(f.context,PROFILE,runtime(args,null))){assertThrows(IllegalStateException.class,()->command.association(associationParams()));}
        }
        verifyNoInteractions(f.provider);
    }
    @Test void networkAssociationReportsRecoveryAndFrameworkStateWithoutInventingReadiness() throws Exception {
        var f=fixture();when(f.level.getStartLevel()).thenReturn(4);
        try(var command=new OrdinaryStartupCommand(f.context,PROFILE,runtime(profileArgs(),"/retained-request"))){
            var result=command.association(associationParams());assertFalse(result.get("ordinaryLoad").getAsBoolean());assertEquals(4,result.get("frameworkStartLevel").getAsInt());
        }
        var args=new java.util.ArrayList<>(profileArgs());args.add("-Dkura.recovery.request=/retained-request");
        try(var command=new OrdinaryStartupCommand(f.context,PROFILE,runtime(args,null))){assertFalse(command.association(associationParams()).get("ordinaryLoad").getAsBoolean());}
        verifyNoInteractions(f.provider);
    }
    @Test void actualJavaChildAssociationUsesItsOwnPidAndExpandedJvmArguments() throws Exception {
        var javaExecutable=java.nio.file.Path.of(System.getProperty("java.home"),"bin","java").toString();
        var args=new java.util.ArrayList<String>();args.add(javaExecutable);args.add("-Xmx64m");args.addAll(profileArgs());
        args.add("-cp");args.add(System.getProperty("surefire.test.class.path",System.getProperty("java.class.path")));args.add(AssociationProbe.class.getName());
        var builder=new ProcessBuilder(args);for(String key:List.of("JAVA_TOOL_OPTIONS","JDK_JAVA_OPTIONS","_JAVA_OPTIONS")){builder.environment().remove(key);}
        var child=builder.start();try{
            assertTrue(child.waitFor(10,java.util.concurrent.TimeUnit.SECONDS));String output=new String(child.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
            String errors=new String(child.getErrorStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);assertEquals(0,child.exitValue(),errors);
            var result=JsonParser.parseString(output).getAsJsonObject();assertEquals(child.pid(),result.get("processId").getAsLong());assertEquals(PROFILE,result.get("profileId").getAsString());
            assertTrue(result.get("ordinaryLoad").getAsBoolean());assertFalse(output.contains("not-a-real-secret"));
        }finally{child.destroyForcibly();child.waitFor(2,java.util.concurrent.TimeUnit.SECONDS);}
    }
    public static final class AssociationProbe {
        public static void main(String[] args) throws Exception {
            var loader=OrdinaryStartupCommandTest.class.getClassLoader();
            var level=(FrameworkStartLevel)java.lang.reflect.Proxy.newProxyInstance(loader,new Class<?>[]{FrameworkStartLevel.class},(p,m,a)->m.getName().equals("getStartLevel")?6:null);
            var bundle=(Bundle)java.lang.reflect.Proxy.newProxyInstance(loader,new Class<?>[]{Bundle.class},(p,m,a)->m.getName().equals("adapt")?level:null);
            var context=(BundleContext)java.lang.reflect.Proxy.newProxyInstance(loader,new Class<?>[]{BundleContext.class},(p,m,a)->m.getName().equals("getBundle")?bundle:null);
            try(var command=new OrdinaryStartupCommand(context,System.getProperty("kura.management.ordinary.profile.id"))){System.out.print(command.association(associationParams()));}
        }
    }
}
