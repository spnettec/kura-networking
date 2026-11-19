/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Future;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.RecoveryHealthCheck;
import org.eclipse.kura.configuration.RecoveryVerificationService;
import org.osgi.framework.BundleContext;
import org.osgi.framework.startlevel.FrameworkStartLevel;

/** Read-only evidence from a normal profile. Never waits for agent during Kura startup. */
final class OrdinaryStartupCommand implements AutoCloseable {
    private final BundleContext context;
    private final String profileId;
    interface RuntimeView {
        long pid();
        List<String> arguments();
        String recoveryRequest();
    }
    private final RuntimeView runtime;
    private final String instanceId = UUID.randomUUID().toString();
    private final ThreadPoolExecutor checks = new ThreadPoolExecutor(1,1,0,TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(1), task->{Thread t=new Thread(task,"ordinary-startup-health");t.setDaemon(true);return t;});
    private record Report(int schema,String handoffId,String profileId,String nonce,String approvedSnapshotSha256,String observerInstanceId,
            long processId,int frameworkStartLevel,boolean ordinaryLoad,boolean ready,
            List<RecoveryVerificationService.ComponentState> components,List<ProviderState> providers,List<RecoveryVerificationService.CheckState> checks) { }
    private record ProviderState(String id,boolean available,boolean unique) { }

    OrdinaryStartupCommand(BundleContext context,String profileId) {
        this(context,profileId,new RuntimeView(){
            public long pid(){return ProcessHandle.current().pid();}
            public List<String> arguments(){return java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments();}
            public String recoveryRequest(){return System.getProperty("kura.recovery.request");}
        });
    }
    OrdinaryStartupCommand(BundleContext context,String profileId,RuntimeView runtime) {
        this.context=context;this.profileId=profileId;this.runtime=runtime;
    }
    private record Association(int schemaVersion,String operationId,String planSha256,String nonce,String observerInstanceId,
            String profileId,long processId,int frameworkStartLevel,boolean ordinaryLoad) { }

    /** Read JVM/unit association only. No CM reads or business/provider callbacks. */
    JsonObject association(JsonObject params) {
        if(!params.keySet().equals(Set.of("operationId","planSha256","nonce"))){throw new IllegalArgumentException();}
        String operation=text(params,"operationId"),plan=text(params,"planSha256"),nonce=text(params,"nonce");
        var id=UUID.fromString(operation);
        if(id.equals(new UUID(0,0)) || !id.toString().equals(operation) || !plan.matches("[0-9a-f]{64}")
                || !nonce.matches("[0-9a-f]{64}")){throw new IllegalArgumentException();}
        if(this.context==null || !this.profileId.matches("profile-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {throw new IllegalStateException();}
        var args=this.runtime.arguments();
        String profile="-Dkura.management.ordinary.profile.id=",enabled="-Dkura.management.ordinary.verification.enabled=";
        if(args.stream().filter(arg->arg.startsWith(profile)).count()!=1 || !args.contains(profile+this.profileId)
                || args.stream().filter(arg->arg.startsWith(enabled)).count()!=1 || !args.contains(enabled+"true")) {
            throw new IllegalStateException();
        }
        long pid=this.runtime.pid();
        if(pid<=0 || pid>Integer.MAX_VALUE){throw new IllegalStateException();}
        int level=this.context.getBundle(0).adapt(FrameworkStartLevel.class).getStartLevel();
        boolean ordinary=this.runtime.recoveryRequest()==null && args.stream().noneMatch(arg->arg.startsWith("-Dkura.recovery.request"));
        return new Gson().toJsonTree(new Association(1,operation,plan,nonce,this.instanceId,this.profileId,pid,level,ordinary)).getAsJsonObject();
    }

    JsonObject executable(JsonObject params) throws java.io.IOException {
        if (!params.keySet().equals(Set.of("operationId", "planSha256", "nonce", "executableProcessId"))) {
            throw new IllegalArgumentException();
        }
        JsonObject challenge = params.deepCopy();
        var processId = challenge.remove("executableProcessId");
        long pid = this.runtime.pid();
        if (!processId.isJsonPrimitive() || !processId.getAsJsonPrimitive().isNumber()
                || !Long.toString(pid).equals(processId.getAsString())) {
            throw new IllegalArgumentException();
        }
        if (!association(challenge).get("ordinaryLoad").getAsBoolean()) {
            throw new IllegalStateException();
        }
        return KernelExecutable.observe(pid);
    }

    JsonObject read(ConfigurationService configuration,JsonObject params) throws Exception {
        if(!params.keySet().equals(Set.of("handoffId","profileId","nonce","snapshotSha256","componentPids","checkIds"))) {throw new IllegalArgumentException();}
        String id=text(params,"handoffId"),profile=text(params,"profileId"),nonce=text(params,"nonce"),snapshot=text(params,"snapshotSha256");
        String uuid="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
        if(!id.matches("handoff-"+uuid) || !profile.matches("profile-"+uuid) || !nonce.matches("[0-9a-f]{64}") || !snapshot.matches("[0-9a-f]{64}")) {throw new IllegalArgumentException();}
        if(!profile.equals(this.profileId) || this.context==null) {throw new IllegalStateException();}
        List<String> pids=RecoveryVerificationCommand.names(params,"componentPids"),ids=RecoveryVerificationCommand.names(params,"checkIds");
        int level=this.context.getBundle(0).adapt(FrameworkStartLevel.class).getStartLevel();
        boolean ordinary=System.getProperty("kura.recovery.request")==null;
        Set<String> registered=configuration.getConfigurableComponentPids();
        List<RecoveryVerificationService.ComponentState> components=new ArrayList<>();
        for(String pid:pids){components.add(new RecoveryVerificationService.ComponentState(pid,registered.contains(pid)));}
        var references=this.context.getServiceReferences(RecoveryHealthCheck.class,null);
        var selected=new java.util.LinkedHashMap<String,List<org.osgi.framework.ServiceReference<RecoveryHealthCheck>>>();
        List<ProviderState> providers=new ArrayList<>();
        for(String checkId:ids){var matching=references.stream().filter(ref->checkId.equals(ref.getProperty(RecoveryHealthCheck.ID_PROPERTY))).toList();
            selected.put(checkId,matching);providers.add(new ProviderState(checkId,!matching.isEmpty(),matching.size()==1));}
        // Ordinary profiles may finish above the controlled-recovery level.
        // Selected live providers still establish application readiness.
        boolean ready=ordinary && level>=5 && components.stream().allMatch(c->c.registered()) && providers.stream().allMatch(p->p.available());
        List<RecoveryVerificationService.CheckState> results=new ArrayList<>();
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(1);
        for(String checkId:ids) {
            boolean passed=false;
            if(ready) {
                var matching=selected.get(checkId);
                if(matching.size()==1 && System.nanoTime()<deadline) {
                    var ref=matching.getFirst();var provider=this.context.getService(ref);Future<Boolean> result=null;
                    try {
                        if(provider!=null){result=this.checks.submit(()->provider.verify(new RecoveryVerificationService.Context(id,snapshot)));
                            passed=Boolean.TRUE.equals(result.get(Math.max(1,deadline-System.nanoTime()),TimeUnit.NANOSECONDS));}
                    }catch(Exception ignored){/* A hung provider occupies this single worker; no unbounded replacement threads. */}
                    finally{if(result!=null){result.cancel(true);}this.context.ungetService(ref);}
                }
            }
            results.add(new RecoveryVerificationService.CheckState(checkId,passed));
        }
        return new Gson().toJsonTree(new Report(2,id,profile,nonce,snapshot,this.instanceId,ProcessHandle.current().pid(),
                level,ordinary,ready,components,providers,results)).getAsJsonObject();
    }
    private static String text(JsonObject params,String key) {
        var value=params.get(key);
        if(value==null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()){throw new IllegalArgumentException();}
        return value.getAsString();
    }
    @Override public void close(){this.checks.shutdownNow();}
}
