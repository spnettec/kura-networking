package org.eclipse.kura.netplan.probe;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.ExternalConfigurationHandler.ChangeSource;
import org.eclipse.kura.management.bridge.LocalAgentService;
import org.eclipse.kura.net.status.NetworkStatusService;
import org.eclipse.kura.netplan.NetplanNetworkService;
import org.eclipse.kura.netplan.NetplanTransactionService;
import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceReference;

import com.google.gson.JsonObject;

/** Test-only activator. Calls real SCR services and the actual local Rust agent. */
public final class NetplanRuntimeProbe implements BundleActivator {
    private Thread worker;
    @Override public void start(BundleContext context) {
        worker = new Thread(() -> run(context), "netplan-runtime-probe");
        worker.setDaemon(true);worker.start();
    }
    @Override public void stop(BundleContext context) { if (worker != null) { worker.interrupt(); } }
    private static <T> T service(BundleContext context, Class<T> type) {
        ServiceReference<T> ref = context.getServiceReference(type);
        if (ref == null) { throw new IllegalStateException("not ready: " + type.getSimpleName()); }
        T result = context.getService(ref);
        if (result == null) { throw new IllegalStateException("not ready: " + type.getSimpleName()); }
        context.ungetService(ref);return result;
    }
    private static void require(boolean condition, String message) { if (!condition) { throw new IllegalStateException(message); } }
    private void run(BundleContext context) {
        JsonObject result = new JsonObject();result.addProperty("linuxNetworkValidated",false);
        try {
            NetplanTransactionService transactions = null;
            for (int i=0;i<120;i++) {
                try {
                    transactions=service(context,NetplanTransactionService.class);
                    if (service(context,LocalAgentService.class).isConnected()) { transactions.view();break; }
                } catch (Exception notReady) { transactions=null; }
                Thread.sleep(500);
            }
            require(transactions != null,"real agent unavailable");
            JsonObject before=transactions.view();
            long revision=before.get("revision").getAsLong();
            ConfigurationService config=service(context,ConfigurationService.class);
            Map<String,Object> current=config.getComponentConfiguration(NetplanNetworkService.PID).getConfigurationProperties();
            require(config.getComponentConfigurations().stream().anyMatch(c -> NetplanNetworkService.PID.equals(c.getPid())),
                    "original PID missing from ConfigurationService list");
            require(((Number)current.get("netplan.revision")).longValue()==revision,"wrong confirmed revision");
            require(Boolean.FALSE.equals(current.get("netplan.legacyWrites")),"legacy mutation gate");
            boolean rejected=false;
            try { config.updateConfiguration(NetplanNetworkService.PID,Map.of("netplan.unknown",true)); }
            catch (KuraException expected) { rejected=true; }
            require(rejected,"generic write accepted");
            NetplanNetworkService owner=(NetplanNetworkService)transactions;
            owner.applyConfiguration(Map.of("historical.network","must-not-replay"),ChangeSource.SNAPSHOT_ROLLBACK);
            require(transactions.view().get("revision").getAsLong()==revision,"historical snapshot changed network");
            NetworkStatusService status=service(context,NetworkStatusService.class);
            require(status.getInterfaceIds().equals(java.util.List.of()),"host fixture unexpectedly has managed interfaces");
            require(status.getNetworkStatus("missing").isEmpty(),"missing interface fabricated");
            String full=current.toString();
            require(!full.contains("confirmationToken"),"transaction token in confirmed snapshot view");
            result.addProperty("status","passed");result.addProperty("checks",8);
            result.addProperty("revision",revision);result.addProperty("registeredPid",owner.getPid());
            result.addProperty("javaToRealRustUds",true);result.addProperty("legacyWritesEnabled",false);
        } catch (Throwable error) {
            result.addProperty("status","failed");result.addProperty("error",error.toString());
        }
        try { Files.writeString(Path.of(context.getProperty("kura.netplan.probe.output")),result.toString()); }
        catch (Exception error) { throw new IllegalStateException(error); }
    }
}
