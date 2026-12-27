package org.eclipse.kura.management.bridge;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.system.SystemService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Activation never waits for agent connectivity. Reader, writer and Kura calls are independent. */
public final class ManagementBridge implements LocalAgentService, org.eclipse.kura.management.RemoteManagementService {
    private static final Logger LOG = LoggerFactory.getLogger(ManagementBridge.class);
    private volatile ConfigurationService configuration;
    private volatile org.eclipse.kura.net.transaction.NetworkWriterStateService networkWriter;
    private volatile org.eclipse.kura.configuration.ConfigurationRevisionService revisions;
    private volatile org.eclipse.kura.crypto.CryptoService crypto;
    private volatile boolean running;
    private volatile SocketChannel connecting;
    private volatile Session session;
    private Thread connectionThread;
    private ScheduledExecutorService deadlines;
    private ThreadPoolExecutor calls;
    private final Duration timeout;
    private final java.util.Set<String> updatePids;
    private final boolean snapshots;
    private final boolean recoveryVerification = configuredVerification();
    private volatile org.eclipse.kura.configuration.RecoveryVerificationService recoveryVerifier;
    private final boolean recoveryCompletion = configuredCompletion();
    private volatile org.eclipse.kura.configuration.RecoveryCompletionService recoveryCompleter;
    private final boolean ordinaryVerification = configuredOrdinaryVerification();
    private OrdinaryStartupCommand ordinaryProbe;
    private volatile ConfigurationOutcome outcomes;
    private SystemService system;
    private volatile org.eclipse.kura.configuration.metatype.OCDService ocds;
    private volatile org.eclipse.kura.core.inventory.InventoryHandlerV1 inventory;
    private volatile org.eclipse.kura.deployment.agent.DeploymentAgentService deploymentAgent;
    private final ConcurrentHashMap<String, org.eclipse.kura.security.tamper.detection.TamperDetectionService> tamperServices = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, org.eclipse.kura.security.keystore.KeystoreService> keystoreServices = new ConcurrentHashMap<>();
    private final DeploymentCommands deployments = new DeploymentCommands();
    /** An Agent whose allowlist predates the catalog/deployment methods refuses the whole registration; it then gets the base methods. */
    private volatile boolean catalogOffered = true;
    private volatile boolean exchangeOffered = true;
    private volatile boolean ioOffered = true;
    private volatile boolean workspaceOffered = true;
    private final Semaphore outgoing = new Semaphore(4);
    private final ConcurrentHashMap<String, Pending> pending = new ConcurrentHashMap<>();

    private record Pending(Session owner, String method, CompletableFuture<JsonObject> result, long boundedDeadline) { }

    private static final Duration CONNECTION_BUDGET = Duration.ofSeconds(20);
    // Leave time for the registered Agent's 65-second response and frame delivery.
    private static final Duration IMPORTED_AUTHORITY_BUDGET = Duration.ofSeconds(70);
    private static final java.util.Set<String> IMPORTED_AUTHORITY_METHODS = java.util.Set.of(
            "firewall.kura.imported.review", "firewall.kura.imported.prepare", "firewall.kura.imported.apply",
            "firewall.kura.imported.confirm", "firewall.kura.imported.rollback",
            "firewall.kura.imported.source.review", "firewall.kura.imported.source.observe");

    public ManagementBridge() { this(Duration.ofSeconds(25)); }
    ManagementBridge(Duration timeout) { this(timeout, configuredUpdatePids(), configuredSnapshots()); }
    ManagementBridge(Duration timeout, java.util.Set<String> updatePids) { this(timeout, updatePids, false); }
    ManagementBridge(Duration timeout, java.util.Set<String> updatePids, boolean snapshots) {
        this.timeout = timeout; this.updatePids = java.util.Set.copyOf(updatePids); this.snapshots = snapshots;
    }
    private static boolean configuredSnapshots() {
        String value = System.getProperty("kura.management.snapshot.enabled", "false");
        if (value.equals("true")) { return true; }
        if (value.equals("false") || value.isEmpty()) { return false; }
        throw new IllegalArgumentException("Invalid snapshot policy");
    }
    private static boolean configuredVerification() {
        String value=System.getProperty("kura.management.recovery.verification.enabled","false");
        if(value.equals("true")){return true;}
        if(value.equals("false") || value.isEmpty()){return false;}
        throw new IllegalArgumentException("Invalid recovery verification policy");
    }
    public void setRecoveryVerificationService(org.eclipse.kura.configuration.RecoveryVerificationService value) { this.recoveryVerifier=value; }
    private static boolean configuredCompletion() {
        String value=System.getProperty("kura.management.recovery.completion.enabled","false");
        if(value.equals("true")){return true;}
        if(value.equals("false") || value.isEmpty()){return false;}
        throw new IllegalArgumentException("Invalid recovery completion policy");
    }
    private static boolean configuredOrdinaryVerification() {
        String value=System.getProperty("kura.management.ordinary.verification.enabled","false");
        if(value.equals("true")){return true;}
        if(value.equals("false") || value.isEmpty()){return false;}
        throw new IllegalArgumentException("Invalid ordinary verification policy");
    }
    synchronized void setOrdinaryStartupCommand(OrdinaryStartupCommand value){this.ordinaryProbe=value;}
    private synchronized OrdinaryStartupCommand ordinaryProbe() {
        if(this.ordinaryProbe==null) {
            var bundle=org.osgi.framework.FrameworkUtil.getBundle(ManagementBridge.class);
            if(bundle==null){throw new IllegalStateException();}
            this.ordinaryProbe=new OrdinaryStartupCommand(bundle.getBundleContext(),System.getProperty("kura.management.ordinary.profile.id",""));
        }
        return this.ordinaryProbe;
    }
    public void setRecoveryCompletionService(org.eclipse.kura.configuration.RecoveryCompletionService value) { this.recoveryCompleter=value; }
    public void unsetRecoveryCompletionService(org.eclipse.kura.configuration.RecoveryCompletionService value) {
        if(this.recoveryCompleter==value){this.recoveryCompleter=null;}
    }
    public void unsetRecoveryVerificationService(org.eclipse.kura.configuration.RecoveryVerificationService value) {
        if(this.recoveryVerifier==value){this.recoveryVerifier=null;}
    }
    private static java.util.Set<String> configuredUpdatePids() {
        try {
            return configuredUpdatePids(Path.of("/etc/kura/management-configuration-update.pids"),
                    System.getProperty("kura.management.configuration.update.pids", ""));
        } catch (IOException | IllegalArgumentException error) {
            LOG.warn("Configuration updates disabled because the local PID allowlist is unsafe or invalid");
            return java.util.Set.of();
        }
    }

    static java.util.Set<String> configuredUpdatePids(Path path, String value) throws IOException {
        byte[] installed = AgentPeerPolicy.readOptionalRootFile(path, 65536);
        if (installed != null) {
            if (!value.isBlank()) {
                throw new IllegalArgumentException("Multiple configuration update policies");
            }
            value = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(installed)).toString();
        }
        if (value.length() > 65536) { throw new IllegalArgumentException("Invalid configuration update policy"); }
        var pids = java.util.Arrays.stream(value.split(",")).map(String::trim).filter(v -> !v.isEmpty())
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        if (pids.size() > 128 || pids.stream().anyMatch(v -> v.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 512
                || v.codePoints().anyMatch(Character::isISOControl))) {
            throw new IllegalArgumentException("Invalid configuration update policy");
        }
        return pids;
    }
    public void setNetworkWriterStateService(org.eclipse.kura.net.transaction.NetworkWriterStateService value){this.networkWriter=value;}
    public void setCryptoService(org.eclipse.kura.crypto.CryptoService value){this.crypto=value;}
    public void unsetCryptoService(org.eclipse.kura.crypto.CryptoService value){if(this.crypto==value)this.crypto=null;}
    public void unsetNetworkWriterStateService(org.eclipse.kura.net.transaction.NetworkWriterStateService value){if(this.networkWriter==value)this.networkWriter=null;}
    public void setConfigurationService(ConfigurationService value) { this.configuration = value; }
    public void unsetConfigurationService(ConfigurationService value) { if (this.configuration == value) { this.configuration = null; } }
    public void setConfigurationRevisionService(org.eclipse.kura.configuration.ConfigurationRevisionService value) { this.revisions = value; }
    public void unsetConfigurationRevisionService(org.eclipse.kura.configuration.ConfigurationRevisionService value) {
        if (this.revisions == value) { this.revisions = null; }
    }
    void setOutcomeStore(ConfigurationOutcome value) { this.outcomes = value; }
    public void setSystemService(SystemService value) { this.system = value; }
    public void setOcdService(org.eclipse.kura.configuration.metatype.OCDService value) { this.ocds = value; }
    public void unsetOcdService(org.eclipse.kura.configuration.metatype.OCDService value) { if (this.ocds == value) { this.ocds = null; } }
    public void setInventoryHandler(org.eclipse.kura.core.inventory.InventoryHandlerV1 value) { this.inventory = value; }
    public void unsetInventoryHandler(org.eclipse.kura.core.inventory.InventoryHandlerV1 value) { if (this.inventory == value) { this.inventory = null; } }
    public void setDeploymentAgentService(org.eclipse.kura.deployment.agent.DeploymentAgentService value) { this.deploymentAgent = value; }
    public void unsetDeploymentAgentService(org.eclipse.kura.deployment.agent.DeploymentAgentService value) { if (this.deploymentAgent == value) { this.deploymentAgent = null; } }
    public void bindTamperDetectionService(org.eclipse.kura.security.tamper.detection.TamperDetectionService service, java.util.Map<String, Object> properties) {
        String pid = servicePid(properties);
        if (pid != null && service != null) { this.tamperServices.put(pid, service); }
    }
    public void unbindTamperDetectionService(org.eclipse.kura.security.tamper.detection.TamperDetectionService service, java.util.Map<String, Object> properties) {
        String pid = servicePid(properties);
        if (pid != null) { this.tamperServices.remove(pid, service); }
    }
    public void bindKeystoreService(org.eclipse.kura.security.keystore.KeystoreService service, java.util.Map<String, Object> properties) {
        String pid = servicePid(properties);
        if (pid != null && service != null) { this.keystoreServices.put(pid, service); }
    }
    public void unbindKeystoreService(org.eclipse.kura.security.keystore.KeystoreService service, java.util.Map<String, Object> properties) {
        String pid = servicePid(properties);
        if (pid != null) { this.keystoreServices.remove(pid, service); }
    }
    private static String servicePid(java.util.Map<String, Object> properties) {
        if (properties == null) { return null; }
        Object kuraPid = properties.get("kura.service.pid");
        if (kuraPid instanceof String && !((String) kuraPid).isBlank()) { return (String) kuraPid; }
        Object osgiPid = properties.get("service.pid");
        if (osgiPid instanceof String && !((String) osgiPid).isBlank()) { return (String) osgiPid; }
        return null;
    }
    public void activate() {
        if (this.outcomes == null) { this.outcomes = ConfigurationOutcome.configured(this.system); }
        this.running = true;
        this.calls = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(4), runnable -> {
            Thread thread = new Thread(runnable, "management-bridge-call"); thread.setDaemon(true); return thread;
        });
        this.deadlines = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "management-bridge-deadline"); thread.setDaemon(true); return thread;
        });
        this.connectionThread = new Thread(this::connectLoop, "management-bridge-reader");
        this.connectionThread.setDaemon(true);
        this.connectionThread.start();
    }
    public void deactivate() {
        this.running = false;
        close(this.connecting);
        Session current = this.session;
        if (current != null) { current.close(); }
        if (this.connectionThread != null) { this.connectionThread.interrupt(); }
        if (this.deadlines != null) { this.deadlines.shutdownNow(); }
        if (this.calls != null) { this.calls.shutdownNow(); }
        if (this.ordinaryProbe != null) { this.ordinaryProbe.close(); }
        this.deployments.close();
    }

    @Override
    public boolean isConnected() {
        Session current = this.session;
        return this.running && current != null && !current.closed;
    }
    @Override public String connectionIdentity() {
        Session current=this.session;return isConnected() && current!=null?current.identity:null;
    }
    @Override public JsonElement requestOnConnection(String identity,String id,String method,JsonObject params,Duration budget) throws LocalAgentException {
        Session current=this.session;
        if(identity==null || current==null || !identity.equals(current.identity))throw new LocalAgentException("AGENT_UNAVAILABLE",id);
        Duration limit = method != null && IMPORTED_AUTHORITY_METHODS.contains(method)
                ? IMPORTED_AUTHORITY_BUDGET : CONNECTION_BUDGET;
        if(budget==null || budget.isNegative() || budget.isZero() || budget.compareTo(limit)>0)throw new LocalAgentException("INVALID_ARGUMENT",id);
        return requestBounded(current,id,method,params,budget);
    }

    @Override
    public JsonElement request(String id, String method, JsonObject parameters) throws LocalAgentException {
        return requestBounded(null,id,method,parameters,this.timeout);
    }
    private JsonElement requestBounded(Session expected,String id,String method,JsonObject parameters,Duration budget) throws LocalAgentException {
        if (id == null || id.isEmpty() || id.length() > 64 || method == null || method.isEmpty()
                || method.length() > 128 || parameters == null || budget.isNegative() || budget.isZero()) {
            throw new LocalAgentException("INVALID_ARGUMENT", id);
        }
        if (!this.outgoing.tryAcquire()) { throw new LocalAgentException("RESOURCE_EXHAUSTED", id); }
        Pending call = null;
        try {
            Session current = this.session;
            if (!isConnected() || current == null) { throw new LocalAgentException("AGENT_UNAVAILABLE", id); }
            if(expected!=null && current!=expected){throw new LocalAgentException("UNKNOWN",id);}
            call = new Pending(current, method, new CompletableFuture<>(),expected==null?0:System.nanoTime()+budget.toNanos());
            if (this.pending.putIfAbsent(id, call) != null) { throw new LocalAgentException("CONFLICT", id); }
            JsonObject frame = request("request", method);
            frame.addProperty("requestId", id);
            frame.add("params", parameters.deepCopy());
            current.send(frame, call);
            JsonObject reply = call.result.get(budget.toNanos(), TimeUnit.NANOSECONDS);
            if (reply.has("error")) { throw new LocalAgentException(reply.get("error").getAsString(), id); }
            return reply.has("result") ? reply.get("result") : JsonNull.INSTANCE;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LocalAgentException("UNKNOWN", id);
        } catch (TimeoutException e) {
            throw new LocalAgentException("TIMEOUT", id);
        } catch (ExecutionException e) {
            throw new LocalAgentException("AGENT_UNAVAILABLE", id);
        } catch (RuntimeException e) {
            if (call != null) { call.owner.close(); }
            throw new LocalAgentException("PROTOCOL_MISMATCH", id);
        } finally {
            if (call != null) { this.pending.remove(id, call); }
            this.outgoing.release();
        }
    }

    @Override public java.util.Map<String,String> getStatus() throws org.eclipse.kura.KuraException {
        return new RemoteManagementAdapter(this).getStatus();
    }
    @Override public java.util.Map<String,String> setEnabled(String revision, boolean enabled) throws org.eclipse.kura.KuraException {
        return new RemoteManagementAdapter(this).setEnabled(revision,enabled);
    }

    @Override public java.util.Map<String,String> getEnrollmentStatus() throws org.eclipse.kura.KuraException {
        return new RemoteManagementAdapter(this).getEnrollmentStatus();
    }
    @Override public java.util.Map<String,String> bindIdentity(String revision,String requestId,String stageSha256,String operator) throws org.eclipse.kura.KuraException {
        return new RemoteManagementAdapter(this).bindIdentity(revision,requestId,stageSha256,operator);
    }
    @Override public java.util.Map<String,String> getIdentityRenewalStatus(String operationId) throws org.eclipse.kura.KuraException {
        return new RemoteManagementAdapter(this).getIdentityRenewalStatus(operationId);
    }
    @Override public java.util.Map<String,String> renewIdentity(String operationId,String revision,String previousReceiptSha256,
            String requestId,String stageSha256,String centerOperationId,String previousCertificateSha256,
            String certificateSha256,long previousGeneration,long generation,String operator) throws org.eclipse.kura.KuraException {
        return new RemoteManagementAdapter(this).renewIdentity(operationId,revision,previousReceiptSha256,requestId,
                stageSha256,centerOperationId,previousCertificateSha256,certificateSha256,previousGeneration,generation,operator);
    }

    private void connectLoop() {
        while (this.running) {
            Session active = null;
            final boolean offeredCatalog = this.catalogOffered;
            final boolean offeredExchange = this.exchangeOffered;
            final boolean offeredIo = this.ioOffered;
            final boolean offeredWorkspace = this.workspaceOffered;
            try (SocketChannel current = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                this.connecting = current;
                var handshakeDeadline = this.deadlines.schedule(() -> close(current), 5, TimeUnit.SECONDS);
                try {
                AgentPeerPolicy peer = AgentPeerPolicy.load();
                current.connect(UnixDomainSocketAddress.of(peer.socket()));
                peer.verify(current);
                JsonObject registration = request("register", "kura.register");
                JsonArray methods = new JsonArray(); methods.add("kura.configuration.list"); methods.add("kura.snapshot.list");
                methods.add("kura.configuration.get");
                // the read-only catalog of the gateway (R389 first batch): every read is registered, a missing
                // service answers UNSUPPORTED; an Agent that does not know them gets the registration without them
                if (offeredExchange) WorkspaceCommands.EXCHANGE.forEach(methods::add);
                if (offeredIo) WorkspaceCommands.IO.forEach(methods::add);
                if (offeredWorkspace) WorkspaceCommands.METHODS.forEach(methods::add);
                if (this.catalogOffered) {
                    for (String method : CatalogReads.METHODS) { methods.add(method); }
                    for (String method : DeploymentCommands.METHODS) { methods.add(method); }
                    for (String method : AdminCommands.METHODS) { methods.add(method); }
                }
                methods.add("kura.network.roles");
                methods.add("kura.firewall.source");
                // DS can bind the writer after registration. The handler
                // checks the current provider and its identity on every read.
                methods.add("kura.firewall.origin");
                methods.add("kura.network.fence");
                methods.add("kura.network.owner");
                methods.add("kura.network.template.export");
                methods.add("kura.configuration.outcome");
                if (this.recoveryVerification) { methods.add("kura.recovery.verify"); }
                if (this.recoveryCompletion) { methods.add("kura.recovery.complete"); }
                if (this.ordinaryVerification) { methods.add("kura.ordinary.verify"); methods.add("kura.network.startup.profile"); }
                if (!this.updatePids.isEmpty() && this.outcomes != null) { methods.add("kura.configuration.update"); }
                if (this.snapshots) { methods.add("kura.snapshot.save"); methods.add("kura.snapshot.rollback"); }
                JsonObject params = new JsonObject(); params.add("methods", methods); registration.add("params", params);
                FrameCodec.write(current, registration);
                JsonObject reply = FrameCodec.read(current);
                if (!reply.get("requestId").getAsString().equals(registration.get("requestId").getAsString())
                        || !reply.get("kind").getAsString().equals("response")
                        || !reply.get("method").getAsString().equals("kura.register")
                        || reply.has("error") || !reply.getAsJsonObject("result").get("registered").getAsBoolean()) {
                    throw new IOException("registration rejected");
                }
                } finally { handshakeDeadline.cancel(false); }
                if (!this.running) { break; }
                active = new Session(current);
                final Session owner = active;
                this.session = active;
                this.connecting = null;
                LOG.info("Local management bridge connected; configured methods registered");
                while (this.running) {
                    JsonObject frame = FrameCodec.read(current);
                    if (frame.get("kind").getAsString().equals("response")) {
                        Pending call = this.pending.get(frame.get("requestId").getAsString());
                        if (call != null && call.owner == owner) {
                            if (!call.method.equals(frame.get("method").getAsString())) {
                                throw new IOException("PROTOCOL_MISMATCH");
                            }
                            call.result.complete(frame);
                        }
                        continue;
                    }
                    if (!frame.get("kind").getAsString().equals("request")) {
                        owner.send(error(frame, "FORBIDDEN"));
                        continue;
                    }
                    try { this.calls.execute(() -> {
                        try { owner.send(handle(frame,owner)); } catch (IOException e) { owner.close(); }
                    }); } catch (RejectedExecutionException e) { owner.send(error(frame, "RESOURCE_EXHAUSTED")); }
                }
            } catch (Exception e) {
                if (offeredExchange && e instanceof IOException && "registration rejected".equals(e.getMessage())) {
                    this.exchangeOffered = false;
                    LOG.info("Retrying bridge registration without file exchange");
                } else if (offeredIo && e instanceof IOException && "registration rejected".equals(e.getMessage())) {
                    this.ioOffered = false;
                    LOG.info("Retrying bridge registration without live workspace I/O");
                } else if (offeredWorkspace && e instanceof IOException && "registration rejected".equals(e.getMessage())) {
                    this.workspaceOffered = false;
                    LOG.info("Retrying bridge registration without workspace methods");
                } else if (offeredCatalog && e instanceof IOException && "registration rejected".equals(e.getMessage())) {
                    this.catalogOffered = false;
                    LOG.info("Local management bridge: this Agent does not accept the catalog methods; registering without them");
                } else if (this.running) { LOG.debug("Local management bridge disconnected: {}", e.getClass().getSimpleName()); }
            } finally {
                if (active != null) { active.close(); }
                this.session = null;
                this.connecting = null;
            }
            try { Thread.sleep(2000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
        }
    }

    private final class Session {
        private final String identity=UUID.randomUUID().toString();
        private final SocketChannel channel;
        private final ThreadPoolExecutor writer;
        private volatile boolean closed;

        Session(SocketChannel channel) {
            this.channel = channel;
            this.writer = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(8), runnable -> {
                Thread thread = new Thread(runnable, "management-bridge-writer"); thread.setDaemon(true); return thread;
            });
        }

        void send(JsonObject frame) throws LocalAgentException {
            send(frame, null);
        }

        void send(JsonObject frame, Pending expected) throws LocalAgentException {
            String id = frame.get("requestId").getAsString();
            if (this.closed) { throw new LocalAgentException("AGENT_UNAVAILABLE", id); }
            try {
                this.writer.execute(() -> {
                    if (expected != null && (pending.get(id) != expected
                            || (expected.boundedDeadline!=0 && System.nanoTime()>=expected.boundedDeadline))) { return; }
                    try {
                        var writeDeadline = deadlines.schedule(this::close, 5, TimeUnit.SECONDS);
                        try { FrameCodec.write(this.channel, frame); }
                        finally { writeDeadline.cancel(false); }
                    } catch (IOException | RejectedExecutionException e) { close(); }
                });
            } catch (RejectedExecutionException e) { throw new LocalAgentException("RESOURCE_EXHAUSTED", id); }
        }

        void close() {
            this.closed = true;
            ManagementBridge.close(this.channel);
            this.writer.shutdownNow();
            pending.forEach((id, call) -> {
                if (call.owner == this) {
                    call.result.completeExceptionally(new IOException("AGENT_UNAVAILABLE"));
                }
            });
        }
    }
    JsonObject handle(JsonObject frame) {
        return handle(frame,this.session);
    }
    private JsonObject handle(JsonObject frame,Session exportSession) {
        if("kura.network.template.export".equals(frame.get("method").getAsString())) {
            if(!frame.has("params") || !frame.get("params").isJsonObject())return error(frame,"INVALID_ARGUMENT");
            var versioned=this.revisions;var encryption=this.crypto;
            try {
                var result=NmTemplateExport.export(frame.getAsJsonObject("params"),versioned,encryption,
                    ()->exportSession!=null && !exportSession.closed && this.session==exportSession && this.running
                        && this.revisions==versioned && this.crypto==encryption && encryption.hasCustomEncryptionKey(),
                    (chunk,remaining)->requestBounded(exportSession,UUID.randomUUID().toString(),"network.nm.template.deposit",chunk,remaining),
                    this.timeout.compareTo(Duration.ofSeconds(20))<0?this.timeout:Duration.ofSeconds(20));
                var reply=response(frame);reply.add("result",result);return reply;
            } catch(NmTemplateExport.Rejected e){return error(frame,e.code);}
        }
        if ("kura.configuration.outcome".equals(frame.get("method").getAsString())) { return readOutcome(frame); }
        if ("kura.firewall.origin".equals(frame.get("method").getAsString())) {
            if(!frame.has("params")||!frame.get("params").isJsonObject())return error(frame,"INVALID_ARGUMENT");
            final String revision;
            try {var params=frame.getAsJsonObject("params");NmTemplateCodec.keys(params,"networkRevision");revision=NmTemplateCodec.string(params,"networkRevision");}
            catch(RuntimeException e){return error(frame,"INVALID_ARGUMENT");}
            var selected=this.revisions;var writer=this.networkWriter;
            if(selected==null||writer==null)return error(frame,"UNSUPPORTED");
            try {
                var value=LegacyFirewallOrigin.read(selected,writer,revision,()->this.revisions==selected&&this.networkWriter==writer);
                var reply=response(frame);reply.add("result",value);return reply;
            } catch(UnsupportedOperationException e){return error(frame,"UNSUPPORTED");}
            catch(org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected e){return error(frame,e.getReason().name());}
            catch(IllegalStateException e){return error(frame,e.getMessage()!=null&&e.getMessage().startsWith("RESOURCE_EXHAUSTED:")?"RESOURCE_EXHAUSTED":"CONFLICT");}
            catch(IllegalArgumentException e){return error(frame,"CONFLICT");}
            catch(Exception e){return unavailable(frame,"kura.firewall.origin",e);}
        }
        if ("kura.firewall.source".equals(frame.get("method").getAsString())) {
            if(!frame.has("params") || !frame.get("params").isJsonObject())return error(frame,"INVALID_ARGUMENT");
            final String revision;
            try {var params=frame.getAsJsonObject("params");NmTemplateCodec.keys(params,"networkRevision");revision=NmTemplateCodec.string(params,"networkRevision");}
            catch(RuntimeException e){return error(frame,"INVALID_ARGUMENT");}
            var selected=this.revisions;
            if(selected==null){return error(frame,"UNSUPPORTED");}
            try {
                var source=LegacyFirewallSource.read(selected,revision);
                if(this.revisions!=selected){return error(frame,"CONFLICT");}
                var reply=response(frame);reply.add("result",source);return reply;
            } catch(org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected e){return error(frame,e.getReason().name());}
            catch(IllegalArgumentException e) {
                String message=e.getMessage();
                for(String code:new String[]{"CONFLICT","UNSUPPORTED","RESOURCE_EXHAUSTED"})
                    if(message!=null && message.startsWith(code+":"))return error(frame,code);
                return error(frame,"INVALID_ARGUMENT");
            } catch(Exception e){return unavailable(frame,"kura.firewall.source",e);}
        }
        if (java.util.Set.of("kura.network.roles","kura.network.fence","kura.network.owner").contains(frame.get("method").getAsString())) {
            if(frame.has("params") && !frame.get("params").isJsonNull()
                    && (!frame.get("params").isJsonObject() || !frame.getAsJsonObject("params").isEmpty())) {
                return error(frame,"INVALID_ARGUMENT");
            }
            var revisions=this.revisions;if(revisions==null){return error(frame,"UNSUPPORTED");}
            try {
                var reply=response(frame);
                if("kura.network.fence".equals(frame.get("method").getAsString()) || "kura.network.owner".equals(frame.get("method").getAsString())) {
                    var writer=this.networkWriter;if(writer==null){return error(frame,"UNSUPPORTED");}
                    writer.requireAgentQuiescent();
                    boolean owner="kura.network.owner".equals(frame.get("method").getAsString());
                    var roles=owner?NetworkRolesCommand.owner(revisions):NetworkRolesCommand.read(revisions);
                    writer.requireAgentQuiescent();
                    if(this.networkWriter!=writer || this.revisions!=revisions){return error(frame,"CONFLICT");}
                    if(owner){reply.add("result",roles);}
                    else {var result=new JsonObject();result.addProperty("schemaVersion",1);result.addProperty("fenced",true);result.add("roles",roles);reply.add("result",result);}
                } else {reply.add("result",NetworkRolesCommand.read(revisions));}
                return reply;
            }
            catch(org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected e){return error(frame,e.getReason().name());}
            catch(IllegalArgumentException e){return error(frame,"CONFLICT");}
            catch(Exception e){return unavailable(frame,frame.get("method").getAsString(),e);}
        }
        if (WorkspaceCommands.EXCHANGE.contains(frame.get("method").getAsString())
                || WorkspaceCommands.IO.contains(frame.get("method").getAsString()) || WorkspaceCommands.METHODS.contains(frame.get("method").getAsString())) {
            return WorkspaceCommands.handle(frame);
        }
        if (CatalogReads.handles(frame.get("method").getAsString())) {
            return CatalogReads.handle(frame, new CatalogReads.Services(
                    this.configuration, this.ocds, this.system, this.inventory,
                    this.tamperServices, this.keystoreServices));
        }
        if (DeploymentCommands.handles(frame.get("method").getAsString())) {
            return this.deployments.handle(frame, this.deploymentAgent);
        }
        if (AdminCommands.handles(frame.get("method").getAsString())) {
            return AdminCommands.handle(frame, new AdminCommands.Services(
                    this.configuration, this.inventory, this.tamperServices, this.keystoreServices));
        }
        JsonObject reply = response(frame);
        ConfigurationService service = this.configuration;
        if (service == null) { return error(frame, "KURA_UNAVAILABLE"); }
        try {
            JsonArray values = new JsonArray();
            switch (frame.get("method").getAsString()) {
                case "kura.network.startup.profile": {
                    if(!this.ordinaryVerification){return error(frame,"FORBIDDEN");}
                    if(!frame.has("params") || !frame.get("params").isJsonObject()){return error(frame,"INVALID_ARGUMENT");}
                    var params = frame.getAsJsonObject("params");
                    try {reply.add("result", params.has("executableProcessId")
                            ? ordinaryProbe().executable(params) : ordinaryProbe().association(params));}
                    catch(IllegalArgumentException e){return error(frame,"INVALID_ARGUMENT");}
                    catch(Exception e){return unavailable(frame,frame.get("method").getAsString(),e);}
                    return reply;
                }
                case "kura.ordinary.verify": {
                    if(!this.ordinaryVerification){return error(frame,"FORBIDDEN");}
                    if(!frame.has("params") || !frame.get("params").isJsonObject()){return error(frame,"INVALID_ARGUMENT");}
                    try {reply.add("result",ordinaryProbe().read(service,frame.getAsJsonObject("params")));}
                    catch(IllegalArgumentException e){return error(frame,"INVALID_ARGUMENT");}
                    catch(Exception e){return unavailable(frame,frame.get("method").getAsString(),e);}
                    return reply;
                }
                case "kura.recovery.complete": {
                    if (!this.recoveryCompletion) { return error(frame,"FORBIDDEN"); }
                    var completer=this.recoveryCompleter;
                    if (completer==null) { return error(frame,"UNSUPPORTED"); }
                    if (!frame.has("params") || !frame.get("params").isJsonObject()) { return error(frame,"INVALID_ARGUMENT"); }
                    try { reply.add("result",RecoveryCompletionCommand.complete(completer,frame.getAsJsonObject("params"))); }
                    catch (IllegalArgumentException e) { return error(frame,"INVALID_ARGUMENT"); }
                    catch (Exception e) { return error(frame,"KURA_UNAVAILABLE"); }
                    return reply;
                }
                case "kura.recovery.verify": {
                    if (!this.recoveryVerification) { return error(frame,"FORBIDDEN"); }
                    var verifier=this.recoveryVerifier;
                    if (verifier==null) { return error(frame,"UNSUPPORTED"); }
                    if (!frame.has("params") || !frame.get("params").isJsonObject()) { return error(frame,"INVALID_ARGUMENT"); }
                    try { reply.add("result",RecoveryVerificationCommand.read(verifier,frame.getAsJsonObject("params"))); }
                    catch (IllegalArgumentException e) { return error(frame,"INVALID_ARGUMENT"); }
                    catch (Exception e) { return error(frame,"KURA_UNAVAILABLE"); }
                    return reply;
                }
                case "kura.configuration.list": service.getConfigurableComponentPids().stream().sorted().forEach(values::add); break;
                case "kura.snapshot.list": service.getSnapshots().stream().sorted().forEach(values::add); break;
                case "kura.configuration.get": {
                    if (!frame.has("params") || !frame.get("params").isJsonObject()) { return error(frame, "INVALID_ARGUMENT"); }
                    JsonObject params = frame.getAsJsonObject("params");
                    if (params.keySet().stream().anyMatch(key -> !key.equals("pid") && !key.equals("locale"))
                            || !params.has("pid") || !params.get("pid").isJsonPrimitive()
                            || !params.getAsJsonPrimitive("pid").isString()) { return error(frame, "INVALID_ARGUMENT"); }
                    String pid = params.get("pid").getAsString();
                    if (pid.isBlank() || pid.length() > 512 || pid.codePoints().anyMatch(Character::isISOControl)) {
                        return error(frame, "INVALID_ARGUMENT");
                    }
                    String locale = "en";
                    if (params.has("locale")) {
                        if (!params.get("locale").isJsonPrimitive() || !params.getAsJsonPrimitive("locale").isString()) {
                            return error(frame, "INVALID_ARGUMENT");
                        }
                        locale = params.get("locale").getAsString();
                        if (!locale.equals("en") && !locale.equals("zh")) { return error(frame, "INVALID_ARGUMENT"); }
                    }
                    if (!service.getConfigurableComponentPids().contains(pid)) { return error(frame, "NOT_FOUND"); }
                    var component = service.getComponentConfiguration(pid);
                    if (component == null || !pid.equals(component.getPid())) { return error(frame, "NOT_FOUND"); }
                    JsonObject view;
                    var versioned = this.revisions;
                    if (versioned == null) {
                        view = ConfigurationView.read(component, locale); view.addProperty("writable", false);
                    } else {
                        try {
                            var read = versioned.readRevision(pid);
                            view = ConfigurationView.read(read.configuration(), locale);
                            view.addProperty("revision", read.revision()); view.addProperty("writable", true);
                            view.addProperty("updateEnabled", this.updatePids.contains(pid));
                            view.addProperty("directConfigAdminCas", false);
                            try {
                                var applicability = versioned.applicability(pid);
                                if (applicability != null) {
                                    view.addProperty("componentKind", applicability.kind().name());
                                    view.addProperty("conditionalWrite", applicability.componentOwnsView()
                                            ? "COMPONENT_VIEW" : "PROVIDER_MONITOR");
                                }
                            } catch (org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected ignored) {
                                // A readable view remains usable; missing classification does not grant a generic editor.
                            }
                        } catch (org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected e) {
                            view = ConfigurationView.read(component, locale); view.addProperty("writable", false);
                            view.addProperty("writeUnavailable", e.getReason().name());
                        }
                    }
                    reply.add("result", view);
                    return reply;
                }
                case "kura.snapshot.save":
                case "kura.snapshot.rollback": {
                    if (!this.snapshots) { return error(frame, "FORBIDDEN"); }
                    if (!frame.has("params") || !frame.get("params").isJsonObject()) { return error(frame, "INVALID_ARGUMENT"); }
                    try {
                        reply.add("result", "kura.snapshot.save".equals(frame.get("method").getAsString())
                                ? SnapshotCommand.save(service, frame.getAsJsonObject("params"))
                                : SnapshotCommand.rollback(service, frame.getAsJsonObject("params")));
                    } catch (org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected e) {
                        return error(frame, e.getReason().name());
                    } catch (ConfigurationPatch.Expired e) { return error(frame, "TIMEOUT"); }
                    catch (Exception e) { return error(frame, SnapshotCommand.classify(e)); }
                    return reply;
                }
                case "kura.configuration.update": {
                    var versioned = this.revisions;
                    if (versioned == null) { return error(frame, "UNSUPPORTED"); }
                    if (!frame.has("params") || !frame.get("params").isJsonObject()) { return error(frame, "INVALID_ARGUMENT"); }
                    var input = frame.getAsJsonObject("params").get("pid");
                    if (input == null || !input.isJsonPrimitive() || !input.getAsJsonPrimitive().isString()) {
                        return error(frame, "INVALID_ARGUMENT");
                    }
                    if (!this.updatePids.contains(input.getAsString())) { return error(frame, "FORBIDDEN"); }
                    try { reply.add("result", ConfigurationPatch.apply(versioned, frame.getAsJsonObject("params"), this.outcomes)); }
                    catch (IOException e) { return error(frame, "OUTCOME_UNKNOWN"); }
                    catch (org.eclipse.kura.configuration.ConfigurationRevisionService.Rejected e) {
                        return error(frame, e.getReason().name());
                    } catch (ConfigurationPatch.Expired e) { return error(frame, "TIMEOUT"); }
                    catch (Exception e) { return error(frame, "OUTCOME_UNKNOWN"); }
                    return reply;
                }
                default: return error(frame, "FORBIDDEN");
            }
            reply.add("result", values);
            return reply;
        } catch (ConfigurationView.Rejected e) { return error(frame, e.code); }
        catch (Exception e) { return error(frame, "KURA_UNAVAILABLE"); }
    }
    private static JsonObject request(String kind, String method) {
        JsonObject frame = new JsonObject(); frame.addProperty("version", 1); frame.addProperty("kind", kind);
        frame.addProperty("requestId", UUID.randomUUID().toString()); frame.addProperty("method", method); return frame;
    }
    static JsonObject response(JsonObject frame) {
        JsonObject reply = frame.deepCopy(); reply.addProperty("kind", "response"); reply.remove("params"); return reply;
    }
    private JsonObject readOutcome(JsonObject frame) {
        JsonObject reply = response(frame);
        ConfigurationOutcome store = this.outcomes;
        if (store == null) { return error(frame, "NOT_FOUND"); }
        if (!frame.has("params") || !frame.get("params").isJsonObject()
                || !frame.getAsJsonObject("params").keySet().equals(java.util.Set.of("commandId"))) {
            return error(frame, "INVALID_ARGUMENT");
        }
        try {
            JsonObject found = store.read(frame.getAsJsonObject("params").get("commandId").getAsString());
            if (found == null) { return error(frame, "NOT_FOUND"); }
            reply.add("result", found);
            return reply;
        } catch (RuntimeException | java.io.IOException e) { return error(frame, "OUTCOME_UNKNOWN"); }
    }
    static JsonObject error(JsonObject frame, String code) { JsonObject reply = response(frame); reply.addProperty("error", code); return reply; }
    /** The Agent only receives KURA_UNAVAILABLE for these reads; the cause belongs in this log. */
    private static JsonObject unavailable(JsonObject frame, String method, Exception e) {
        LOG.warn("Management bridge read {} refused with KURA_UNAVAILABLE: {}", method, e.toString(), e);
        return error(frame, "KURA_UNAVAILABLE");
    }
    private static void close(SocketChannel channel) { if (channel != null) { try { channel.close(); } catch (IOException ignored) { } } }
}
