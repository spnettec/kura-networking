package org.eclipse.kura.management.bridge;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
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
import jdk.net.ExtendedSocketOptions;
import org.eclipse.kura.configuration.ConfigurationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Activation never waits for agent connectivity. Reader, writer and Kura calls are independent. */
public final class ManagementBridge implements LocalAgentService {
    private static final Logger LOG = LoggerFactory.getLogger(ManagementBridge.class);
    private volatile ConfigurationService configuration;
    private volatile org.eclipse.kura.configuration.ConfigurationRevisionService revisions;
    private volatile boolean running;
    private volatile SocketChannel connecting;
    private volatile Session session;
    private Thread connectionThread;
    private ScheduledExecutorService deadlines;
    private ThreadPoolExecutor calls;
    private final Duration timeout;
    private final java.util.Set<String> updatePids;
    private final boolean snapshots;
    private volatile ConfigurationOutcome outcomes;
    private final Semaphore outgoing = new Semaphore(4);
    private final ConcurrentHashMap<String, Pending> pending = new ConcurrentHashMap<>();

    private record Pending(Session owner, String method, CompletableFuture<JsonObject> result) { }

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
    private static java.util.Set<String> configuredUpdatePids() {
        String value = System.getProperty("kura.management.configuration.update.pids", "");
        if (value.length() > 65536) { throw new IllegalArgumentException("Invalid configuration update policy"); }
        var pids = java.util.Arrays.stream(value.split(",")).map(String::trim).filter(v -> !v.isEmpty())
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        if (pids.size() > 128 || pids.stream().anyMatch(v -> v.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 512
                || v.codePoints().anyMatch(Character::isISOControl))) {
            throw new IllegalArgumentException("Invalid configuration update policy");
        }
        return pids;
    }
    public void setConfigurationService(ConfigurationService value) { this.configuration = value; }
    public void unsetConfigurationService(ConfigurationService value) { if (this.configuration == value) { this.configuration = null; } }
    public void setConfigurationRevisionService(org.eclipse.kura.configuration.ConfigurationRevisionService value) { this.revisions = value; }
    public void unsetConfigurationRevisionService(org.eclipse.kura.configuration.ConfigurationRevisionService value) {
        if (this.revisions == value) { this.revisions = null; }
    }
    void setOutcomeStore(ConfigurationOutcome value) { this.outcomes = value; }
    public void activate() {
        if (this.outcomes == null) { this.outcomes = ConfigurationOutcome.configured(); }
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
    }

    @Override
    public boolean isConnected() {
        Session current = this.session;
        return this.running && current != null && !current.closed;
    }

    @Override
    public JsonElement request(String id, String method, JsonObject parameters) throws LocalAgentException {
        if (id == null || id.isEmpty() || id.length() > 64 || method == null || method.isEmpty()
                || method.length() > 128 || parameters == null) {
            throw new LocalAgentException("INVALID_ARGUMENT", id);
        }
        if (!this.outgoing.tryAcquire()) { throw new LocalAgentException("RESOURCE_EXHAUSTED", id); }
        Pending call = null;
        try {
            Session current = this.session;
            if (!isConnected() || current == null) { throw new LocalAgentException("AGENT_UNAVAILABLE", id); }
            call = new Pending(current, method, new CompletableFuture<>());
            if (this.pending.putIfAbsent(id, call) != null) { throw new LocalAgentException("CONFLICT", id); }
            JsonObject frame = request("request", method);
            frame.addProperty("requestId", id);
            frame.add("params", parameters.deepCopy());
            current.send(frame, call);
            JsonObject reply = call.result.get(this.timeout.toMillis(), TimeUnit.MILLISECONDS);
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

    private void connectLoop() {
        while (this.running) {
            Session active = null;
            try (SocketChannel current = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                this.connecting = current;
                var handshakeDeadline = this.deadlines.schedule(() -> close(current), 5, TimeUnit.SECONDS);
                try {
                current.connect(UnixDomainSocketAddress.of(System.getProperty("kura.management.socket", "/run/kura-management-agent/control.sock")));
                String expected = System.getProperty("kura.management.agent.user", "root");
                if (!current.getOption(ExtendedSocketOptions.SO_PEERCRED).user().getName().equals(expected)) {
                    throw new IOException("FORBIDDEN: agent OS user mismatch");
                }
                JsonObject registration = request("register", "kura.register");
                JsonArray methods = new JsonArray(); methods.add("kura.configuration.list"); methods.add("kura.snapshot.list");
                methods.add("kura.configuration.get");
                methods.add("kura.configuration.outcome");
                if (!this.updatePids.isEmpty()) { methods.add("kura.configuration.update"); }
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
                        try { owner.send(handle(frame)); } catch (IOException e) { owner.close(); }
                    }); } catch (RejectedExecutionException e) { owner.send(error(frame, "RESOURCE_EXHAUSTED")); }
                }
            } catch (Exception e) {
                if (this.running) { LOG.debug("Local management bridge disconnected: {}", e.getClass().getSimpleName()); }
            } finally {
                if (active != null) { active.close(); }
                this.session = null;
                this.connecting = null;
            }
            try { Thread.sleep(2000); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
        }
    }

    private final class Session {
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
                    if (expected != null && pending.get(id) != expected) { return; }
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
        if ("kura.configuration.outcome".equals(frame.get("method").getAsString())) { return readOutcome(frame); }
        JsonObject reply = response(frame);
        ConfigurationService service = this.configuration;
        if (service == null) { return error(frame, "KURA_UNAVAILABLE"); }
        try {
            JsonArray values = new JsonArray();
            switch (frame.get("method").getAsString()) {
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
    private static JsonObject response(JsonObject frame) {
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
    private static JsonObject error(JsonObject frame, String code) { JsonObject reply = response(frame); reply.addProperty("error", code); return reply; }
    private static void close(SocketChannel channel) { if (channel != null) { try { channel.close(); } catch (IOException ignored) { } } }
}
