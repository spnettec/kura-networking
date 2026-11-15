package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.gson.JsonObject;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import org.eclipse.kura.configuration.ConfigurationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class LocalAgentServiceTest {
    private Path directory;
    private ServerSocketChannel server;
    private ExecutorService threads;
    private ManagementBridge bridge;
    private final Map<String, String> oldProperties = new HashMap<>();

    @BeforeEach
    void setup() throws Exception {
        // Short path is necessary for Darwin's AF_UNIX path limit.
        this.directory = Files.createTempDirectory(Path.of("/tmp"), "kura-uds-");
        Path socket = this.directory.resolve("control.sock");
        property("kura.management.socket", socket.toString());
        property("kura.management.agent.user", System.getProperty("user.name"));
        this.server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        this.server.bind(UnixDomainSocketAddress.of(socket));
        this.threads = Executors.newVirtualThreadPerTaskExecutor();
        this.bridge = new ManagementBridge(Duration.ofSeconds(1));
    }

    @AfterEach
    void cleanup() throws Exception {
        this.bridge.deactivate();
        this.server.close();
        this.threads.shutdownNow();
        assertTrue(this.threads.awaitTermination(5, TimeUnit.SECONDS));
        Files.deleteIfExists(this.directory.resolve("control.sock"));
        Files.delete(this.directory);
        this.oldProperties.forEach((key, value) -> {
            if (value == null) { System.clearProperty(key); } else { System.setProperty(key, value); }
        });
    }

    @Test
    void serviceProviderExposesEnrollmentThroughTheActualRegisteredConnection() throws Exception {
        String revision=java.util.UUID.randomUUID().toString(),request=java.util.UUID.randomUUID().toString();
        Future<?> remote=connect(channel -> {
            JsonObject inspection=FrameCodec.read(channel);assertEquals("remote.enrollment-status",inspection.get("method").getAsString());
            FrameCodec.write(channel,reply(inspection,RemoteManagementAdapterTest.enrollment(false,request,"a".repeat(64))));
            JsonObject mutation=FrameCodec.read(channel);assertEquals("remote.bind",mutation.get("method").getAsString());
            var params=mutation.getAsJsonObject("params");assertEquals(java.util.Set.of("expectedRevision","requestId","expectedStageSha256","operator"),params.keySet());
            assertEquals(request,params.get("requestId").getAsString());assertEquals("session-admin",params.get("operator").getAsString());
            FrameCodec.write(channel,reply(mutation,RemoteManagementAdapterTest.enrollment(true,request,"a".repeat(64))));
        });
        assertEquals("true",this.bridge.getEnrollmentStatus().get("canEnroll"));
        assertEquals(request,this.bridge.bindIdentity(revision,request,"a".repeat(64),"session-admin").get("acceptedRequestId"));
        remote.get(5,TimeUnit.SECONDS);
    }

    @Test
    void outgoingCallDoesNotPreventAgentFromCallingKuraOnTheSameConnection() throws Exception {
        var configuration = mock(ConfigurationService.class);
        when(configuration.getConfigurableComponentPids()).thenReturn(Set.of("fixture.pid"));
        this.bridge.setConfigurationService(configuration);
        Future<?> remote = connect(channel -> {
            JsonObject request = FrameCodec.read(channel);
            FrameCodec.write(channel, frame("reverse", "kura.configuration.list"));
            JsonObject reverse = FrameCodec.read(channel);
            assertEquals("fixture.pid", reverse.getAsJsonArray("result").get(0).getAsString());
            JsonObject result = new JsonObject(); result.addProperty("revision", 7);
            FrameCodec.write(channel, reply(request, result));
        });
        assertEquals(7, this.bridge.request("inspect", "network.inspect", new JsonObject())
                .getAsJsonObject().get("revision").getAsInt());
        remote.get(5, TimeUnit.SECONDS);
        verify(configuration).getConfigurableComponentPids();
    }

    @Test
    void outOfOrderResponsesReachTheCorrectCaller() throws Exception {
        Future<?> remote = connect(channel -> {
            JsonObject first = FrameCodec.read(channel);
            JsonObject second = FrameCodec.read(channel);
            FrameCodec.write(channel, reply(second, second.getAsJsonObject("params")));
            FrameCodec.write(channel, reply(first, first.getAsJsonObject("params")));
        });
        Future<Integer> first = this.threads.submit(() -> call("one", 1));
        Future<Integer> second = this.threads.submit(() -> call("two", 2));
        assertEquals(1, first.get(5, TimeUnit.SECONDS));
        assertEquals(2, second.get(5, TimeUnit.SECONDS));
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void timeoutDoesNotRetryMutationAndLateResponseCannotCompleteANewerRequest() throws Exception {
        var release = new CountDownLatch(1);
        Future<?> remote = connect(channel -> {
            JsonObject change = FrameCodec.read(channel);
            assertEquals("network.prepare", change.get("method").getAsString());
            assertTrue(release.await(5, TimeUnit.SECONDS));
            FrameCodec.write(channel, reply(change, new JsonObject()));
            JsonObject query = FrameCodec.read(channel);
            assertEquals("network.transaction", query.get("method").getAsString());
            JsonObject transaction = new JsonObject(); transaction.addProperty("phase", "WAIT_CONFIRM");
            FrameCodec.write(channel, reply(query, transaction));
        });
        var failure = assertThrows(LocalAgentException.class,
                () -> this.bridge.request("mutation", "network.prepare", new JsonObject()));
        assertEquals("TIMEOUT", failure.getCode());
        assertEquals("mutation", failure.getRequestId());
        release.countDown();
        assertEquals("WAIT_CONFIRM", this.bridge.request("query", "network.transaction", new JsonObject())
                .getAsJsonObject().get("phase").getAsString());
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void disconnectReleasesPendingCallWithoutWaitingForItsDeadline() throws Exception {
        Future<?> remote = connect(FrameCodec::read);
        long start = System.nanoTime();
        var failure = assertThrows(LocalAgentException.class,
                () -> this.bridge.request("closed", "network.inspect", new JsonObject()));
        assertEquals("AGENT_UNAVAILABLE", failure.getCode());
        assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(1)) < 0);
        remote.get(5, TimeUnit.SECONDS);
        await(() -> !this.bridge.isConnected());
    }

    @Test
    void concurrentCallsHaveABoundedLimitAndAllAcceptedCallsAreReleased() throws Exception {
        var received = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        Future<?> remote = connect(channel -> {
            var calls = new ArrayList<JsonObject>();
            for (int i = 0; i < 4; i++) { calls.add(FrameCodec.read(channel)); }
            received.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));
            for (JsonObject call : calls) { FrameCodec.write(channel, reply(call, call.getAsJsonObject("params"))); }
        });
        var requests = new ArrayList<Future<Integer>>();
        for (int i = 0; i < 4; i++) {
            final int value = i;
            requests.add(this.threads.submit(() -> call("call-" + value, value)));
        }
        assertTrue(received.await(5, TimeUnit.SECONDS));
        var failure = assertThrows(LocalAgentException.class,
                () -> this.bridge.request("overflow", "network.inspect", new JsonObject()));
        assertEquals("RESOURCE_EXHAUSTED", failure.getCode());
        release.countDown();
        for (int i = 0; i < 4; i++) { assertEquals(i, requests.get(i).get(5, TimeUnit.SECONDS)); }
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void duplicateRequestIdCannotStealTheOriginalPendingCall() throws Exception {
        var received = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        Future<?> remote = connect(channel -> {
            JsonObject first = FrameCodec.read(channel);
            received.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));
            FrameCodec.write(channel, reply(first, first.getAsJsonObject("params")));
        });
        Future<Integer> first = this.threads.submit(() -> call("duplicate", 9));
        assertTrue(received.await(5, TimeUnit.SECONDS));
        assertEquals("CONFLICT", assertThrows(LocalAgentException.class,
                () -> this.bridge.request("duplicate", "network.inspect", new JsonObject())).getCode());
        release.countDown();
        assertEquals(9, first.get(5, TimeUnit.SECONDS));
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void agentErrorPreservesItsCodeAndRequestIdentity() throws Exception {
        Future<?> remote = connect(channel -> {
            JsonObject response = reply(FrameCodec.read(channel), new JsonObject());
            response.remove("result"); response.addProperty("error", "FORBIDDEN");
            FrameCodec.write(channel, response);
        });
        var failure = assertThrows(LocalAgentException.class,
                () -> this.bridge.request("policy", "system.reboot", new JsonObject()));
        assertEquals("FORBIDDEN", failure.getCode());
        assertEquals("policy", failure.getRequestId());
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void incorrectResponseMethodCannotFulfilAPendingCall() throws Exception {
        Future<?> remote = connect(channel -> {
            JsonObject response = reply(FrameCodec.read(channel), new JsonObject());
            response.addProperty("method", "network.confirm");
            FrameCodec.write(channel, response);
        });
        assertEquals("AGENT_UNAVAILABLE", assertThrows(LocalAgentException.class,
                () -> this.bridge.request("method", "network.inspect", new JsonObject())).getCode());
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void malformedErrorIsAProtocolFailureAndClosesTheSession() throws Exception {
        Future<?> remote = connect(channel -> {
            JsonObject response = reply(FrameCodec.read(channel), new JsonObject());
            response.remove("result"); response.add("error", new JsonObject());
            FrameCodec.write(channel, response);
        });
        assertEquals("PROTOCOL_MISMATCH", assertThrows(LocalAgentException.class,
                () -> this.bridge.request("malformed", "network.inspect", new JsonObject())).getCode());
        await(() -> !this.bridge.isConnected());
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void expiredQueuedMutationCannotBeSentAfterItsIdIsReused() throws Exception {
        var writing = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        Future<?> remote = connect(channel -> {
            ByteBuffer prefix = ByteBuffer.allocate(4);
            while (prefix.hasRemaining()) { assertTrue(channel.read(prefix) >= 0); }
            int length = prefix.flip().getInt();
            assertTrue(length > 700_000);
            writing.countDown();
            assertTrue(release.await(5, TimeUnit.SECONDS));
            ByteBuffer body = ByteBuffer.allocate(length);
            while (body.hasRemaining()) { assertTrue(channel.read(body) >= 0); }
            JsonObject next = FrameCodec.read(channel);
            assertEquals("network.transaction", next.get("method").getAsString());
            FrameCodec.write(channel, reply(next, new JsonObject()));
        });
        JsonObject large = new JsonObject(); large.addProperty("payload", "x".repeat(800_000));
        Future<String> first = this.threads.submit(() -> failureCode("large", "network.inspect", large));
        assertTrue(writing.await(5, TimeUnit.SECONDS));
        Future<String> queued = this.threads.submit(() -> failureCode("reuse", "network.prepare", new JsonObject()));
        assertEquals("TIMEOUT", first.get(5, TimeUnit.SECONDS));
        assertEquals("TIMEOUT", queued.get(5, TimeUnit.SECONDS));
        this.threads.submit(() -> { Thread.sleep(50); release.countDown(); return null; });
        this.bridge.request("reuse", "network.transaction", new JsonObject());
        remote.get(5, TimeUnit.SECONDS);
    }

    private String failureCode(String id, String method, JsonObject params) {
        return assertThrows(LocalAgentException.class, () -> this.bridge.request(id, method, params)).getCode();
    }

    private int call(String id, int value) throws LocalAgentException {
        JsonObject parameters = new JsonObject(); parameters.addProperty("value", value);
        return this.bridge.request(id, "network.inspect", parameters).getAsJsonObject().get("value").getAsInt();
    }

    private Future<?> connect(Peer peer) throws Exception {
        Future<?> remote = this.threads.submit(() -> {
            try (SocketChannel channel = this.server.accept()) {
                JsonObject registration = FrameCodec.read(channel);
                JsonObject result = new JsonObject(); result.addProperty("registered", true);
                FrameCodec.write(channel, reply(registration, result));
                peer.run(channel);
            }
            return null;
        });
        this.bridge.activate();
        await(this.bridge::isConnected);
        return remote;
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean() && System.nanoTime() < end) { Thread.sleep(5); }
        assertTrue(condition.getAsBoolean());
    }

    private void property(String name, String value) {
        this.oldProperties.put(name, System.getProperty(name));
        System.setProperty(name, value);
    }

    private static JsonObject frame(String id, String method) {
        JsonObject frame = new JsonObject(); frame.addProperty("version", 1);
        frame.addProperty("kind", "request"); frame.addProperty("requestId", id); frame.addProperty("method", method);
        return frame;
    }

    private static JsonObject reply(JsonObject request, com.google.gson.JsonElement result) {
        JsonObject reply = request.deepCopy(); reply.addProperty("kind", "response");
        reply.remove("params"); reply.add("result", result); return reply;
    }

    @FunctionalInterface
    private interface Peer { void run(SocketChannel channel) throws Exception; }
}
