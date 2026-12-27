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
import java.util.List;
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
    void boundedReadPinsTheActualRegisteredConnectionAndRejectsAnotherIdentityBeforeQueueing() throws Exception {
        Future<?> remote=connect(channel->{
            var request=FrameCodec.read(channel);assertEquals("network.nm.template.confirmed",request.get("method").getAsString());
            FrameCodec.write(channel,reply(request,new JsonObject()));
        });
        String identity=this.bridge.connectionIdentity();assertNotNull(identity);
        assertEquals("AGENT_UNAVAILABLE",assertThrows(LocalAgentException.class,()->this.bridge.requestOnConnection(
            "replacement","wrong","network.nm.template.confirmed",new JsonObject(),Duration.ofSeconds(1))).getCode());
        this.bridge.requestOnConnection(identity,"bound","network.nm.template.confirmed",new JsonObject(),Duration.ofSeconds(1));
        remote.get(5,TimeUnit.SECONDS);
    }

    @Test
    void longerPairedBudgetOnlyAppliesToImportedAuthorityRequests() throws Exception {
        String review = "firewall.kura.imported.source.review";
        Future<?> remote = connect(channel -> {
            var request = FrameCodec.read(channel);
            assertEquals(review, request.get("method").getAsString());
            FrameCodec.write(channel, reply(request, new JsonObject()));
        });
        String identity = this.bridge.connectionIdentity();
        assertNotNull(identity);
        assertEquals("INVALID_ARGUMENT", assertThrows(LocalAgentException.class, () -> this.bridge.requestOnConnection(
                identity, "normal", "firewall.kura.imported.source.outcome", new JsonObject(), Duration.ofSeconds(21))).getCode());
        assertEquals("INVALID_ARGUMENT", assertThrows(LocalAgentException.class, () -> this.bridge.requestOnConnection(
                identity, "too-long", review, new JsonObject(), Duration.ofSeconds(71))).getCode());
        assertEquals("AGENT_UNAVAILABLE", assertThrows(LocalAgentException.class, () -> this.bridge.requestOnConnection(
                "replacement", "wrong-peer", review, new JsonObject(), Duration.ofSeconds(70))).getCode());
        this.bridge.requestOnConnection(identity, "review", review, new JsonObject(), Duration.ofSeconds(70));
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void actualRegisteredReaderDispatchesOriginalStoredFirewallSourceWithoutAWriteGrant() throws Exception {
        this.bridge.setConfigurationRevisionService(NmTemplateExportTest.revisions());
        var ready=new CountDownLatch(1);
        Future<?> remote=connect(channel->{
            assertTrue(ready.await(5,TimeUnit.SECONDS));
            var request=frame("original-firewall-source","kura.firewall.source");
            var params=new JsonObject();params.addProperty("networkRevision",NmTemplateExportTest.REV);request.add("params",params);
            FrameCodec.write(channel,request);var result=FrameCodec.read(channel);
            assertFalse(result.has("error"),result.toString());
            assertEquals("stored.cm.rules.v1",result.getAsJsonObject("result").get("sourceKind").getAsString());
            assertFalse(result.getAsJsonObject("result").get("backendPolicyObserved").getAsBoolean());
            assertFalse(result.toString().contains("logical-secret"));
        });
        ready.countDown();
        remote.get(5,TimeUnit.SECONDS);
    }

    @Test
    void templateExportDepositsAndWaitsOnTheSameRegisteredConnectionWithoutBlockingItsReader() throws Exception {
        var revisions=NmTemplateExportTest.revisions();var crypto=NmTemplateExportTest.crypto();
        var release=new CountDownLatch(1);
        this.bridge.setConfigurationRevisionService(revisions);this.bridge.setCryptoService(crypto);
        Future<?> remote=connect(channel->{
            var request=frame("original-template","kura.network.template.export");request.add("params",NmTemplateExportTest.params());
            FrameCodec.write(channel,request);
            var deposit=FrameCodec.read(channel);assertEquals("network.nm.template.deposit",deposit.get("method").getAsString());
            assertEquals("AAAA-BBBB",deposit.getAsJsonObject("params").get("ciphertextChunk").getAsString());
            FrameCodec.write(channel,reply(deposit,NmTemplateExportTest.ack(deposit.getAsJsonObject("params"))));
            var result=FrameCodec.read(channel);assertFalse(result.has("error"),result.toString());
            assertEquals("original-template",result.get("requestId").getAsString());
            assertEquals(NmTemplateExportTest.OP,result.getAsJsonObject("result").get("operationId").getAsString());
            assertFalse(result.toString().contains(NmTemplateExportTest.TOKEN));
            assertTrue(release.await(5,TimeUnit.SECONDS));
        });
        release.countDown();
        remote.get(5,TimeUnit.SECONDS);verify(crypto,times(1)).encryptAes(any(char[].class));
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
    void renewalProviderUsesExactOriginalIdOnTheActualRegisteredConnection() throws Exception {
        JsonObject original=IdentityRenewalAdapterTest.applied();String operation=original.get("operationId").getAsString();
        Future<?> remote=connect(channel -> {
            JsonObject status=FrameCodec.read(channel);assertEquals("remote.renewal-status",status.get("method").getAsString());
            assertTrue(status.getAsJsonObject("params").keySet().isEmpty());
            FrameCodec.write(channel,reply(status,IdentityRenewalAdapterTest.eligibility()));
            JsonObject mutation=FrameCodec.read(channel);assertEquals("remote.renew-identity",mutation.get("method").getAsString());
            JsonObject input=mutation.getAsJsonObject("params");assertEquals(11,input.keySet().size());
            assertEquals(operation,input.get("operationId").getAsString());assertEquals("session-admin",input.get("operator").getAsString());
            assertEquals(4,input.get("centerPreviousBindingGeneration").getAsLong());assertEquals(5,input.get("centerBindingGeneration").getAsLong());
            FrameCodec.write(channel,reply(mutation,original));
            JsonObject read=FrameCodec.read(channel);assertEquals("remote.renewal-status",read.get("method").getAsString());
            assertEquals(java.util.Set.of("operationId"),read.getAsJsonObject("params").keySet());
            assertEquals(operation,read.getAsJsonObject("params").get("operationId").getAsString());
            FrameCodec.write(channel,reply(read,original));
        });
        var current=this.bridge.getIdentityRenewalStatus(null);assertEquals("true",current.get("canRenew"));
        var applied=this.bridge.renewIdentity(operation,current.get("revision"),"a".repeat(64),original.get("requestId").getAsString(),
                "c".repeat(64),original.get("centerOperationId").getAsString(),"b".repeat(64),"d".repeat(64),4,5,"session-admin");
        assertEquals("APPLIED",applied.get("state"));assertEquals(applied,this.bridge.getIdentityRenewalStatus(operation));
        remote.get(5,TimeUnit.SECONDS);
    }

    @Test
    void disconnectedRenewalResponseIsUnknownOnTheActualRegisteredConnection() throws Exception {
        JsonObject original=IdentityRenewalAdapterTest.applied();
        Future<?> remote=connect(channel -> {
            JsonObject mutation=FrameCodec.read(channel);assertEquals("remote.renew-identity",mutation.get("method").getAsString());
            assertEquals(original.get("operationId"),mutation.getAsJsonObject("params").get("operationId"));
            // The synthetic peer closes after receiving one request, without a result.
        });
        var error=assertThrows(org.eclipse.kura.management.RemoteManagementService.Failure.class,()->this.bridge.renewIdentity(
                original.get("operationId").getAsString(),java.util.UUID.randomUUID().toString(),"a".repeat(64),original.get("requestId").getAsString(),
                "c".repeat(64),original.get("centerOperationId").getAsString(),"b".repeat(64),"d".repeat(64),4,5,"session-admin"));
        assertEquals(org.eclipse.kura.management.RemoteManagementService.Reason.UNKNOWN,error.getReason());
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
    void lateWriterMakesItsOriginAvailableOnTheExistingConnection() throws Exception {
        this.bridge.setConfigurationRevisionService(LegacyFirewallOriginTest.revisions());
        var writer = mock(org.eclipse.kura.net.transaction.NetworkWriterStateService.class);
        when(writer.observeLegacyFirewall()).thenReturn(LegacyFirewallOriginTest.models());
        var empty = new CountDownLatch(1);
        var bound = new CountDownLatch(1);
        var remote = this.threads.submit(() -> {
            try (var channel = this.server.accept()) {
                var registration = FrameCodec.read(channel);
                assertTrue(registration.getAsJsonObject("params").getAsJsonArray("methods")
                        .contains(new com.google.gson.JsonPrimitive("kura.firewall.origin")));
                var accepted = new JsonObject();
                accepted.addProperty("registered", true);
                FrameCodec.write(channel, reply(registration, accepted));
                var request = LegacyFirewallOriginTest.frame();
                FrameCodec.write(channel, request);
                assertEquals("UNSUPPORTED", FrameCodec.read(channel).get("error").getAsString());
                empty.countDown();
                assertTrue(bound.await(5, TimeUnit.SECONDS));
                request.addProperty("requestId", "origin-after-bind");
                FrameCodec.write(channel, request);
                var result = FrameCodec.read(channel);
                assertEquals("legacy.writer.model.v1", result.getAsJsonObject("result").get("sourceKind").getAsString());
            }
            return null;
        });
        this.bridge.activate();
        assertTrue(empty.await(5, TimeUnit.SECONDS));
        this.bridge.setNetworkWriterStateService(writer);
        bound.countDown();
        remote.get(5, TimeUnit.SECONDS);
    }

    @Test
    void anAgentThatRefusesTheCatalogMethodsGetsTheRegistrationWithoutThem() throws Exception {
        List<String> offered = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        this.bridge.activate();
        Future<?> remote = this.threads.submit(() -> {
            for (int attempt = 0; attempt < 4; attempt++) {
                try (SocketChannel channel = this.server.accept()) {
                    JsonObject registration = FrameCodec.read(channel);
                    offered.add(registration.getAsJsonObject("params").getAsJsonArray("methods").toString());
                    JsonObject refused = registration.deepCopy(); refused.addProperty("kind", "response"); refused.remove("params");
                    refused.addProperty("error", "UNSUPPORTED");
                    FrameCodec.write(channel, refused);
                }
            }
            try (SocketChannel channel = this.server.accept()) {
                JsonObject registration = FrameCodec.read(channel);
                offered.add(registration.getAsJsonObject("params").getAsJsonArray("methods").toString());
                JsonObject result = new JsonObject(); result.addProperty("registered", true);
                FrameCodec.write(channel, reply(registration, result));
                await(this.bridge::isConnected);
            }
            return null;
        });
        remote.get(12, TimeUnit.SECONDS);
        assertEquals(5, offered.size());
        assertTrue(offered.get(0).contains("kura.workspace.apply"));
        assertFalse(offered.get(1).contains("kura.workspace.exchange"));
        assertTrue(offered.get(1).contains("kura.workspace.write"));
        assertFalse(offered.get(2).contains("kura.workspace.write"));
        assertTrue(offered.get(2).contains("kura.workspace.topology"));
        assertFalse(offered.get(3).contains("kura.workspace.topology"));
        assertTrue(offered.get(3).contains("kura.inventory.bundles"));
        assertTrue(offered.get(1).contains("\"kura.inventory.bundles\"") && offered.get(1).contains("\"kura.configuration.list\""));
        assertFalse(offered.get(4).contains("\"kura.inventory.bundles\""));
        assertTrue(offered.get(4).contains("\"kura.configuration.list\"") && offered.get(4).contains("\"kura.snapshot.list\""));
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
                assertTrue(registration.getAsJsonObject("params").getAsJsonArray("methods")
                    .asList().stream().anyMatch(method->"kura.firewall.source".equals(method.getAsString())));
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
