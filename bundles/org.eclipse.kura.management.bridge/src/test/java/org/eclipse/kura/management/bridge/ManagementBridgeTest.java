package org.eclipse.kura.management.bridge;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.Pipe;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.eclipse.kura.configuration.ConfigurationService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
class ManagementBridgeTest {
    private static JsonObject frame(String method) {
        JsonObject f = new JsonObject(); f.addProperty("version", 1); f.addProperty("kind", "request");
        f.addProperty("requestId", "golden-1"); f.addProperty("method", method); return f;
    }
    @Test void framingAndOversize() throws Exception {
        Pipe p = Pipe.open(); FrameCodec.write(p.sink(), frame("agent.status"));
        assertEquals("golden-1", FrameCodec.read(p.source()).get("requestId").getAsString());
        p.sink().write(ByteBuffer.allocate(4).putInt(FrameCodec.MAX_FRAME + 1).flip());
        assertThrows(IOException.class, () -> FrameCodec.read(p.source()));
        p.source().close(); p.sink().close();
    }
    @Test void usesOsgiServiceWithoutWebAccountAndRejectsWrites() throws Exception {
        ConfigurationService service = mock(ConfigurationService.class);
        when(service.getConfigurableComponentPids()).thenReturn(Set.of("pid-b", "pid-a"));
        when(service.getSnapshots()).thenReturn(Set.of(123L));
        ManagementBridge bridge = new ManagementBridge(); bridge.setConfigurationService(service);
        assertEquals("pid-a", bridge.handle(frame("kura.configuration.list")).getAsJsonArray("result").get(0).getAsString());
        assertEquals(123, bridge.handle(frame("kura.snapshot.list")).getAsJsonArray("result").get(0).getAsLong());
        assertEquals("FORBIDDEN", bridge.handle(frame("system.reboot")).get("error").getAsString());
        verify(service).getConfigurableComponentPids(); verify(service).getSnapshots(); verifyNoMoreInteractions(service);
        bridge.unsetConfigurationService(service);
        assertEquals("KURA_UNAVAILABLE", bridge.handle(frame("kura.configuration.list")).get("error").getAsString());
    }

    @Test void unsafeInstalledAllowlistCannotFallBackToTheLegacyProperty(@TempDir Path directory) throws Exception {
        Path policy = directory.resolve("management-configuration-update.pids");
        assertEquals(Set.of("reviewed.pid"), ManagementBridge.configuredUpdatePids(policy, "reviewed.pid"));
        Path other = Files.writeString(directory.resolve("other"), "different.pid\n");
        Files.createSymbolicLink(policy, other);
        assertThrows(IOException.class, () -> ManagementBridge.configuredUpdatePids(policy, "reviewed.pid"));
    }
}
