package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.gson.JsonObject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import org.eclipse.kura.deployment.agent.DeploymentAgentService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

class DeploymentCommandsTest {
    private final DeploymentAgentService deploymentAgent = mock(DeploymentAgentService.class);

    private static JsonObject frame(String method, JsonObject params) {
        JsonObject f = new JsonObject();
        f.addProperty("version", 1);
        f.addProperty("kind", "request");
        f.addProperty("requestId", "r1");
        f.addProperty("method", method);
        f.add("params", params);
        return f;
    }

    private static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    @Test
    void uploadInstallRoundtripVerifiesZipAndSha256(@TempDir Path tempDir) throws Exception {
        DeploymentCommands commands = new DeploymentCommands(tempDir);
        byte[] content = new byte[] { 0x50, 0x4B, 0x03, 0x04, 1, 2, 3, 4, 5, 6, 7, 8 };
        String digest = sha256(content);
        String transferId = UUID.randomUUID().toString();

        JsonObject begin = new JsonObject();
        begin.addProperty("transferId", transferId);
        begin.addProperty("filename", "yofc-app.dp");
        begin.addProperty("sizeBytes", content.length);
        begin.addProperty("sha256", digest);
        JsonObject beginReply = commands.handle(frame("kura.deployment.upload.begin", begin), this.deploymentAgent);
        assertFalse(beginReply.has("error"));
        assertTrue(beginReply.getAsJsonObject("result").get("accepted").getAsBoolean());

        JsonObject chunk1 = new JsonObject();
        chunk1.addProperty("transferId", transferId);
        chunk1.addProperty("offset", 0);
        chunk1.addProperty("dataBase64", Base64.getEncoder().encodeToString(java.util.Arrays.copyOfRange(content, 0, 6)));
        JsonObject chunk1Reply = commands.handle(frame("kura.deployment.upload.chunk", chunk1), this.deploymentAgent);
        assertEquals(6L, chunk1Reply.getAsJsonObject("result").get("received").getAsLong());

        JsonObject chunk2 = new JsonObject();
        chunk2.addProperty("transferId", transferId);
        chunk2.addProperty("offset", 6);
        chunk2.addProperty("dataBase64", Base64.getEncoder().encodeToString(java.util.Arrays.copyOfRange(content, 6, content.length)));
        JsonObject chunk2Reply = commands.handle(frame("kura.deployment.upload.chunk", chunk2), this.deploymentAgent);
        assertEquals(content.length, chunk2Reply.getAsJsonObject("result").get("received").getAsLong());

        JsonObject commit = new JsonObject();
        commit.addProperty("transferId", transferId);
        commit.addProperty("sha256", digest);
        JsonObject commitReply = commands.handle(frame("kura.deployment.upload.commit", commit), this.deploymentAgent);
        assertFalse(commitReply.has("error"));
        assertEquals("REQUEST_RECEIVED", commitReply.getAsJsonObject("result").get("status").getAsString());

        ArgumentCaptor<String> urlCaptor = ArgumentCaptor.forClass(String.class);
        verify(this.deploymentAgent).installDeploymentPackageAsync(urlCaptor.capture());
        assertTrue(urlCaptor.getValue().startsWith("file:"));
        assertTrue(urlCaptor.getValue().endsWith(".dp"));
    }

    @Test
    void uploadRejectsNonZipAndDigestMismatchAndCleansUpTempFile(@TempDir Path tempDir) throws Exception {
        DeploymentCommands commands = new DeploymentCommands(tempDir);
        byte[] badMagic = new byte[] { 0x00, 0x01, 0x02, 0x03 };
        String id1 = UUID.randomUUID().toString();
        JsonObject begin1 = new JsonObject();
        begin1.addProperty("transferId", id1);
        begin1.addProperty("filename", "bad.dp");
        begin1.addProperty("sizeBytes", badMagic.length);
        begin1.addProperty("sha256", sha256(badMagic));
        assertFalse(commands.handle(frame("kura.deployment.upload.begin", begin1), this.deploymentAgent).has("error"));

        JsonObject chunk = new JsonObject();
        chunk.addProperty("transferId", id1);
        chunk.addProperty("offset", 0);
        chunk.addProperty("dataBase64", Base64.getEncoder().encodeToString(badMagic));
        JsonObject badReply = commands.handle(frame("kura.deployment.upload.chunk", chunk), this.deploymentAgent);
        assertEquals("INVALID_ARGUMENT", badReply.get("error").getAsString());
        assertEquals(0, Files.list(tempDir).count());

        byte[] zipBytes = new byte[] { 0x50, 0x4B, 0x03, 0x04, 9, 9 };
        String id2 = UUID.randomUUID().toString();
        JsonObject begin2 = new JsonObject();
        begin2.addProperty("transferId", id2);
        begin2.addProperty("filename", "mismatch.dp");
        begin2.addProperty("sizeBytes", zipBytes.length);
        begin2.addProperty("sha256", "a".repeat(64));
        assertFalse(commands.handle(frame("kura.deployment.upload.begin", begin2), this.deploymentAgent).has("error"));

        JsonObject chunk2 = new JsonObject();
        chunk2.addProperty("transferId", id2);
        chunk2.addProperty("offset", 0);
        chunk2.addProperty("dataBase64", Base64.getEncoder().encodeToString(zipBytes));
        assertFalse(commands.handle(frame("kura.deployment.upload.chunk", chunk2), this.deploymentAgent).has("error"));

        JsonObject commit = new JsonObject();
        commit.addProperty("transferId", id2);
        commit.addProperty("sha256", "a".repeat(64));
        JsonObject commitReply = commands.handle(frame("kura.deployment.upload.commit", commit), this.deploymentAgent);
        assertEquals("INVALID_ARGUMENT", commitReply.get("error").getAsString());
        assertEquals(0, Files.list(tempDir).count());
        verifyNoInteractions(this.deploymentAgent);
    }

    @Test
    void installUrlAndUninstallValidateArgumentsAndDelegate(@TempDir Path tempDir) throws Exception {
        DeploymentCommands commands = new DeploymentCommands(tempDir);

        JsonObject missingService = commands.handle(frame("kura.deployment.uninstall", new JsonObject()), null);
        assertEquals("UNSUPPORTED", missingService.get("error").getAsString());

        JsonObject fileUrl = new JsonObject();
        fileUrl.addProperty("url", "file:///etc/passwd");
        assertEquals("INVALID_ARGUMENT",
                commands.handle(frame("kura.deployment.installUrl", fileUrl), this.deploymentAgent).get("error").getAsString());

        JsonObject validUrl = new JsonObject();
        validUrl.addProperty("url", "https://repo.example.com/app.dp");
        when(this.deploymentAgent.isInstallingDeploymentPackage("https://repo.example.com/app.dp")).thenReturn(false);
        JsonObject urlReply = commands.handle(frame("kura.deployment.installUrl", validUrl), this.deploymentAgent);
        assertEquals("REQUEST_RECEIVED", urlReply.getAsJsonObject("result").get("status").getAsString());
        verify(this.deploymentAgent).installDeploymentPackageAsync("https://repo.example.com/app.dp");

        JsonObject uninstall = new JsonObject();
        uninstall.addProperty("name", "com.yofc.iot.app");
        when(this.deploymentAgent.isUninstallingDeploymentPackage("com.yofc.iot.app")).thenReturn(true);
        JsonObject uninstallReply = commands.handle(frame("kura.deployment.uninstall", uninstall), this.deploymentAgent);
        assertEquals("UNINSTALLING", uninstallReply.getAsJsonObject("result").get("status").getAsString());
    }
}
