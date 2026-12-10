package org.eclipse.kura.management.bridge;

import com.google.gson.JsonObject;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.eclipse.kura.deployment.agent.DeploymentAgentService;

/**
 * Bounded deployment package upload, URL install, and uninstall commands over the local UDS bridge.
 * Delegates directly to Kura's {@link DeploymentAgentService} — the same service used by
 * {@code DeploymentRestService} — without requiring any shared filesystem between Agent and Kura.
 */
final class DeploymentCommands {
    static final List<String> METHODS = List.of(
            "kura.deployment.upload.begin",
            "kura.deployment.upload.chunk",
            "kura.deployment.upload.commit",
            "kura.deployment.upload.abort",
            "kura.deployment.installUrl",
            "kura.deployment.uninstall");

    static final long MAX_UPLOAD_BYTES = 64L * 1024L * 1024L;
    static final int MAX_CHUNK_BYTES = 512 * 1024;
    private static final long STALE_UPLOAD_NANOS = Duration.ofSeconds(60).toNanos();

    private final Path tempDirectory;
    private UploadSession activeUpload;

    DeploymentCommands() {
        this(Path.of(System.getProperty("java.io.tmpdir", "/tmp")));
    }

    DeploymentCommands(Path tempDirectory) {
        this.tempDirectory = tempDirectory;
    }

    static boolean handles(String method) {
        return METHODS.contains(method);
    }

    synchronized void close() {
        discardActiveUpload();
    }

    synchronized JsonObject handle(JsonObject frame, DeploymentAgentService service) {
        String method = frame.get("method").getAsString();
        if (service == null) {
            return ManagementBridge.error(frame, "UNSUPPORTED");
        }
        if (!frame.has("params") || !frame.get("params").isJsonObject()) {
            return ManagementBridge.error(frame, "INVALID_ARGUMENT");
        }
        JsonObject params = frame.getAsJsonObject("params");
        JsonObject reply = ManagementBridge.response(frame);
        try {
            switch (method) {
                case "kura.deployment.upload.begin":
                    reply.add("result", beginUpload(params));
                    return reply;
                case "kura.deployment.upload.chunk":
                    reply.add("result", writeChunk(params));
                    return reply;
                case "kura.deployment.upload.commit":
                    reply.add("result", commitUpload(params, service));
                    return reply;
                case "kura.deployment.upload.abort":
                    reply.add("result", abortUpload(params));
                    return reply;
                case "kura.deployment.installUrl":
                    reply.add("result", installUrl(params, service));
                    return reply;
                case "kura.deployment.uninstall":
                    reply.add("result", uninstall(params, service));
                    return reply;
                default:
                    return ManagementBridge.error(frame, "FORBIDDEN");
            }
        } catch (Rejected e) {
            return ManagementBridge.error(frame, e.code);
        } catch (Exception e) {
            return ManagementBridge.error(frame, "KURA_UNAVAILABLE");
        }
    }

    private JsonObject beginUpload(JsonObject params) throws IOException, Rejected {
        keys(params, "transferId", "filename", "sizeBytes", "sha256");
        String transferId = uuid(params, "transferId");
        String filename = filename(params, "filename");
        long sizeBytes = positiveLong(params, "sizeBytes", MAX_UPLOAD_BYTES);
        String sha256 = sha256(params, "sha256");

        evictStaleUpload();
        if (this.activeUpload != null) {
            throw new Rejected("CONFLICT");
        }

        Files.createDirectories(this.tempDirectory);
        Path target = this.tempDirectory.resolve(UUID.randomUUID() + ".dp");
        OutputStream out = Files.newOutputStream(target);
        target.toFile().deleteOnExit();
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            this.activeUpload = new UploadSession(transferId, filename, sizeBytes, sha256, target, out, digest);
        } catch (NoSuchAlgorithmException e) {
            safeClose(out);
            safeDelete(target);
            throw new IllegalStateException(e);
        }

        JsonObject result = new JsonObject();
        result.addProperty("accepted", true);
        result.addProperty("transferId", transferId);
        return result;
    }

    private JsonObject writeChunk(JsonObject params) throws IOException, Rejected {
        keys(params, "transferId", "offset", "dataBase64");
        String transferId = uuid(params, "transferId");
        long offset = nonNegativeLong(params, "offset", MAX_UPLOAD_BYTES);
        String encoded = requiredString(params, "dataBase64", (MAX_CHUNK_BYTES * 4 / 3) + 16);

        UploadSession session = requireActiveUpload(transferId);
        if (offset != session.received) {
            discardActiveUpload();
            throw new Rejected("INVALID_ARGUMENT");
        }
        byte[] data;
        try {
            data = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            discardActiveUpload();
            throw new Rejected("INVALID_ARGUMENT");
        }
        if (data.length == 0 || data.length > MAX_CHUNK_BYTES || session.received + data.length > session.sizeBytes) {
            discardActiveUpload();
            throw new Rejected("INVALID_ARGUMENT");
        }
        if (session.received == 0) {
            if (data.length < 4 || data[0] != 0x50 || data[1] != 0x4B || data[2] != 0x03 || data[3] != 0x04) {
                discardActiveUpload();
                throw new Rejected("INVALID_ARGUMENT");
            }
        }
        try {
            session.out.write(data);
        } catch (IOException e) {
            discardActiveUpload();
            throw e;
        }
        session.digest.update(data);
        session.received += data.length;
        session.lastActivityNanos = System.nanoTime();

        JsonObject result = new JsonObject();
        result.addProperty("received", session.received);
        return result;
    }

    private JsonObject commitUpload(JsonObject params, DeploymentAgentService service) throws Exception {
        keys(params, "transferId", "sha256");
        String transferId = uuid(params, "transferId");
        String sha256 = sha256(params, "sha256");

        UploadSession session = requireActiveUpload(transferId);
        this.activeUpload = null;
        try {
            session.out.close();
        } catch (IOException e) {
            safeDelete(session.file);
            throw e;
        }

        String actualSha256 = HexFormat.of().formatHex(session.digest.digest());
        if (session.received != session.sizeBytes
                || !session.expectedSha256.equals(sha256)
                || !actualSha256.equals(session.expectedSha256)) {
            safeDelete(session.file);
            throw new Rejected("INVALID_ARGUMENT");
        }

        String fileUrl = session.file.toUri().toURL().toString();
        try {
            service.installDeploymentPackageAsync(fileUrl);
        } catch (Exception e) {
            safeDelete(session.file);
            throw e;
        }

        JsonObject result = new JsonObject();
        result.addProperty("status", "REQUEST_RECEIVED");
        result.addProperty("filename", session.filename);
        result.addProperty("sizeBytes", session.sizeBytes);
        result.addProperty("sha256", actualSha256);
        return result;
    }

    private JsonObject abortUpload(JsonObject params) throws Rejected {
        keys(params, "transferId");
        String transferId = uuid(params, "transferId");
        boolean aborted = false;
        if (this.activeUpload != null && this.activeUpload.transferId.equals(transferId)) {
            discardActiveUpload();
            aborted = true;
        }
        JsonObject result = new JsonObject();
        result.addProperty("aborted", aborted);
        return result;
    }

    private JsonObject installUrl(JsonObject params, DeploymentAgentService service) throws Exception {
        keys(params, "url");
        String url = requiredString(params, "url", 2048);
        if ((!url.startsWith("http://") && !url.startsWith("https://"))
                || url.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c))) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        JsonObject result = new JsonObject();
        result.addProperty("url", url);
        if (service.isInstallingDeploymentPackage(url)) {
            result.addProperty("status", "INSTALLING");
            return result;
        }
        service.installDeploymentPackageAsync(url);
        result.addProperty("status", "REQUEST_RECEIVED");
        return result;
    }

    private JsonObject uninstall(JsonObject params, DeploymentAgentService service) throws Exception {
        keys(params, "name");
        String name = requiredString(params, "name", 256);
        if (name.isBlank()
                || name.contains("/")
                || name.contains("\\")
                || name.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c))) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        JsonObject result = new JsonObject();
        result.addProperty("name", name);
        if (service.isUninstallingDeploymentPackage(name)) {
            result.addProperty("status", "UNINSTALLING");
            return result;
        }
        service.uninstallDeploymentPackageAsync(name);
        result.addProperty("status", "REQUEST_RECEIVED");
        return result;
    }

    private UploadSession requireActiveUpload(String transferId) throws Rejected {
        evictStaleUpload();
        if (this.activeUpload == null || !this.activeUpload.transferId.equals(transferId)) {
            throw new Rejected("NOT_FOUND");
        }
        return this.activeUpload;
    }

    private void evictStaleUpload() {
        if (this.activeUpload != null && System.nanoTime() - this.activeUpload.lastActivityNanos > STALE_UPLOAD_NANOS) {
            discardActiveUpload();
        }
    }

    private void discardActiveUpload() {
        UploadSession current = this.activeUpload;
        this.activeUpload = null;
        if (current != null) {
            safeClose(current.out);
            safeDelete(current.file);
        }
    }

    private static void safeClose(OutputStream out) {
        if (out != null) {
            try {
                out.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void safeDelete(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
            }
        }
    }

    private static void keys(JsonObject params, String... allowed) throws Rejected {
        List<String> valid = List.of(allowed);
        for (String key : params.keySet()) {
            if (!valid.contains(key)) {
                throw new Rejected("INVALID_ARGUMENT");
            }
        }
    }

    private static String requiredString(JsonObject params, String key, int maxLen) throws Rejected {
        if (!params.has(key) || !params.get(key).isJsonPrimitive() || !params.getAsJsonPrimitive(key).isString()) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        String value = params.get(key).getAsString();
        if (value.isEmpty() || value.length() > maxLen) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return value;
    }

    private static String uuid(JsonObject params, String key) throws Rejected {
        String value = requiredString(params, key, 64);
        try {
            if (!UUID.fromString(value).toString().equals(value)) {
                throw new Rejected("INVALID_ARGUMENT");
            }
        } catch (IllegalArgumentException e) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return value;
    }

    private static String filename(JsonObject params, String key) throws Rejected {
        String value = requiredString(params, key, 255);
        if (!value.endsWith(".dp")
                || value.contains("/")
                || value.contains("\\")
                || value.contains("..")
                || value.codePoints().anyMatch(Character::isISOControl)) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return value;
    }

    private static String sha256(JsonObject params, String key) throws Rejected {
        String value = requiredString(params, key, 64);
        if (value.length() != 64 || !value.matches("[0-9a-f]{64}")) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return value;
    }

    private static long positiveLong(JsonObject params, String key, long max) throws Rejected {
        long value = nonNegativeLong(params, key, max);
        if (value <= 0) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        return value;
    }

    private static long nonNegativeLong(JsonObject params, String key, long max) throws Rejected {
        if (!params.has(key) || !params.get(key).isJsonPrimitive() || !params.getAsJsonPrimitive(key).isNumber()) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        String raw = params.get(key).getAsString();
        if (!raw.matches("0|[1-9][0-9]{0,18}")) {
            throw new Rejected("INVALID_ARGUMENT");
        }
        try {
            long value = Long.parseLong(raw);
            if (value < 0 || value > max) {
                throw new Rejected("INVALID_ARGUMENT");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new Rejected("INVALID_ARGUMENT");
        }
    }

    private static final class UploadSession {
        final String transferId;
        final String filename;
        final long sizeBytes;
        final String expectedSha256;
        final Path file;
        final OutputStream out;
        final MessageDigest digest;
        long received;
        long lastActivityNanos = System.nanoTime();

        UploadSession(String transferId, String filename, long sizeBytes, String expectedSha256,
                Path file, OutputStream out, MessageDigest digest) {
            this.transferId = transferId;
            this.filename = filename;
            this.sizeBytes = sizeBytes;
            this.expectedSha256 = expectedSha256;
            this.file = file;
            this.out = out;
            this.digest = digest;
        }
    }

    private static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;
        final String code;

        Rejected(String code) {
            this.code = code;
        }
    }
}
