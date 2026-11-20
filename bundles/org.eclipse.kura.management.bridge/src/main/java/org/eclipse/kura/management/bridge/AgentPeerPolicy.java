/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.Arrays;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import jdk.net.ExtendedSocketOptions;

/** A selected native identity is exact. Missing/invalid native material never selects a Root peer. */
final class AgentPeerPolicy {
    static final Path DIRECTORY = Path.of("/etc/kura-management-runtime");
    static final Path IDENTITY = DIRECTORY.resolve("agent.json");
    static final Path MARKER = Path.of("/usr/share/kura-management-agent/package-v2");
    static final Path NATIVE_SOCKET = Path.of("/run/kura-management-agent-runtime/control.sock");
    static final String NATIVE_USER = "kura-management-agent";
    static final String NATIVE_GROUP = "kura-management";
    private static final String ATTRIBUTES = "unix:uid,gid,mode,nlink,dev,ino,size,lastModifiedTime,ctime";
    private static final Set<String> FIELDS = Set.of("schemaVersion", "profile", "user", "uid", "gid", "readerGid",
            "stateDirectory", "socket", "unitSha256", "binarySha256", "sourceManifestSha256");
    private static final Path UNIT = Path.of("/usr/lib/systemd/system/kura-management-agent-v2.service");
    private static final Path PROGRAM = Path.of("/usr/bin/yofc-management-agent");
    private static final Path SOURCE = Path.of("/usr/share/kura-management-agent/source-manifest.json");

    private final Path socket;
    private final String user;
    private final boolean nativeProfile;
    private final long uid;
    private final long gid;
    private final Map<Path, String> pins;

    private AgentPeerPolicy(Path socket, String user, boolean nativeProfile, long uid, long gid, Map<Path, String> pins) {
        this.socket = socket;
        this.user = user;
        this.nativeProfile = nativeProfile;
        this.uid = uid;
        this.gid = gid;
        this.pins = pins;
    }

    static AgentPeerPolicy load() throws IOException {
        boolean selected;
        try {
            Files.readAttributes(DIRECTORY, "unix:mode", LinkOption.NOFOLLOW_LINKS);
            selected = true;
        } catch (java.nio.file.NoSuchFileException absent) {
            selected = false;
        }
        boolean markerSelected;
        try {
            Files.readAttributes(MARKER, "unix:mode", LinkOption.NOFOLLOW_LINKS);
            markerSelected = true;
        } catch (java.nio.file.NoSuchFileException absent) {
            // Explicit legacy/dev scope is retained only when no native
            // directory or packaged native marker selected this identity.
            markerSelected = false;
        }
        if (markerSelected) {
            selected = true;
            require(Arrays.equals(readProtected(MARKER, 0644, 128, true).bytes(),
                    "kura-management-agent-v2\n".getBytes(StandardCharsets.US_ASCII)));
        }
        byte[] data = selected ? readProtected(IDENTITY, 0644, 8192, true).bytes() : null;
        AgentPeerPolicy policy = configured(selected, data, System.getProperty("kura.management.agent.user"),
                System.getProperty("kura.management.socket"));
        if (policy.nativeProfile) {
            for (var pin : policy.pins.entrySet()) {
                boolean executable = pin.getKey().equals(PROGRAM);
                String actual = readProtected(pin.getKey(), executable ? 0755 : 0644,
                        executable ? 512L * 1024 * 1024 : 2L * 1024 * 1024, false).sha256();
                require(actual.equals(pin.getValue()));
            }
        }
        return policy;
    }

    static AgentPeerPolicy configured(boolean selected, byte[] data, String configuredUser, String configuredSocket)
            throws IOException {
        if (!selected) {
            Path socket = Path.of(configuredSocket == null ? "/run/kura-management-agent/control.sock" : configuredSocket);
            String user = configuredUser == null ? "root" : configuredUser;
            require(socket.isAbsolute() && !user.isEmpty());
            return new AgentPeerPolicy(socket, user, false, -1, -1, Map.of());
        }
        JsonObject value = decode(data);
        require(value.keySet().equals(FIELDS) && integer(value, "schemaVersion") == 1
                && text(value, "profile").equals("native-nonroot-v1") && text(value, "user").equals(NATIVE_USER)
                && text(value, "stateDirectory").equals("/var/lib/kura-management-agent-runtime")
                && text(value, "socket").equals(NATIVE_SOCKET.toString()));
        long uid = integer(value, "uid"), gid = integer(value, "gid"), reader = integer(value, "readerGid");
        require(uid > 0 && uid < 4294967295L && gid > 0 && gid < 4294967295L
                && reader > 0 && reader < 4294967295L && reader != gid);
        require((configuredUser == null || configuredUser.equals(NATIVE_USER))
                && (configuredSocket == null || configuredSocket.equals(NATIVE_SOCKET.toString())));
        Map<Path, String> pins = Map.of(UNIT, hash(value, "unitSha256"), PROGRAM, hash(value, "binarySha256"),
                SOURCE, hash(value, "sourceManifestSha256"));
        return new AgentPeerPolicy(NATIVE_SOCKET, NATIVE_USER, true, uid, gid, pins);
    }

    Path socket() { return this.socket; }

    void verify(SocketChannel channel) throws IOException {
        if (this.nativeProfile) {
            verifySocket(attributes(this.socket));
            Path parent = this.socket.getParent();
            Map<String, Object> directory = attributes(parent);
            require(number(directory, "uid") == this.uid && number(directory, "gid") == this.gid
                    && (number(directory, "mode") & 0177777) == 040750);
            rootParents(parent);
        }
        var peer = channel.getOption(ExtendedSocketOptions.SO_PEERCRED);
        verifyPrincipal(peer.user().getName(), peer.group().getName());
    }

    void verifyPrincipal(String actualUser, String actualGroup) throws IOException {
        require(actualUser.equals(this.user) && (!this.nativeProfile || actualGroup.equals(NATIVE_GROUP)));
    }

    void verifySocket(Map<String, Object> values) throws IOException {
        require(this.nativeProfile && number(values, "uid") == this.uid && number(values, "gid") == this.gid
                && number(values, "nlink") == 1 && (number(values, "mode") & 0177777) == 0140660);
    }

    private record Protected(byte[] bytes, String sha256) { }

    static byte[] readOptionalRootFile(Path path, long maximum) throws IOException {
        try {
            attributes(path);
        } catch (java.nio.file.NoSuchFileException absent) {
            return null;
        }
        return readProtected(path, 0644, maximum, true).bytes();
    }

    private static Protected readProtected(Path path, int mode, long maximum, boolean retain) throws IOException {
        rootParents(path);
        Map<String, Object> before = attributes(path);
        verifyRootFile(before, mode, maximum);
        MessageDigest digest;
        try { digest = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new IOException("Native peer checksum unavailable"); }
        ByteArrayOutputStream copy = retain ? new ByteArrayOutputStream() : null;
        long total = 0;
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[65536];
            int size;
            while ((size = input.read(buffer)) != -1) {
                total += size;
                require(total <= maximum);
                digest.update(buffer, 0, size);
                if (copy != null) { copy.write(buffer, 0, size); }
            }
        }
        require(total == number(before, "size") && before.equals(attributes(path)));
        return new Protected(copy == null ? null : copy.toByteArray(), HexFormat.of().formatHex(digest.digest()));
    }

    static void verifyRootFile(Map<String, Object> values, int mode, long maximum) throws IOException {
        require(number(values, "uid") == 0 && number(values, "gid") == 0 && number(values, "nlink") == 1
                && (number(values, "mode") & 0177777) == (0100000 | mode)
                && number(values, "size") >= 0 && number(values, "size") <= maximum);
    }

    private static void rootParents(Path path) throws IOException {
        for (Path parent = path.getParent(); parent != null; parent = parent.getParent()) {
            Map<String, Object> m = attributes(parent);
            require(number(m, "uid") == 0 && (number(m, "mode") & 0170000) == 040000
                    && (number(m, "mode") & 022) == 0);
        }
    }

    private static Map<String, Object> attributes(Path path) throws IOException {
        try { return Files.readAttributes(path, ATTRIBUTES, LinkOption.NOFOLLOW_LINKS); }
        catch (UnsupportedOperationException error) { throw new IOException("Native peer filesystem is unavailable"); }
    }

    private static long number(Map<String, Object> values, String name) throws IOException {
        Object value = values.get(name);
        require(value instanceof Number);
        return ((Number) value).longValue();
    }

    private static JsonObject decode(byte[] bytes) throws IOException {
        require(bytes != null && bytes.length <= 8192);
        String raw = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        try (JsonReader reader = new JsonReader(new StringReader(raw))) {
            reader.setStrictness(Strictness.STRICT);
            JsonObject value = new JsonObject();
            Set<String> names = new HashSet<>();
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                require(names.add(name));
                JsonToken kind = reader.peek();
                if (kind == JsonToken.STRING) { value.addProperty(name, reader.nextString()); }
                else if (kind == JsonToken.NUMBER) {
                    String integer = reader.nextString();
                    require(integer.matches("0|[1-9][0-9]{0,9}"));
                    value.addProperty(name, Long.parseLong(integer));
                } else { throw new IOException("Native peer identity refused"); }
            }
            reader.endObject();
            require(reader.peek() == JsonToken.END_DOCUMENT);
            return value;
        } catch (RuntimeException error) { throw new IOException("Native peer identity refused"); }
    }

    private static String text(JsonObject value, String key) throws IOException {
        JsonElement field = value.get(key);
        require(field != null && field.isJsonPrimitive() && field.getAsJsonPrimitive().isString());
        return field.getAsString();
    }

    private static long integer(JsonObject value, String key) throws IOException {
        JsonElement field = value.get(key);
        require(field != null && field.isJsonPrimitive() && field.getAsJsonPrimitive().isNumber());
        return field.getAsLong();
    }

    private static String hash(JsonObject value, String key) throws IOException {
        String hash = text(value, key);
        require(hash.matches("[a-f0-9]{64}"));
        return hash;
    }

    private static void require(boolean allowed) throws IOException {
        if (!allowed) { throw new IOException("FORBIDDEN: agent native peer identity mismatch"); }
    }
}
