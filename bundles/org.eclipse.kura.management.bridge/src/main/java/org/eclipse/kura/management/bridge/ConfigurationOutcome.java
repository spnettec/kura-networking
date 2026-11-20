/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.management.bridge;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.eclipse.kura.system.SystemService;

/** Durable submission record. It never stores property values or reads live configuration. */
final class ConfigurationOutcome {
    static final String SOURCE = "configuration.journal.v1";
    private static final String MARKER = "kura.configuration.journal.v1";
    private final Path directory;

    ConfigurationOutcome(Path directory) { this.directory = directory; }

    static ConfigurationOutcome configured(SystemService system) {
        String explicit = System.getProperty("kura.management.configuration.outcome.dir", "").trim();
        if (explicit.isEmpty()) {
            String data = System.getProperty("kura.data", "").trim();
            if (data.isEmpty() && system != null) { data = system.getKuraDataDirectory(); }
            if (data == null || data.isBlank()) { return null; }
            return new ConfigurationOutcome(Path.of(data).resolve("management-outcomes"));
        }
        return new ConfigurationOutcome(Path.of(explicit));
    }

    void record(String commandId, String pid, String revision, JsonObject properties) throws IOException {
        write(file(commandId), body(commandId, pid, revision, hash(pid, revision, properties)));
    }

    JsonObject read(String commandId) throws IOException {
        Path target = file(commandId);
        if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS)) { return null; }
        byte[] bytes = readRecord(target);
        JsonObject record = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject();
        if (!SOURCE.equals(record.get("source").getAsString()) || !commandId.equals(record.get("commandId").getAsString())
                || record.get("operation").getAsInt() != 12 || !record.get("submitted").getAsBoolean()
                || record.has("properties") || record.has("journalSha256")) {
            throw new IOException("configuration outcome is not a submission record");
        }
        record.addProperty("journalSha256", sha256(bytes));
        return record;
    }

    static String hash(String pid, String revision, JsonObject properties) {
        return sha256(canonical(pid, revision, properties));
    }

    static byte[] canonical(String pid, String revision, JsonObject properties) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            cstring(out, MARKER);
            cstring(out, pid);
            cstring(out, revision);
            var keys = new ArrayList<>(properties.keySet());
            Collections.sort(keys);
            for (String key : keys) {
                cstring(out, key);
                JsonElement value = properties.get(key);
                if (value.isJsonPrimitive() && value.getAsJsonPrimitive().isBoolean()) {
                    out.write('b');
                    out.write(value.getAsBoolean() ? 1 : 0);
                } else if (value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()) {
                    out.write('s');
                    cstring(out, value.getAsString());
                } else if (value.isJsonArray() && !value.getAsJsonArray().isEmpty()
                        && value.getAsJsonArray().get(0).getAsJsonPrimitive().isBoolean()) {
                    out.write('B');
                    writeCount(out, value.getAsJsonArray().size());
                    for (JsonElement item : value.getAsJsonArray()) { out.write(item.getAsBoolean() ? 1 : 0); }
                } else if (value.isJsonArray()) {
                    out.write('S');
                    writeCount(out, value.getAsJsonArray().size());
                    for (JsonElement item : value.getAsJsonArray()) { cstring(out, item.getAsString()); }
                } else {
                    throw new IllegalArgumentException("unsupported configuration outcome value");
                }
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalArgumentException(e);
        }
    }

    private static JsonObject body(String commandId, String pid, String revision, String hash) {
        JsonObject record = new JsonObject();
        record.addProperty("source", SOURCE);
        record.addProperty("commandId", commandId);
        record.addProperty("operation", 12);
        record.addProperty("pid", pid);
        record.addProperty("previousRevision", revision);
        record.addProperty("submitted", true);
        record.addProperty("paramsSha256", hash);
        return record;
    }

    private void write(Path target, JsonObject record) throws IOException {
        boolean newDirectory = !Files.exists(directory, LinkOption.NOFOLLOW_LINKS);
        Files.createDirectories(directory);
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("outcome directory is unsafe");
        }
        try {
            Files.setPosixFilePermissions(directory, Set.of(PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX test filesystems still keep records outside the CM snapshot.
        }
        byte[] body = (record.toString() + "\n").getBytes(StandardCharsets.UTF_8);
        Path temporary;
        try {
            temporary = Files.createTempFile(directory, ".outcome-", ".tmp",
                    java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)));
        } catch (UnsupportedOperationException e) {
            temporary = Files.createTempFile(directory, ".outcome-", ".tmp");
        }
        try {
            Files.write(temporary, body);
            try (var file = FileChannel.open(temporary, StandardOpenOption.WRITE)) { file.force(true); }
            try {
                Files.createLink(target, temporary);
            } catch (FileAlreadyExistsException e) {
                if (!java.util.Arrays.equals(readRecord(target), body)) {
                    throw new IOException("configuration outcome already recorded");
                }
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
        syncDirectory(directory);
        if (newDirectory && directory.toAbsolutePath().getParent() != null) {
            syncDirectory(directory.toAbsolutePath().getParent());
        }
    }

    private static void syncDirectory(Path path) throws IOException {
        try (var handle = FileChannel.open(path, StandardOpenOption.READ)) { handle.force(true); }
    }

    private byte[] readRecord(Path target) throws IOException {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("configuration outcome is unsafe");
        }
        try (var input = Files.newInputStream(target, LinkOption.NOFOLLOW_LINKS)) {
            byte[] record = input.readNBytes(4097);
            if (record.length > 4096) { throw new IOException("configuration outcome is oversized"); }
            return record;
        }
    }

    private Path file(String commandId) {
        if (commandId == null || !commandId.matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
            throw new IllegalArgumentException("invalid configuration outcome id");
        }
        return directory.resolve(commandId + ".json");
    }

    private static void cstring(ByteArrayOutputStream out, String value) throws IOException {
        if (value.indexOf('\0') >= 0) { throw new IOException("nul in configuration outcome"); }
        out.write(value.getBytes(StandardCharsets.UTF_8));
        out.write(0);
    }

    private static void writeCount(ByteArrayOutputStream out, int count) {
        out.write((count >>> 24) & 0xff);
        out.write((count >>> 16) & 0xff);
        out.write((count >>> 8) & 0xff);
        out.write(count & 0xff);
    }

    private static String sha256(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
