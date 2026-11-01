/*******************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 * SPDX-License-Identifier: EPL-2.0
 ******************************************************************************/
package org.eclipse.kura.management.bridge;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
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

/** Durable submission record. It never stores property values or reads live configuration. */
final class ConfigurationOutcome {
    static final String SOURCE = "configuration.journal.v1";
    private static final String MARKER = "kura.configuration.journal.v1";
    private final Path directory;

    ConfigurationOutcome(Path directory) { this.directory = directory; }

    static ConfigurationOutcome configured() {
        String explicit = System.getProperty("kura.management.configuration.outcome.dir", "").trim();
        if (explicit.isEmpty()) {
            String data = System.getProperty("kura.data", "").trim();
            if (data.isEmpty()) { return null; }
            explicit = data + "/management-outcomes";
        }
        return new ConfigurationOutcome(Path.of(explicit));
    }

    void record(String commandId, String pid, String revision, JsonObject properties) throws IOException {
        write(file(commandId), body(commandId, pid, revision, hash(pid, revision, properties)));
    }

    JsonObject read(String commandId) throws IOException {
        Path target = file(commandId);
        if (!Files.isRegularFile(target)) { return null; }
        byte[] bytes = Files.readAllBytes(target);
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
        if (Files.exists(directory) && Files.isSymbolicLink(directory)) { throw new IOException("outcome directory is a symlink"); }
        Files.createDirectories(directory);
        if (Files.isSymbolicLink(directory)) { throw new IOException("outcome directory is a symlink"); }
        try {
            Files.setPosixFilePermissions(directory, Set.of(PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX test filesystems still keep records outside the CM snapshot.
        }
        byte[] body = (record.toString() + "\n").getBytes(StandardCharsets.UTF_8);
        if (Files.isSymbolicLink(target)) { throw new IOException("configuration outcome is a symlink"); }
        if (Files.isRegularFile(target)) {
            if (!Files.readString(target).equals(new String(body, StandardCharsets.UTF_8))) {
                throw new IOException("configuration outcome already recorded");
            }
            return;
        }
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
            try {
                Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, target);
            }
        } finally {
            Files.deleteIfExists(temporary);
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
