/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;

import com.google.gson.JsonObject;

final class KernelExecutable {
    private static final Path PROC = Path.of("/proc/self");
    private static final Path EXE = PROC.resolve("exe");

    private record Identity(Path path, long device, long inode, long size, Instant ctime) { }

    private KernelExecutable() {
    }

    static JsonObject observe(long pid) throws IOException {
        long start = startTicks(pid);
        Identity identity = identity();
        if (!identity.equals(identity()) || start != startTicks(pid)) {
            throw new IOException("JVM executable changed during observation");
        }
        var evidence = new JsonObject();
        evidence.addProperty("schemaVersion", 1);
        evidence.addProperty("processId", pid);
        evidence.addProperty("startTicks", start);
        evidence.addProperty("path", identity.path().toString());
        evidence.addProperty("device", unsigned(identity.device()));
        evidence.addProperty("inode", unsigned(identity.inode()));
        evidence.addProperty("size", identity.size());
        evidence.addProperty("ctime", identity.ctime().getEpochSecond());
        evidence.addProperty("ctimeNanos", identity.ctime().getNano());
        return evidence;
    }

    private static Identity identity() throws IOException {
        Path path = Files.readSymbolicLink(EXE);
        var attributes = Files.readAttributes(EXE, "unix:dev,ino,size,ctime,isRegularFile");
        if (!path.isAbsolute() || !Boolean.TRUE.equals(attributes.get("isRegularFile"))) {
            throw new IOException("JVM executable identity unavailable");
        }
        return new Identity(path, (Long) attributes.get("dev"), (Long) attributes.get("ino"),
                (Long) attributes.get("size"), ((FileTime) attributes.get("ctime")).toInstant());
    }

    private static long startTicks(long pid) throws IOException {
        String stat = Files.readString(PROC.resolve("stat"));
        int close = stat.lastIndexOf(") ");
        if (!stat.startsWith(pid + " (") || close < 0) {
            throw new IOException("Current JVM kernel identity unavailable");
        }
        var fields = stat.substring(close + 2).strip().split(" +");
        if (fields.length <= 19) {
            throw new IOException("Current JVM kernel identity is incomplete");
        }
        long start = Long.parseLong(fields[19]);
        if (start <= 0) {
            throw new IOException("Current JVM start time is invalid");
        }
        return start;
    }

    private static BigInteger unsigned(long value) {
        return new BigInteger(Long.toUnsignedString(value));
    }
}
