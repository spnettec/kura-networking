/*******************************************************************************
 * Copyright (c) 2026 YOFC and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0, available at
 * https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.nm;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.UUID;

final class ModemOperationStore implements AutoCloseable {

    record Operation(String action, String device, String deviceId, String scope, UUID id) {
        byte[] encode() {
            return String.join("\n", "1", this.action, this.device, this.deviceId, this.scope, this.id.toString(), "")
                    .getBytes(StandardCharsets.US_ASCII);
        }
    }

    private static final FileAttribute<Set<PosixFilePermission>> PRIVATE_FILE = PosixFilePermissions
            .asFileAttribute(PosixFilePermissions.fromString("rw-------"));

    private final Path directory;
    private final FileChannel channel;

    ModemOperationStore(Path data) throws IOException {
        this.directory = data.resolve("modem-control");
        var parent = Files.readAttributes(data, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!data.isAbsolute() || !parent.isDirectory() || (mode(data) & 0022) != 0) {
            throw new IOException("Invalid modem data directory");
        }
        try {
            Files.createDirectory(this.directory, PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rwx------")));
        } catch (FileAlreadyExistsException existing) {
            // The current or a previous JVM can already have created the store.
        }
        var attributes = Files.readAttributes(this.directory, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!attributes.isDirectory() || !attributes.owner().equals(parent.owner()) || mode(this.directory) != 0700) {
            throw new IOException("Invalid modem sender directory");
        }
        sync(data);
        Path lockPath = this.directory.resolve("lock");
        try {
            Files.createFile(lockPath, PRIVATE_FILE);
        } catch (FileAlreadyExistsException existing) {
            // All JVMs for this installation must lock the same inode.
        }
        validateFile(lockPath);
        this.channel = FileChannel.open(lockPath, WRITE, NOFOLLOW_LINKS);
        try {
            if (this.channel.tryLock() == null) {
                throw new IOException("Modem sender is busy");
            }
            sync(this.directory);
        } catch (IOException | RuntimeException e) {
            this.channel.close();
            throw e;
        }
    }

    Operation pending() throws IOException {
        Path path = this.directory.resolve("pending");
        try {
            validateFile(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
        try (var input = Files.newInputStream(path, READ, NOFOLLOW_LINKS)) {
            byte[] raw = input.readNBytes(513);
            String[] fields = new String(raw, StandardCharsets.US_ASCII).split("\n", -1);
            if (raw.length > 512 || fields.length != 7 || !fields[0].equals("1") || !fields[6].isEmpty()
                    || !Set.of("reset", "gps-disabled", "gps-managed", "gps-unmanaged").contains(fields[1])
                    || !ModemResetClient.validTarget(fields[2], fields[3]) || !fields[4].matches("[0-9a-f]{64}")
                    || !fields[5].matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
                throw new IOException("Incomplete or invalid pending modem operation");
            }
            return new Operation(fields[1], fields[2], fields[3], fields[4], UUID.fromString(fields[5]));
        }
    }

    void begin(Operation operation) throws IOException {
        Path path = this.directory.resolve("pending");
        if (pending() != null) {
            throw new IOException("A modem operation is already pending");
        }
        Path staging = this.directory.resolve("preparing");
        try {
            Files.createFile(staging, PRIVATE_FILE);
        } catch (FileAlreadyExistsException interrupted) {
            // Only the atomic rename publishes an intent. No call could have used this staging file.
        }
        validateFile(staging);
        try (var file = FileChannel.open(staging, WRITE, NOFOLLOW_LINKS)) {
            file.truncate(0);
            ByteBuffer bytes = ByteBuffer.wrap(operation.encode());
            while (bytes.hasRemaining()) {
                file.write(bytes);
            }
            file.force(true);
        }
        Files.move(staging, path, StandardCopyOption.ATOMIC_MOVE);
        sync(this.directory);
    }

    void finish(Operation operation) throws IOException {
        if (!operation.equals(pending())) {
            throw new IOException("Modem sender record changed");
        }
        Files.delete(this.directory.resolve("pending"));
        sync(this.directory);
    }

    private void validateFile(Path path) throws IOException {
        var attrs = Files.readAttributes(path, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!attrs.isRegularFile() || !attrs.owner().equals(Files.getOwner(this.directory, NOFOLLOW_LINKS))
                || mode(path) != 0600
                || ((Number) Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS)).intValue() != 1) {
            throw new IOException("Invalid modem sender file");
        }
    }

    private static int mode(Path path) throws IOException {
        return (int) Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) & 07777;
    }

    private static void sync(Path path) throws IOException {
        try (var dir = FileChannel.open(path, READ, NOFOLLOW_LINKS)) {
            dir.force(true);
        }
    }

    @Override
    public void close() throws IOException {
        // Closing the channel also releases its lock.
        this.channel.close();
    }
}
