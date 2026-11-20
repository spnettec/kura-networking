/*******************************************************************************
 * Copyright (c) 2026 YOFC and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0, available at
 * https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.linux.net.util;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Set;

public final class PendingNetworkOperation implements AutoCloseable {

    private static final FileAttribute<Set<PosixFilePermission>> PRIVATE_FILE = PosixFilePermissions
            .asFileAttribute(PosixFilePermissions.fromString("rw-------"));

    private final Path directory;
    private final FileChannel channel;

    private final int maximumBytes;

    public PendingNetworkOperation(Path directory, int maximumBytes) throws IOException {
        this.directory = directory;
        this.maximumBytes = maximumBytes;
        Path data = directory.getParent();
        var parent = Files.readAttributes(data, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!data.isAbsolute() || !parent.isDirectory() || (mode(data) & 0022) != 0) {
            throw new IOException("Invalid network data directory");
        }
        try {
            Files.createDirectory(this.directory, PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rwx------")));
        } catch (FileAlreadyExistsException existing) {
            // The current or a previous JVM can already have created the store.
        }
        var attributes = Files.readAttributes(this.directory, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!attributes.isDirectory() || !attributes.owner().equals(parent.owner()) || mode(this.directory) != 0700) {
            throw new IOException("Invalid network sender directory");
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
                throw new IOException("Network sender is busy");
            }
            sync(this.directory);
        } catch (IOException | RuntimeException e) {
            this.channel.close();
            throw e;
        }
    }

    public byte[] pending() throws IOException {
        Path path = this.directory.resolve("pending");
        try {
            validateFile(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
        try (var input = Files.newInputStream(path, READ, NOFOLLOW_LINKS)) {
            byte[] raw = input.readNBytes(this.maximumBytes + 1);
            if (raw.length == 0 || raw.length > this.maximumBytes) {
                throw new IOException("Invalid pending network operation size");
            }
            return raw;
        }
    }

    public void begin(byte[] operation) throws IOException {
        Path path = this.directory.resolve("pending");
        if (operation.length == 0 || operation.length > this.maximumBytes) {
            throw new IOException("Invalid network operation size");
        }
        if (pending() != null) {
            throw new IOException("A network operation is already pending");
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
            ByteBuffer bytes = ByteBuffer.wrap(operation);
            while (bytes.hasRemaining()) {
                file.write(bytes);
            }
            file.force(true);
        }
        Files.move(staging, path, StandardCopyOption.ATOMIC_MOVE);
        sync(this.directory);
    }

    public void finish(byte[] operation) throws IOException {
        if (operation == null || !Arrays.equals(operation, pending())) {
            throw new IOException("Network sender record changed");
        }
        Files.delete(this.directory.resolve("pending"));
        sync(this.directory);
    }

    private void validateFile(Path path) throws IOException {
        var attrs = Files.readAttributes(path, PosixFileAttributes.class, NOFOLLOW_LINKS);
        if (!attrs.isRegularFile() || !attrs.owner().equals(Files.getOwner(this.directory, NOFOLLOW_LINKS))
                || mode(path) != 0600
                || ((Number) Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS)).intValue() != 1) {
            throw new IOException("Invalid network sender file");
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
