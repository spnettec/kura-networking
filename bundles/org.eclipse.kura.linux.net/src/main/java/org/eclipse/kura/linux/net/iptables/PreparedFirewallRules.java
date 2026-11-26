/*
 * Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.linux.net.iptables;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.util.Arrays;
import java.util.Objects;

/** Stage the saved rules on the destination filesystem before changing the kernel. */
final class PreparedFirewallRules implements AutoCloseable {

    private final Path target;
    private final Path staged;
    private final PosixFileAttributes previous;
    private final Object parentKey;

    private PreparedFirewallRules(Path target, Path staged, PosixFileAttributes previous, Object parentKey) {
        this.target = target;
        this.staged = staged;
        this.previous = previous;
        this.parentKey = parentKey;
    }

    static PreparedFirewallRules stage(Path destination, byte[] rules) throws IOException {
        Path target = destination.toAbsolutePath();
        Object parentKey = directoryKey(target.getParent());
        PosixFileAttributes previous = readTarget(target);
        Path temporary = Files.createTempFile(target.getParent(), ".kura-firewall-", ".rules");
        var prepared = new PreparedFirewallRules(target, temporary, previous, parentKey);
        try {
            if (previous != null) {
                preserveAccess(temporary, previous);
            }
            try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE, NOFOLLOW_LINKS)) {
                var content = ByteBuffer.wrap(rules);
                while (content.hasRemaining()) {
                    channel.write(content);
                }
                channel.force(true);
            }
            prepared.verifyTarget();
            return prepared;
        } catch (IOException | RuntimeException failure) {
            try {
                prepared.close();
            } catch (IOException cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
    }

    private static Object directoryKey(Path parent) throws IOException {
        var attributes = Files.readAttributes(parent, BasicFileAttributes.class, NOFOLLOW_LINKS);
        if (!attributes.isDirectory() || attributes.fileKey() == null) {
            throw new IOException("Invalid firewall rules directory: " + parent);
        }
        return attributes.fileKey();
    }

    static boolean hasRulesAt(Path path) throws IOException {
        return readTarget(path) != null;
    }

    private static PosixFileAttributes readTarget(Path target) throws IOException {
        PosixFileAttributes attributes;
        try {
            attributes = Files.readAttributes(target, PosixFileAttributes.class, NOFOLLOW_LINKS);
        } catch (NoSuchFileException absent) {
            return null;
        }
        if (!attributes.isRegularFile() || ((Number) Files.getAttribute(target, "unix:nlink", NOFOLLOW_LINKS)).intValue() != 1) {
            throw new IOException("Firewall rules destination must be a single-link regular file: " + target);
        }
        return attributes;
    }

    private static void preserveAccess(Path staged, PosixFileAttributes previous) throws IOException {
        var access = Files.getFileAttributeView(staged, PosixFileAttributeView.class, NOFOLLOW_LINKS);
        var actual = access.readAttributes();
        if (!actual.owner().equals(previous.owner())) {
            throw new IOException("Firewall rules destination belongs to a different owner");
        }
        if (!actual.group().equals(previous.group())) {
            access.setGroup(previous.group());
        }
        access.setPermissions(previous.permissions());
    }

    void verifyTarget() throws IOException {
        if (!this.parentKey.equals(directoryKey(this.target.getParent()))) {
            throw new IOException("Firewall rules directory changed while staging: " + this.target.getParent());
        }
        PosixFileAttributes current = readTarget(this.target);
        if (this.previous == null ? current != null : current == null || !sameTarget(this.previous, current)) {
            throw new IOException("Firewall rules destination changed while staging: " + this.target);
        }
    }

    private static boolean sameTarget(PosixFileAttributes before, PosixFileAttributes after) {
        return Objects.equals(before.fileKey(), after.fileKey()) && before.size() == after.size()
                && before.lastModifiedTime().equals(after.lastModifiedTime()) && before.owner().equals(after.owner())
                && before.group().equals(after.group()) && before.permissions().equals(after.permissions());
    }

    Path stagedPath() {
        return this.staged;
    }

    void publishIfChanged(byte[] previous, byte[] candidate) throws IOException {
        if (Arrays.equals(previous, candidate)) {
            verifyTarget();
        } else {
            publish();
        }
    }

    void publish() throws IOException {
        verifyTarget();
        try (var directory = FileChannel.open(this.target.getParent(), StandardOpenOption.READ, NOFOLLOW_LINKS)) {
            Files.move(this.staged, this.target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            directory.force(true);
        }
    }

    @Override
    public void close() throws IOException {
        if (this.parentKey.equals(directoryKey(this.target.getParent()))) {
            Files.deleteIfExists(this.staged);
        }
    }
}
