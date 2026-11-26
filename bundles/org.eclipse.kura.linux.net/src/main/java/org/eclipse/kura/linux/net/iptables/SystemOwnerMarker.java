/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.iptables;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;

/** A fresh observation of the durable system fence, including a dangling marker. */
public enum SystemOwnerMarker {
    FIREWALL("firewall-owner-agent", (byte) 'F'),
    NETWORK("network-owner-agent", (byte) 'N');

    private static final Path SOCKET = Path.of("/run/kura-ownership-markers.sock");
    private final Path marker;
    private final byte request;

    SystemOwnerMarker(String name, byte request) {
        this.marker = Path.of("/etc/kura", name);
        this.request = request;
    }

    public boolean present() throws IOException {
        try {
            Files.readAttributes(this.marker, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return true;
        } catch (NoSuchFileException absent) {
            return false;
        } catch (AccessDeniedException privateDirectory) {
            return queryReader();
        }
    }

    private boolean queryReader() throws IOException {
        return switch (SystemReaderSocket.query(SOCKET, this.request)) {
        case '1' -> true;
        case '0' -> false;
        default -> throw new IOException("Indeterminate ownership marker");
        };
    }
}
