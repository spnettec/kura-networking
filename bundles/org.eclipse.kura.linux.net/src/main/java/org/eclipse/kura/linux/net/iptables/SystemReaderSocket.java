/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.iptables;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import jdk.net.ExtendedSocketOptions;

final class SystemReaderSocket {
    private SystemReaderSocket() { }

    static byte query(Path socket, byte request) throws IOException {
        // /run is the system runtime directory. Only the package's root listener may report absence.
        var before = Files.readAttributes(socket, "unix:dev,ino,uid,mode", LinkOption.NOFOLLOW_LINKS);
        if ((int) before.get("uid") != 0 || ((int) before.get("mode") & 0177777) != 0140660) {
            throw new IOException("Unexpected system reader socket");
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX);
                Selector selector = Selector.open()) {
            channel.configureBlocking(false);
            SelectionKey key = channel.register(selector, 0);
            if (!channel.connect(UnixDomainSocketAddress.of(socket))) {
                while (!channel.finishConnect()) {
                    await(key, SelectionKey.OP_CONNECT, deadline);
                }
            }
            var peer = channel.getOption(ExtendedSocketOptions.SO_PEERCRED);
            if (!"root".equals(peer.user().getName()) || !"root".equals(peer.group().getName())
                    || !before.equals(Files.readAttributes(socket, "unix:dev,ino,uid,mode", LinkOption.NOFOLLOW_LINKS))) {
                throw new IOException("System reader identity changed");
            }
            ByteBuffer send = ByteBuffer.wrap(new byte[] { request });
            while (send.hasRemaining()) {
                if (channel.write(send) == 0) {
                    await(key, SelectionKey.OP_WRITE, deadline);
                }
            }
            channel.shutdownOutput();
            ByteBuffer response = ByteBuffer.allocate(2);
            while (response.hasRemaining()) {
                int count = channel.read(response);
                if (count < 0) {
                    break;
                }
                if (count == 0) {
                    await(key, SelectionKey.OP_READ, deadline);
                }
            }
            if (response.position() != 1) {
                throw new IOException("Incomplete system reader response");
            }
            return response.get(0);
        }
    }

    private static void await(SelectionKey key, int operation, long deadline) throws IOException {
        key.interestOps(operation);
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0 || Thread.currentThread().isInterrupted()) {
            throw new IOException("System reader timed out or was interrupted");
        }
        Selector selector = key.selector();
        selector.select(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remaining)));
        selector.selectedKeys().clear();
    }
}
