/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.iptables;

import java.io.EOFException;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import jdk.net.ExtendedSocketOptions;

final class FirewallPublicationSocket implements AutoCloseable {
    private static final Path SOCKET = Path.of("/run/kura-firewall-publish.sock");
    private final SocketChannel channel;
    private final Selector selector;
    private final SelectionKey key;
    private final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(40);

    FirewallPublicationSocket() throws IOException {
        var before = Files.readAttributes(SOCKET, "unix:dev,ino,uid,mode", LinkOption.NOFOLLOW_LINKS);
        if ((int) before.get("uid") != 0 || ((int) before.get("mode") & 0177777) != 0140660) {
            throw new IOException("Unexpected firewall publication socket");
        }
        this.channel = SocketChannel.open(StandardProtocolFamily.UNIX);
        try {
            this.selector = Selector.open();
            try {
                this.channel.configureBlocking(false);
                this.key = this.channel.register(this.selector, 0);
                if (!this.channel.connect(UnixDomainSocketAddress.of(SOCKET))) {
                    while (!this.channel.finishConnect()) {
                        await(SelectionKey.OP_CONNECT);
                    }
                }
                var peer = this.channel.getOption(ExtendedSocketOptions.SO_PEERCRED);
                if (!"root".equals(peer.user().getName()) || !"root".equals(peer.group().getName())
                        || !before.equals(Files.readAttributes(SOCKET, "unix:dev,ino,uid,mode", LinkOption.NOFOLLOW_LINKS))) {
                    throw new IOException("Unpaired firewall publication socket");
                }
            } catch (IOException | RuntimeException failure) {
                this.selector.close();
                throw failure;
            }
        } catch (IOException | RuntimeException failure) {
            this.channel.close();
            throw failure;
        }
    }

    private void await(int operation) throws IOException {
        long remaining = this.deadline - System.nanoTime();
        if (remaining <= 0 || Thread.currentThread().isInterrupted()) {
            throw new IOException("Firewall publication timed out or was interrupted");
        }
        this.key.interestOps(operation);
        this.selector.select(Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
        this.selector.selectedKeys().clear();
    }

    private void transfer(ByteBuffer frame, boolean write) throws IOException {
        while (frame.hasRemaining()) {
            int count = write ? this.channel.write(frame) : this.channel.read(frame);
            if (count < 0) {
                throw new EOFException("Incomplete firewall publication response");
            }
            if (count == 0) {
                await(write ? SelectionKey.OP_WRITE : SelectionKey.OP_READ);
            }
        }
    }

    JsonObject exchange(byte[] raw) throws IOException {
        if (raw.length == 0 || raw.length > 8 * 1024 * 1024) {
            throw new IOException("Invalid firewall request size");
        }
        var size = ByteBuffer.allocate(4);
        transfer(size.putInt(raw.length).flip(), true);
        transfer(ByteBuffer.wrap(raw), true);
        transfer(size.clear(), false);
        int length = size.flip().getInt();
        if (length <= 0 || length > 4096) {
            throw new IOException("Invalid firewall response size");
        }
        var reply = ByteBuffer.allocate(length);
        transfer(reply, false);
        try {
            return JsonParser.parseString(new String(reply.array(), StandardCharsets.UTF_8)).getAsJsonObject();
        } catch (RuntimeException malformed) {
            throw new IOException("Malformed firewall response", malformed);
        }
    }

    @Override
    public void close() throws IOException {
        try {
            this.channel.close();
        } finally {
            this.selector.close();
        }
    }
}
