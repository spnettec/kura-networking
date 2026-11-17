/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;

/** Explicit disposable Linux filesystem/credential probe, never packaged. */
public final class AgentPeerPolicyLinuxProbe {
    private AgentPeerPolicyLinuxProbe() { }
    public static void main(String[] args) {
        try {
            if (args.length != 0) { throw new IllegalArgumentException(); }
            AgentPeerPolicy policy = AgentPeerPolicy.load();
            try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                channel.connect(UnixDomainSocketAddress.of(policy.socket()));
                var peer = channel.getOption(jdk.net.ExtendedSocketOptions.SO_PEERCRED);
                System.out.println("OBSERVED_USER=" + peer.user().getName() + ",GROUP=" + peer.group().getName());
                policy.verify(channel);
            }
            System.out.println("ACCEPTED_EXACT_PEER");
        } catch (Exception refused) {
            System.out.println("REFUSED_PEER");
            System.exit(23);
        }
    }
}
