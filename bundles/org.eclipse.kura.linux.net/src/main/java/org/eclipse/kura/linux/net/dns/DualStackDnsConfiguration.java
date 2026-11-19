/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.dns;

import java.net.UnknownHostException;
import java.util.Set;

import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;

/** DNS forwarders and the LAN prefixes served by the same BIND instance. */
public record DualStackDnsConfiguration(Set<DnsResolver> forwarders, Set<NetworkPrefix> allowedNetworks) {

    public DualStackDnsConfiguration {
        forwarders = Set.copyOf(forwarders);
        allowedNetworks = Set.copyOf(allowedNetworks);
    }

    public boolean enabled() {
        return !this.forwarders.isEmpty() && !this.allowedNetworks.isEmpty();
    }

    public record NetworkPrefix(IPAddress address, short length) {

        public NetworkPrefix {
            byte[] bytes = address.getAddress().clone();
            if (length < 0 || length > bytes.length * Byte.SIZE) {
                throw new IllegalArgumentException("Invalid LAN prefix length");
            }
            if (address instanceof IP6Address && !isUnicastLanPrefix(bytes[0] & 0xff, length)) {
                throw new IllegalArgumentException("IPv6 DNS requires a global unicast or unique local LAN prefix");
            }
            for (int i = 0; i < bytes.length; i++) {
                int bits = Math.clamp(length - i * Byte.SIZE, 0, Byte.SIZE);
                bytes[i] &= (byte) (0xff << (Byte.SIZE - bits));
            }
            try {
                address = IPAddress.getByAddress(bytes);
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("Invalid LAN prefix address", e);
            }
        }

        private static boolean isUnicastLanPrefix(int firstByte, short length) {
            return (length >= 3 && (firstByte & 0xe0) == 0x20)
                    || (length >= 7 && (firstByte & 0xfe) == 0xfc);
        }
    }
}
