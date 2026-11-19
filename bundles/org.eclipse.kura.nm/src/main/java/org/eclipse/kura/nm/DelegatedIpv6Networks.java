/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.nm;

import java.io.IOException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;

final class DelegatedIpv6Networks {

    // IFA_F_TEMPORARY, IFA_F_OPTIMISTIC, IFA_F_DADFAILED, IFA_F_DEPRECATED and IFA_F_TENTATIVE.
    private static final int UNSUITABLE_ADDRESS_FLAGS = 0x01 | 0x04 | 0x08 | 0x20 | 0x40;

    private DelegatedIpv6Networks() {
    }

    static boolean isSharedRouterAddress(IP6Address address, int prefix) {
        byte[] bytes = address.getAddress();
        int first = bytes[0] & 0xff;
        if (prefix != 64 || ((first & 0xe0) != 0x20 && (first & 0xfe) != 0xfc) || bytes[15] != 1) {
            return false;
        }
        for (int i = 8; i < 15; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }

    static Set<NetworkPrefix> preferred(String name, int index, Set<IP6Address> applied, List<String> kernelRows)
            throws IOException {
        Set<NetworkPrefix> prefixes = new HashSet<>();
        for (String row : kernelRows) {
            String[] fields = row.strip().split("\\s+");
            if (fields.length != 6) {
                throw new IOException("Invalid kernel IPv6 address observation");
            }
            if (!fields[5].equals(name)) {
                continue;
            }
            try {
                if (Integer.parseUnsignedInt(fields[1], 16) != index) {
                    throw new IOException("IPv6 LAN interface changed while observing preferred addresses");
                }
                int prefix = Integer.parseUnsignedInt(fields[2], 16);
                int scope = Integer.parseUnsignedInt(fields[3], 16);
                int flags = Integer.parseUnsignedInt(fields[4], 16);
                if (scope == 0 && (flags & UNSUITABLE_ADDRESS_FLAGS) == 0
                        && IPAddress.getByAddress(HexFormat.of().parseHex(fields[0])) instanceof IP6Address address
                        && applied.contains(address) && isSharedRouterAddress(address, prefix)) {
                    prefixes.add(new NetworkPrefix(address, (short) prefix));
                }
            } catch (IllegalArgumentException malformed) {
                throw new IOException("Invalid kernel IPv6 address observation", malformed);
            }
        }
        return Set.copyOf(prefixes);
    }
}
