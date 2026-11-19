/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.nm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.junit.jupiter.api.Test;

class DelegatedIpv6NetworksTest {

    @Test
    void intersectsAppliedAddressesWithPreferredAddressesOfTheSelectedInterface() throws IOException {
        var preferred = address("2001:db8:20::1");
        var deprecated = address("2001:db8:21::1");
        var tentative = address("2001:db8:22::1");
        var temporary = address("2001:db8:23::1");
        var alias = address("fd00::1");
        var other = address("2001:db8:24::2");
        var applied = Set.of(preferred, deprecated, tentative, temporary, other);
        List<String> snapshot = List.of(row(preferred, "00", "0e", "lan1"), row(deprecated, "20", "0e", "lan1"),
                row(tentative, "40", "0e", "lan1"), row(temporary, "01", "0e", "lan1"),
                row(alias, "00", "0e", "lan1"), row(other, "00", "0e", "lan1"),
                row(preferred, "00", "0f", "lan2"));

        assertEquals(Set.of(new NetworkPrefix(preferred, (short) 64)),
                DelegatedIpv6Networks.preferred("lan1", 14, applied, snapshot));
    }

    @Test
    void rejectsAReplacedInterfaceDuringTheObservation() throws IOException {
        var address = address("fdac::1");
        assertThrows(IOException.class, () -> DelegatedIpv6Networks.preferred("lan1", 14, Set.of(address),
                List.of(row(address, "00", "0f", "lan1"))));
    }

    private static IP6Address address(String value) throws IOException {
        return (IP6Address) IPAddress.parseHostAddress(value);
    }

    private static String row(IP6Address ip, String flags, String index, String name) {
        return HexFormat.of().formatHex(ip.getAddress()) + " " + index + " 40 00 " + flags + " " + name;
    }
}
