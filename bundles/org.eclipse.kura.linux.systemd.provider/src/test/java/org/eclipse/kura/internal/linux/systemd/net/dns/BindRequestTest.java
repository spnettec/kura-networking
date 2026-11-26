/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.internal.linux.systemd.net.dns;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;

import org.eclipse.kura.linux.net.dns.DnsResolver;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;
import org.junit.jupiter.api.Test;

class BindRequestTest {

    private final UUID id = UUID.randomUUID();
    private final String scope = "a".repeat(64);

    @Test
    void retainsTheScopedResolverAndBothAddressFamiliesAcrossRestart() throws Exception {
        var router = new DnsResolver(IPAddress.parseHostAddress("fe80::1"), "lan0", 9);
        var ipv4 = new DnsResolver(IPAddress.parseHostAddress("192.0.2.1"));
        var v6net = new NetworkPrefix(IPAddress.parseHostAddress("2001:db8::16"), (short) 64);
        var v4net = new NetworkPrefix(IPAddress.parseHostAddress("198.51.100.82"), (short) 24);
        var model = new DualStackDnsConfiguration(Set.of(router, ipv4), Set.of(v6net, v4net));
        var request = new BindRequest(this.id, this.scope, BindRequest.dualMode(model),
                BindRequest.ipv4Projection(model), model);
        var restored = BindRequest.decode(request.encode());
        assertEquals(request, restored);
        assertEquals("configure:enable-lan-scoped:192.0.2.1,fe800000000000000000000000000001%lan0@9:"
                + "198.51.100.0/24,20010db8000000000000000000000000/64", restored.action());
    }

    @Test
    void remembersDesiredResolversEvenWhenNoLanWasEnabled() throws Exception {
        var model = new DualStackDnsConfiguration(Set.of(DnsResolver.parse("192.0.2.1")), Set.of());
        var request = new BindRequest(this.id, this.scope, BindRequest.dualMode(model),
                BindRequest.ipv4Projection(model), model);
        assertEquals("configure:disable::", request.action());
        assertEquals(request, BindRequest.decode(request.encode()));
    }

    @Test
    void distinguishesPlainServiceOperationsAndIpv4OnlyConfiguration() throws Exception {
        var stop = new BindRequest(this.id, this.scope, "stop", null, null);
        assertEquals(stop, BindRequest.decode(stop.encode()));
        var addr = (IP4Address) IPAddress.parseHostAddress("192.0.2.1");
        var net = new NetworkPair<>((IP4Address) IPAddress.parseHostAddress("192.0.2.0"), (short) 24);
        var config = new DnsServerConfigIP4(Set.of(addr), Set.of(net));
        var keep = new BindRequest(this.id, this.scope, "keep", config, null);
        assertEquals(keep, BindRequest.decode(keep.encode()));
        String invalid = new String(keep.encode(), StandardCharsets.US_ASCII).replace("192.0.2.1", "invalid");
        assertThrows(IOException.class, () -> BindRequest.decode(invalid.getBytes(StandardCharsets.US_ASCII)));
    }
}
