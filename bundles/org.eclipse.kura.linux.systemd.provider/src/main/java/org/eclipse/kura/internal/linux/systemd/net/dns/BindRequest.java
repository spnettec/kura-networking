/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.internal.linux.systemd.net.dns;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.eclipse.kura.linux.net.dns.DnsResolver;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;

record BindRequest(UUID id, String scope, String mode, DnsServerConfigIP4 ipv4, DualStackDnsConfiguration dualStack) {

    static DnsServerConfigIP4 ipv4Projection(DualStackDnsConfiguration config) {
        var resolvers = config.forwarders().stream().map(DnsResolver::address).filter(IP4Address.class::isInstance)
                .map(IP4Address.class::cast).collect(Collectors.toUnmodifiableSet());
        var networks = config.allowedNetworks().stream().filter(prefix -> prefix.address() instanceof IP4Address)
                .map(prefix -> new NetworkPair<>((IP4Address) prefix.address(), prefix.length()))
                .collect(Collectors.toUnmodifiableSet());
        return new DnsServerConfigIP4(resolvers, networks);
    }

    static String dualMode(DualStackDnsConfiguration config) {
        if (!config.enabled()) {
            return "disable";
        }
        return config.forwarders().stream().anyMatch(DnsResolver::hasZone) ? "enable-lan-scoped" : "enable-lan-dual";
    }

    String action() {
        if (this.ipv4 == null) {
            return this.mode;
        }
        if (this.dualStack != null && !this.dualStack.enabled()) {
            return "configure:disable::";
        }
        return String.join(":", "configure", this.mode, resolvers(), prefixes());
    }

    byte[] encode() {
        String kind = this.dualStack != null ? "dual" : this.ipv4 != null ? "ipv4" : "service";
        return String.join("\n", "1", this.id.toString(), this.scope, kind, this.mode, resolvers(), prefixes(), "")
                .getBytes(StandardCharsets.US_ASCII);
    }

    private String resolvers() {
        if (this.dualStack != null) {
            return this.dualStack.forwarders().stream().map(BindRequest::wireResolver).sorted()
                    .collect(Collectors.joining(","));
        }
        return this.ipv4 == null ? "" : this.ipv4.getForwarders().stream().map(IP4Address::getHostAddress)
                .sorted().collect(Collectors.joining(","));
    }

    private String prefixes() {
        if (this.dualStack != null) {
            return this.dualStack.allowedNetworks().stream().map(p -> wireAddress(p.address()) + "/" + p.length())
                    .sorted().collect(Collectors.joining(","));
        }
        return this.ipv4 == null ? "" : this.ipv4.getAllowedNetworks().stream().map(NetworkPair::toString).sorted()
                .collect(Collectors.joining(","));
    }

    private static String wireAddress(IPAddress address) {
        return address instanceof IP4Address ? address.getHostAddress() : HexFormat.of().formatHex(address.getAddress());
    }

    private static String wireResolver(DnsResolver resolver) {
        String address = wireAddress(resolver.address());
        return resolver.hasZone() ? address + "%" + resolver.interfaceName() + "@" + resolver.interfaceIndex() : address;
    }

    private static IPAddress parseAddress(String value) throws IOException {
        if (value.matches("[0-9a-f]{32}")) {
            return IPAddress.getByAddress(HexFormat.of().parseHex(value));
        }
        if (!value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) {
            throw new IOException("Invalid stored BIND address");
        }
        return IPAddress.parseHostAddress(value);
    }

    private static DnsResolver parseResolver(String value) throws IOException {
        int zone = value.indexOf('%');
        if (zone < 0) {
            return new DnsResolver(parseAddress(value));
        }
        int index = value.indexOf('@', zone + 1);
        if (index < 0) {
            throw new IOException("Missing stored BIND interface index");
        }
        return new DnsResolver(parseAddress(value.substring(0, zone)), value.substring(zone + 1, index),
                Integer.parseInt(value.substring(index + 1)));
    }

    static BindRequest decode(byte[] raw) throws IOException {
        String[] f = new String(raw, StandardCharsets.US_ASCII).split("\n", -1);
        if (f.length != 8 || !f[0].equals("1") || !f[2].matches("[0-9a-f]{64}") || !f[7].isEmpty()) {
            throw new IOException("Invalid stored BIND request");
        }
        try {
            UUID id = UUID.fromString(f[1]);
            DnsServerConfigIP4 ipv4 = null;
            DualStackDnsConfiguration dual = null;
            if (f[3].equals("service")) {
                if (!Set.of("stop", "restart").contains(f[4])) {
                    throw new IOException("Invalid stored BIND service operation");
                }
            } else {
                Set<DnsResolver> resolvers = new HashSet<>();
                if (!f[5].isEmpty()) {
                    for (String resolver : f[5].split(",")) {
                        resolvers.add(parseResolver(resolver));
                    }
                }
                Set<NetworkPrefix> prefixes = new HashSet<>();
                if (!f[6].isEmpty()) {
                    for (String prefix : f[6].split(",")) {
                        int slash = prefix.indexOf('/');
                        if (slash < 0) {
                            throw new IOException("Missing stored BIND prefix length");
                        }
                        prefixes.add(new NetworkPrefix(parseAddress(prefix.substring(0, slash)),
                                Short.parseShort(prefix.substring(slash + 1))));
                    }
                }
                var config = new DualStackDnsConfiguration(resolvers, prefixes);
                ipv4 = ipv4Projection(config);
                if (f[3].equals("dual") && f[4].equals(dualMode(config))) {
                    dual = config;
                } else if (!f[3].equals("ipv4") || !Set.of("enable", "disable", "keep", "enable-lan").contains(f[4])) {
                    throw new IOException("Invalid stored BIND configuration mode");
                }
            }
            var request = new BindRequest(id, f[2], f[4], ipv4, dual);
            if (!Arrays.equals(raw, request.encode())) {
                throw new IOException("Noncanonical stored BIND request");
            }
            return request;
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid stored BIND model", e);
        }
    }
}
