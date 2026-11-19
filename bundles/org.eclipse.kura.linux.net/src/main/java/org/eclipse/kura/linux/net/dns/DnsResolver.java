/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.linux.net.dns;

import java.io.IOException;
import java.net.NetworkInterface;

import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;

/** A numeric resolver endpoint, with the current Linux zone for link-local IPv6. */
public record DnsResolver(IPAddress address, String interfaceName, int interfaceIndex) {

    public DnsResolver(IPAddress address) {
        this(address, "", 0);
    }

    public DnsResolver {
        if (!interfaceName.isEmpty() || interfaceIndex != 0) {
            if (!(address instanceof IP6Address) || !address.isLinkLocalAddress() || interfaceIndex <= 0
                    || !interfaceName.matches("[A-Za-z_][A-Za-z0-9_.-]{0,14}")) {
                throw new IllegalArgumentException("Invalid link-local resolver zone");
            }
        }
    }

    public boolean hasZone() {
        return this.interfaceIndex > 0;
    }

    public static DnsResolver parse(String text) throws IOException {
        int separator = text.indexOf('%');
        if (separator < 0) {
            return new DnsResolver(IPAddress.parseHostAddress(text));
        }
        if (separator == 0 || separator == text.length() - 1) {
            throw new IOException("Missing resolver name or IPv6 zone");
        }
        IPAddress address = IPAddress.parseHostAddress(text.substring(0, separator));
        String zone = text.substring(separator + 1);
        if (!(address instanceof IP6Address) || !address.isLinkLocalAddress()) {
            throw new IOException("Unexpected zone for a non-link-local resolver");
        }
        NetworkInterface network;
        if (zone.matches("[1-9][0-9]{0,9}")) {
            try {
                network = NetworkInterface.getByIndex(Integer.parseInt(zone));
            } catch (NumberFormatException e) {
                throw new IOException("Invalid resolver interface index", e);
            }
        } else if (zone.matches("[A-Za-z_][A-Za-z0-9_.-]{0,14}")) {
            network = NetworkInterface.getByName(zone);
        } else {
            throw new IOException("Invalid resolver interface name");
        }
        if (network == null || network.getIndex() <= 0) {
            // The selected link can disappear before NetworkManager replaces the file.
            return new DnsResolver(address);
        }
        return new DnsResolver(address, network.getName(), network.getIndex());
    }
}
