package org.eclipse.kura.linux.net.iptables;

import java.net.UnknownHostException;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.eclipse.kura.net.*;
import org.eclipse.kura.net.firewall.*;
import org.eclipse.kura.net.firewall.FirewallOpenPortConfigIP.FirewallOpenPortConfigIPBuilder;
import org.eclipse.kura.net.firewall.FirewallPortForwardConfigIP.FirewallPortForwardConfigIPBuilder;

/** Project copied writer inputs with the existing API's property formatter. */
final class LegacyFirewallModel {
    private LegacyFirewallModel() { }
    @FunctionalInterface private interface Address<U extends IPAddress> {U parse(String text) throws UnknownHostException;}
    static Map<String,String> properties(boolean v6,Set<LocalRule> local,Set<PortForwardRule> forward,Set<NATRule> manual) {
        try {
            return v6?properties(true,FirewallOpenPortConfigIP6::builder,FirewallPortForwardConfigIP6::builder,
                    text->(IP6Address)IPAddress.parseHostAddress(text),IP6Address.getDefaultAddress(),local,forward,manual)
                :properties(false,FirewallOpenPortConfigIP4::builder,FirewallPortForwardConfigIP4::builder,
                    text->(IP4Address)IPAddress.parseHostAddress(text),IP4Address.getDefaultAddress(),local,forward,manual);
        } catch(UnknownHostException e){throw new IllegalStateException("CONFLICT: original legacy model address",e);}
    }
    private static <U extends IPAddress,T extends FirewallOpenPortConfigIPBuilder<U,T>,Z extends FirewallPortForwardConfigIPBuilder<U,Z>>
            Map<String,String> properties(boolean v6,Supplier<T> localBuilder,Supplier<Z> forwardBuilder,
                    Address<U> parse,U defaultAddress,Set<LocalRule> local,Set<PortForwardRule> forward,Set<NATRule> manual) throws UnknownHostException {
        var result=new FirewallConfiguration();
        for(var row:local) {
            T builder=localBuilder.get();
            if(row.getPortRange()!=null)builder.withPortRange(row.getPortRange());else builder.withPort(row.getPort());
            builder.withProtocol(NetProtocol.valueOf(row.getProtocol())).withPermittedNetwork(network(row.getPermittedNetworkString(),parse,defaultAddress))
                .withPermittedInterfaceName(row.getPermittedInterfaceName()).withUnpermittedInterfaceName(row.getUnpermittedInterfaceName())
                .withPermittedMac(row.getPermittedMAC()).withSourcePortRange(row.getSourcePortRange());result.addConfig(builder.build());
        }
        for(var row:forward) {
            Z builder=forwardBuilder.get();builder.withInboundIface(row.getInboundIface()).withOutboundIface(row.getOutboundIface())
                .withAddress(parse.parse(row.getAddress())).withProtocol(NetProtocol.valueOf(row.getProtocol()))
                .withInPort(row.getInPort()).withOutPort(row.getOutPort()).withMasquerade(row.isMasquerade())
                .withPermittedNetwork(network(row.getPermittedNetwork()+"/"+row.getPermittedNetworkMask(),parse,defaultAddress))
                .withPermittedMac(row.getPermittedMAC()).withSourcePortRange(row.getSourcePortRange());result.addConfig(builder.build());
        }
        for(var row:manual)result.addConfig(new FirewallNatConfig(row.getSourceInterface(),row.getDestinationInterface(),row.getProtocol(),
                row.getSource(),row.getDestination(),row.isMasquerade(),row.getRuleType()));
        // Automatic NAT has its own explicitly labelled original source list;
        // the stored-property grammar must never silently turn it into static NAT.
        return result.getConfigurationProperties().entrySet().stream().collect(Collectors.toUnmodifiableMap(
                e->v6?e.getKey().replace("firewall.","firewall.ipv6."):e.getKey(),e->(String)e.getValue()));
    }
    private static <U extends IPAddress> NetworkPair<U> network(String text,Address<U> parse,U defaultAddress) throws UnknownHostException {
        if(text==null||text.isEmpty())return new NetworkPair<>(defaultAddress,(short)0);
        String[] parts=text.split("/",-1);if(parts.length!=2)throw new IllegalStateException("CONFLICT: original model prefix");
        return new NetworkPair<>(parse.parse(parts[0]),Short.parseShort(parts[1]));
    }
}
