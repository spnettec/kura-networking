/*******************************************************************************
 * Copyright (c) 2023 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 *******************************************************************************/
package org.eclipse.kura.nm.configuration.monitor;

import java.io.IOException;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.core.net.AbstractNetInterface;
import org.eclipse.kura.core.net.NetworkConfiguration;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.dns.DnsResolver;
import org.eclipse.kura.linux.net.dns.DnsServerConfigurationApplier;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.linux.net.dns.LinuxDns;
import org.eclipse.kura.linux.net.dns.LinuxDnsServer;
import org.eclipse.kura.linux.net.util.LinuxNetworkUtil;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetConfig;
import org.eclipse.kura.net.NetInterfaceAddressConfig;
import org.eclipse.kura.net.NetInterfaceConfig;
import org.eclipse.kura.net.NetInterfaceStatus;
import org.eclipse.kura.net.NetInterfaceType;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.dhcp.DhcpServerConfig;
import org.eclipse.kura.net.dns.DnsServerConfig;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;
import org.eclipse.kura.net.dns.DnsServerService;
import org.eclipse.kura.net.configuration.NetworkConfigurationServiceCommon;
import org.eclipse.kura.nm.NMDbusConnector;
import org.eclipse.kura.nm.NetworkOwnership;
import org.eclipse.kura.nm.NetworkProperties;
import org.freedesktop.dbus.exceptions.DBusException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class DnsServerMonitor {

    private static final Logger logger = LoggerFactory.getLogger(DnsServerMonitor.class);

    private static final long THREAD_INTERVAL = 60000;
    private static final long DELEGATED_PREFIX_INTERVAL = 5000;
    private static final long THREAD_TERMINATION_TOUT = 60; // in seconds
    private static final Set<String> LOCAL_RESOLVER_STUBS = Set.of("127.0.0.1", "127.0.0.53", "127.0.0.54");
    private Future<?> monitorTask;
    private ScheduledExecutorService executor;

    private final LinuxDns dnsUtil = LinuxDns.getInstance();

    private final Supplier<DnsServerService> dnsServerProvider;
    private final NMDbusConnector networkManager;
    private DnsServerService previousDnsServer;
    private final CommandExecutorService executorService;
    private NetworkProperties networkProperties;

    private final LinuxNetworkUtil linuxNetworkUtil;

    public DnsServerMonitor(DnsServerService dnsServerService, CommandExecutorService executorService) {
        this(executorService, () -> dnsServerService);
    }

    public DnsServerMonitor(CommandExecutorService executorService, Supplier<DnsServerService> dnsServerProvider) {
        this(executorService, dnsServerProvider, null);
    }

    public DnsServerMonitor(CommandExecutorService executorService, Supplier<DnsServerService> dnsServerProvider,
            NMDbusConnector networkManager) {
        this.dnsServerProvider = dnsServerProvider;
        this.networkManager = networkManager;
        this.executorService = executorService;

        this.linuxNetworkUtil = new LinuxNetworkUtil(this.executorService);

    }

    public void setNetworkProperties(NetworkProperties networkProperties) {
        this.networkProperties = networkProperties;
    }

    public void start() {
        this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
            final Thread t = Executors.defaultThreadFactory().newThread(r);
            t.setName("DnsMonitorServiceImpl");
            return t;
        });

        long interval = hasDelegatedDnsLan() ? DELEGATED_PREFIX_INTERVAL : THREAD_INTERVAL;
        this.monitorTask = this.executor.scheduleWithFixedDelay(this::monitorDnsServerStatus, 0, interval,
                TimeUnit.MILLISECONDS);
    }

    private boolean hasDelegatedDnsLan() {
        return this.networkProperties != null && NetworkConfigurationServiceCommon
                .getNetworkInterfaceNamesInConfig(this.networkProperties.getProperties()).stream()
                .anyMatch(name -> isEnabledIpv6DnsLan(name) && ipv6AddressMethod(name).equals("netIPv6MethodShared"));
    }

    public void stop() {
        if (this.monitorTask != null && !this.monitorTask.isDone()) {
            logger.debug("Cancelling DnsServerMonitor task ...");
            this.monitorTask.cancel(false);
            logger.info("DnsServerMonitor task cancelled? = {}", this.monitorTask.isDone());
            this.monitorTask = null;
        }

        if (this.executor != null) {
            logger.debug("Terminating DnsServerMonitor Thread ...");
            this.executor.shutdown();
            try {
                this.executor.awaitTermination(THREAD_TERMINATION_TOUT, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                logger.warn("Interrupted", e);
                Thread.currentThread().interrupt();
            }
            logger.info("DnsServerMonitor Thread terminated? - {}", this.executor.isTerminated());
            this.executor = null;
        }
    }

    public void clear() {
        this.networkProperties = null;
    }

    private Runnable ownedRefresh;
    /** Under Agent ownership the periodic tick first re-reads the confirmed network configuration. */
    public void setOwnedRefresh(Runnable refresh) {this.ownedRefresh = refresh;}
    public boolean isRunning() {return this.executor != null && !this.executor.isShutdown();}
    /** Re-evaluate on the monitor thread without waiting for the next tick. */
    public void refreshSoon() {if (isRunning()) {this.executor.execute(this::monitorDnsServerStatusLegacy);}}

    private void monitorDnsServerStatus() {
        // The DNS server daemon belongs to Core under Agent ownership too (R297, option A).
        if(this.ownedRefresh!=null && NetworkOwnership.isAgentOwned()){this.ownedRefresh.run();}
        monitorDnsServerStatusLegacy();
    }

    private void monitorDnsServerStatusLegacy() {
        DnsServerService dnsServer = this.dnsServerProvider.get();
        if (this.networkProperties == null || dnsServer == null) {
            return;
        }
        if (dnsServer != this.previousDnsServer
                && this.previousDnsServer instanceof DnsServerConfigurationApplier previous
                && previous.hasUnresolvedWrite()) {
            return;
        }
        this.previousDnsServer = dnsServer;

        try {
            if (dnsServer instanceof DnsServerConfigurationApplier applier && applier.hasUnresolvedWrite()) {
                applier.confirmPendingDelivery();
                if (applier.hasUnresolvedWrite()) {
                    return;
                }
            }
            NetworkConfiguration networkConfiguration = new NetworkConfiguration(this.networkProperties.getProperties());
            Set<NetworkPair<IP4Address>> allowedNetworks = getAllowedNetworks(networkConfiguration);
            if (dnsServer instanceof DnsServerConfigurationApplier applier
                    && applier.supportsDualStackLan()) {
                manageDualStackDnsProxy(networkConfiguration, allowedNetworks, applier);
            } else {
                boolean localStubSupported = dnsServer instanceof DnsServerConfigurationApplier applier
                        && applier.supportsLanListener();
                Set<IP4Address> forwarders = allowedNetworks.isEmpty() ? Set.of()
                        : getEffectiveResolvers(localStubSupported).stream().map(DnsResolver::address)
                                .filter(IP4Address.class::isInstance)
                                .map(IP4Address.class::cast).collect(Collectors.toUnmodifiableSet());
                manageDnsProxies(dnsServer, forwarders, allowedNetworks);
            }
        } catch (IOException | KuraException | DBusException | RuntimeException e) {
            logger.warn("Could not reconcile the LAN DNS proxy", e);
        }
    }

    private void manageDualStackDnsProxy(NetworkConfiguration networkConfiguration,
            Set<NetworkPair<IP4Address>> allowedIpv4, DnsServerConfigurationApplier applier)
            throws IOException, KuraException, DBusException {
        Set<NetworkPrefix> networks = new HashSet<>();
        for (NetworkPair<IP4Address> prefix : allowedIpv4) {
            networks.add(new NetworkPrefix(prefix.getIpAddress(), prefix.getPrefix()));
        }
        for (var config : networkConfiguration.getNetInterfaceConfigs()) {
            addIpv6DnsLan(config, networks);
        }
        Set<DnsResolver> forwarders = new HashSet<>();
        if (!networks.isEmpty()) {
            boolean scoped = applier.supportsScopedResolvers();
            for (DnsResolver resolver : getEffectiveResolvers(applier.supportsLanListener())) {
                if (canForward(resolver, scoped) && !isLocalListener(resolver.address(), networks)) {
                    forwarders.add(resolver);
                }
            }
        }
        var desired = new DualStackDnsConfiguration(forwarders, forwarders.isEmpty() ? Set.of() : networks);
        var current = applier.getDualStackLanConfiguration();
        if (!desired.equals(current) && (current != null || !applier.restoreDualStackLanConfiguration(desired))) {
            applier.applyDualStackLanConfiguration(desired);
        }
    }

    private boolean isLocalListener(IPAddress address, Set<NetworkPrefix> networks) throws IOException {
        // LAN-only BIND excludes loopback, including the system's split-DNS stub.
        return !address.isLoopbackAddress() && networks.stream().anyMatch(prefix -> prefix.contains(address))
                && NetworkInterface.getByInetAddress(InetAddress.getByAddress(address.getAddress())) != null;
    }

    private boolean canForward(DnsResolver resolver, boolean scoped) {
        IPAddress address = resolver.address();
        if (address instanceof IP6Address && address.isLinkLocalAddress()) {
            return scoped && resolver.hasZone();
        }
        return !address.isAnyLocalAddress() && !address.isMulticastAddress();
    }

    private boolean isEnabledIpv6DnsLan(String name) {
        return this.networkProperties.getOpt(Boolean.class, "net.interface.%s.config.ip6.dnsProxy.enabled", name)
                .orElse(false)
                && this.networkProperties.getOpt(String.class, "net.interface.%s.config.ip6.status", name)
                        .filter(NetInterfaceStatus.netIPv6StatusEnabledLAN.name()::equals).isPresent();
    }

    private String ipv6AddressMethod(String name) {
        return this.networkProperties.getOpt(String.class, "net.interface.%s.config.ip6.address.method", name)
                .orElse("");
    }

    private void addIpv6DnsLan(NetInterfaceConfig<?> config, Set<NetworkPrefix> networks)
            throws IOException, DBusException {
        String name = config.getName();
        if (!isSupportedInterfaceType(config) || !isEnabledIpv6DnsLan(name)) {
            return;
        }
        String method = ipv6AddressMethod(name);
        if (method.equals("netIPv6MethodShared")) {
            if (this.networkManager == null) {
                throw new IOException("NetworkManager unavailable while observing the shared IPv6 LAN");
            }
            networks.addAll(this.networkManager.getActiveSharedIpv6Networks(name));
            return;
        }
        if (!method.equals("netIPv6MethodManual")) {
            return;
        }
        String address = this.networkProperties.get(String.class, "net.interface.%s.config.ip6.address", name);
        short length = this.networkProperties.get(Short.class, "net.interface.%s.config.ip6.prefix", name);
        if (!(IPAddress.parseHostAddress(address) instanceof IP6Address ipv6)) {
            throw new IOException("Invalid IPv6 DNS listener address for " + name);
        }
        networks.add(new NetworkPrefix(ipv6, length));
    }

    private Set<NetworkPair<IP4Address>> getAllowedNetworks(NetworkConfiguration networkConfiguration) {

        Set<NetworkPair<IP4Address>> allowedNetworks = new HashSet<>();

        if (networkConfiguration.getNetInterfaceConfigs() != null) {
            List<NetInterfaceConfig<? extends NetInterfaceAddressConfig>> netInterfaceConfigs = networkConfiguration
                    .getNetInterfaceConfigs();

            for (NetInterfaceConfig<? extends NetInterfaceAddressConfig> netInterfaceConfig : netInterfaceConfigs) {
                if (isSupportedInterfaceType(netInterfaceConfig) && isEnabledForLan(netInterfaceConfig)) {

                    logger.debug("Getting DNS proxy config for {}", netInterfaceConfig.getName());
                    List<NetConfig> netConfigs = ((AbstractNetInterface<?>) netInterfaceConfig).getNetConfigs();
                    for (NetConfig netConfig : netConfigs) {
                        addToAllowedNetworksIfDhcpServerAndPassDnsEnabled(allowedNetworks, netConfig);
                    }
                }
            }
        }

        return allowedNetworks;

    }

    private void addToAllowedNetworksIfDhcpServerAndPassDnsEnabled(Set<NetworkPair<IP4Address>> allowedNetworks,
            NetConfig netConfig) {
        if (isDhcpServerAndPassDnsEnabled(netConfig)) {

            DhcpServerConfig dhcpServerConfig = (DhcpServerConfig) netConfig;
            IPAddress routerAddress = dhcpServerConfig.getRouterAddress();
            if (routerAddress instanceof IP6Address) {
                logger.debug("Skipping router address: {} IPv6 addresses not supported",
                        routerAddress.getHostAddress());
                return;
            }
            short prefix = dhcpServerConfig.getPrefix();

            logger.debug("Found an allowed network: {}/{}", routerAddress, prefix);
            allowedNetworks.add(LinuxDnsServer.canonicalNetwork(new NetworkPair<>((IP4Address) routerAddress, prefix)));
        }
    }

    private boolean isSupportedInterfaceType(
            NetInterfaceConfig<? extends NetInterfaceAddressConfig> netInterfaceConfig) {
        return netInterfaceConfig.getType() == NetInterfaceType.ETHERNET
                || netInterfaceConfig.getType() == NetInterfaceType.WIFI
                || netInterfaceConfig.getType() == NetInterfaceType.MODEM
                || netInterfaceConfig.getType() == NetInterfaceType.VLAN;
    }

    private boolean isEnabledForLan(NetInterfaceConfig<? extends NetInterfaceAddressConfig> netInterfaceConfig) {
        return ((AbstractNetInterface<?>) netInterfaceConfig).getInterfaceStatus()
                .equals(NetInterfaceStatus.netIPv4StatusEnabledLAN);
    }

    public boolean isDhcpServerAndPassDnsEnabled(NetConfig netConfig) {
        return (netConfig instanceof DhcpServerConfig dhcpServerConfig) && dhcpServerConfig.isEnabled()
                && dhcpServerConfig.isPassDns();
    }

    private Set<DnsResolver> getEffectiveResolvers(boolean localStubSupported) throws IOException {
        Set<DnsResolver> dnsServers = this.dnsUtil.readResolverEndpoints();
        var loopback = dnsServers.stream().filter(resolver -> resolver.address().isLoopbackAddress()).toList();
        if (!loopback.isEmpty()) {
            if (loopback.size() == 1 && loopback.getFirst().address() instanceof IP4Address stub
                    && LOCAL_RESOLVER_STUBS.contains(stub.getHostAddress())
                    && localStubSupported) {
                // The OS stub selects the upstream by domain and link.
                return Set.of(loopback.getFirst());
            }
            logger.debug("The effective DNS stub cannot be used by the installed DNS proxy");
            return Set.of();
        }
        return dnsServers;
    }

    private void manageDnsProxies(DnsServerService dnsServer, Set<IP4Address> forwarders,
            Set<NetworkPair<IP4Address>> allowedNetworks) {

        DnsServerConfig currentDnsServerConfig = dnsServer.getConfig();
        DnsServerConfigIP4 newDnsServerConfig = new DnsServerConfigIP4(forwarders, allowedNetworks);

        if (currentDnsServerConfig == null || !currentDnsServerConfig.equals(newDnsServerConfig)) {
            logger.debug("DNS server config has changed - updating from {} to {}", currentDnsServerConfig,
                    newDnsServerConfig);

            reconfigureDNSProxy(dnsServer, newDnsServerConfig);
        }

    }

    protected String getCurrentIpAddress(String interfaceName) throws KuraException {
        return this.linuxNetworkUtil.getCurrentIpAddress(interfaceName);
    }

    protected boolean pppHasAddress(int pppNo) throws KuraException {
        return this.linuxNetworkUtil.hasAddress("ppp" + pppNo);
    }

    private void reconfigureDNSProxy(DnsServerService dnsServer, DnsServerConfigIP4 dnsServerConfigIP4) {
        try {
            boolean enabled = !dnsServerConfigIP4.getForwarders().isEmpty()
                    && !dnsServerConfigIP4.getAllowedNetworks().isEmpty();

            if (dnsServer instanceof DnsServerConfigurationApplier applier) {
                applier.applyLanConfiguration(dnsServerConfigIP4, enabled);
                return;
            }
            logger.debug("Disabling DNS proxy");
            dnsServer.stop();

            logger.debug("Writing config");
            dnsServer.setConfig(dnsServerConfigIP4);

            if (enabled) {
                sleep(500);
                logger.debug("Starting DNS proxy");
                dnsServer.start();
            } else {
                logger.debug("DNS proxy not enabled");
            }
        } catch (KuraException e) {
            logger.warn(e.getMessage(), e);
        }
    }

    /**
     * Sleep at least <code>millis</code> ms, even if sleep is interrupted
     */
    private static void sleep(int millis) {
        long start = System.currentTimeMillis();
        long now = start;
        long end = start + millis;

        while (now < end) {
            try {
                Thread.sleep(end - now);
            } catch (InterruptedException e) {
                logger.debug("sleep interrupted: ", e);
                Thread.currentThread().interrupt();
            }

            now = System.currentTimeMillis();
        }
    }

}
