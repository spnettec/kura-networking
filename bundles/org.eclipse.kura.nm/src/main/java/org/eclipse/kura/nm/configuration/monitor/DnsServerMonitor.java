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
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.core.net.AbstractNetInterface;
import org.eclipse.kura.core.net.NetworkConfiguration;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.dns.DnsServerConfigurationApplier;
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
import org.eclipse.kura.nm.NetworkOwnership;
import org.eclipse.kura.nm.NetworkProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class DnsServerMonitor {

    private static final Logger logger = LoggerFactory.getLogger(DnsServerMonitor.class);

    private static final long THREAD_INTERVAL = 60000;
    private static final long THREAD_TERMINATION_TOUT = 60; // in seconds
    private static final Set<String> LOCAL_RESOLVER_STUBS = Set.of("127.0.0.1", "127.0.0.53", "127.0.0.54");
    private Future<?> monitorTask;
    private ScheduledExecutorService executor;

    private final LinuxDns dnsUtil = LinuxDns.getInstance();

    private final DnsServerService dnsServerService;
    private final CommandExecutorService executorService;
    private NetworkProperties networkProperties;

    private final LinuxNetworkUtil linuxNetworkUtil;

    public DnsServerMonitor(DnsServerService dnsServerService, CommandExecutorService executorService) {

        this.dnsServerService = dnsServerService;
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

        this.monitorTask = this.executor.scheduleWithFixedDelay(this::monitorDnsServerStatus, 0, THREAD_INTERVAL,
                TimeUnit.MILLISECONDS);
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

    private void monitorDnsServerStatus() {
        NetworkOwnership.runLegacy(this::monitorDnsServerStatusLegacy);
    }

    private void monitorDnsServerStatusLegacy() {
        if (this.networkProperties == null) {
            return;
        }
        Set<NetworkPair<IP4Address>> allowedNetworks;
        try {
            allowedNetworks = getAllowedNetworks(new NetworkConfiguration(this.networkProperties.getProperties()));
        } catch (IOException | KuraException | RuntimeException e) {
            logger.warn("Could not observe network configuration for the DNS proxy", e);
            return;
        }

        Set<IP4Address> forwarders;
        try {
            forwarders = allowedNetworks.isEmpty() ? Set.of() : getForwarders(this.dnsUtil.readDnsServers());
        } catch (IOException e) {
            logger.warn("Could not observe the effective DNS configuration", e);
            return;
        }
        manageDnsProxies(forwarders, allowedNetworks);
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
                || netInterfaceConfig.getType() == NetInterfaceType.MODEM;
    }

    private boolean isEnabledForLan(NetInterfaceConfig<? extends NetInterfaceAddressConfig> netInterfaceConfig) {
        return ((AbstractNetInterface<?>) netInterfaceConfig).getInterfaceStatus()
                .equals(NetInterfaceStatus.netIPv4StatusEnabledLAN);
    }

    public boolean isDhcpServerAndPassDnsEnabled(NetConfig netConfig) {
        return (netConfig instanceof DhcpServerConfig dhcpServerConfig) && dhcpServerConfig.isEnabled()
                && dhcpServerConfig.isPassDns();
    }

    private Set<IP4Address> getForwarders(Set<IPAddress> dnsServers) {
        List<IPAddress> loopback = dnsServers.stream().filter(IPAddress::isLoopbackAddress).toList();
        if (!loopback.isEmpty()) {
            if (loopback.size() == 1 && loopback.getFirst() instanceof IP4Address stub
                    && LOCAL_RESOLVER_STUBS.contains(stub.getHostAddress())
                    && this.dnsServerService instanceof DnsServerConfigurationApplier applier
                    && applier.supportsLanListener()) {
                // The OS stub selects the upstream by domain and link.
                return Set.of(stub);
            }
            logger.debug("The effective DNS stub cannot be used by the installed IPv4 DNS proxy");
            return Set.of();
        }
        Set<IP4Address> forwarders = new HashSet<>();

        for (IPAddress dnsServer : dnsServers) {
            if (dnsServer instanceof IP4Address ipv4) {
                forwarders.add(ipv4);
            }
        }

        return forwarders;
    }

    private void manageDnsProxies(Set<IP4Address> forwarders, Set<NetworkPair<IP4Address>> allowedNetworks) {

        DnsServerConfig currentDnsServerConfig = this.dnsServerService.getConfig();
        DnsServerConfigIP4 newDnsServerConfig = new DnsServerConfigIP4(forwarders, allowedNetworks);

        if (currentDnsServerConfig == null || !currentDnsServerConfig.equals(newDnsServerConfig)) {
            logger.debug("DNS server config has changed - updating from {} to {}", currentDnsServerConfig,
                    newDnsServerConfig);

            reconfigureDNSProxy(newDnsServerConfig);
        }

    }

    protected String getCurrentIpAddress(String interfaceName) throws KuraException {
        return this.linuxNetworkUtil.getCurrentIpAddress(interfaceName);
    }

    protected boolean pppHasAddress(int pppNo) throws KuraException {
        return this.linuxNetworkUtil.hasAddress("ppp" + pppNo);
    }

    protected void reconfigureDNSProxy(DnsServerConfigIP4 dnsServerConfigIP4) {
        try {
            boolean enabled = !dnsServerConfigIP4.getForwarders().isEmpty()
                    && !dnsServerConfigIP4.getAllowedNetworks().isEmpty();

            if (this.dnsServerService instanceof DnsServerConfigurationApplier applier) {
                applier.applyLanConfiguration(dnsServerConfigIP4, enabled);
                return;
            }
            logger.debug("Disabling DNS proxy");
            this.dnsServerService.stop();

            logger.debug("Writing config");
            this.dnsServerService.setConfig(dnsServerConfigIP4);

            if (enabled) {
                sleep(500);
                logger.debug("Starting DNS proxy");
                this.dnsServerService.start();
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
