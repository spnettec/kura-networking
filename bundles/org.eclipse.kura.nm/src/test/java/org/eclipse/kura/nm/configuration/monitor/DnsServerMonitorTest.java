/*******************************************************************************
 * Copyright (c) 2023, 2026 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 ******************************************************************************/
package org.eclipse.kura.nm.configuration.monitor;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.io.IOException;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.core.testutil.TestUtil;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.dns.DnsResolver;
import org.eclipse.kura.linux.net.dns.DnsServerConfigurationApplier;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.linux.net.dns.LinuxDns;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetConfig;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.dhcp.DhcpServerConfig;
import org.eclipse.kura.net.dns.DnsServerConfigIP4;
import org.eclipse.kura.net.dns.DnsServerService;
import org.eclipse.kura.nm.NMDbusConnector;
import org.eclipse.kura.nm.NetworkProperties;
import org.eclipse.kura.nm.ScheduledTasks;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

@Timeout(10)
public class DnsServerMonitorTest {
    private ScheduledTasks scheduledTasks;
    private MockedStatic<LinuxDns> dnsFactory;
    private LinuxDns dns;

    @BeforeEach
    void schedulerSetup() throws IOException {
        this.scheduledTasks = new ScheduledTasks();
        this.dnsFactory = Mockito.mockStatic(LinuxDns.class);
        this.dns = mock(LinuxDns.class);
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(DnsResolver.parse("192.0.2.10")));
        this.dnsFactory.when(LinuxDns::getInstance).thenReturn(this.dns);
    }

    @AfterEach
    void schedulerCleanup() {
        try {
            if (this.monitor != null) {
                this.monitor.stop();
            }
        } finally {
            this.dnsFactory.close();
            this.scheduledTasks.close();
        }
    }

    private DnsServerMonitor monitor;
    private CommandExecutorService commandExecutorServiceMock;
    private DnsServerService dnsServerServiceMock;
    private DhcpServerConfig dhcpServerConfigMock;

    private NetworkProperties networkProperties;
    private String dnsServer1 = "8.8.8.8";
    private String dnsServer2 = "1.0.0.1";

    @Test
    public void shouldStartDnsServerMonitor() throws KuraException, InterruptedException, UnknownHostException {
        givenNetworkProperties();
        givenDnsServerMonitor();

        whenDnsServerMonitorIsStarted();

        thenDnsServerIsStarted();
    }

    @Test
    public void shouldStopDnsServerMonitor()
            throws KuraException, InterruptedException, UnknownHostException, NoSuchFieldException {
        givenNetworkProperties();
        givenDnsServerMonitor();

        whenDnsServerMonitorIsStopped();

        thenDnsMonitorIsStopped();
    }

    @Test
    public void shouldNotStartDnsServerMonitorWhenDhcpServerIsDisabledEvenIfPassDnsIsEnabled()
            throws KuraException, InterruptedException, UnknownHostException {
        givenNetworkPropertiesWithDhcpServerDisabledAndPassDnsEnabled();
        givenDnsServerMonitor();

        whenDnsServerMonitorIsStarted();

        thenDnsServerIsNotStarted();
        verifyNoInteractions(this.dns);
    }

    @Test
    void failedResolverReadPreservesAppliedConfiguration() throws IOException {
        givenNetworkProperties();
        givenDnsServerMonitor();
        when(this.dns.readResolverEndpoints()).thenThrow(new IOException("Resolver was replaced"));

        whenDnsServerMonitorIsStarted();

        verifyNoInteractions(this.dnsServerServiceMock);
    }

    @Test
    void effectiveResolversSwitchWithdrawAndReturnThroughTypedApplier() throws IOException, KuraException {
        givenNetworkProperties();
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        DnsServerConfigurationApplier applier = (DnsServerConfigurationApplier) service;
        this.monitor = new DnsServerMonitor(service, mock(CommandExecutorService.class));
        this.monitor.setNetworkProperties(this.networkProperties);

        var lan = new NetworkPair<>((IP4Address) IPAddress.parseHostAddress("172.16.1.0"), (short) 24);
        IP4Address first = (IP4Address) IPAddress.parseHostAddress("192.0.2.10");
        IP4Address second = (IP4Address) IPAddress.parseHostAddress("192.0.2.20");
        var initial = new DnsServerConfigIP4(Set.of(first), Set.of(lan));
        var switched = new DnsServerConfigIP4(Set.of(second), Set.of(lan));
        var disabled = new DnsServerConfigIP4(Set.of(), Set.of(lan));

        whenDnsServerMonitorIsStarted();
        verify(applier).applyLanConfiguration(initial, true);
        when(service.getConfig()).thenReturn(initial);
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyLanConfiguration(initial, true);

        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(new DnsResolver(second)));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyLanConfiguration(switched, true);
        when(service.getConfig()).thenReturn(switched);

        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(new DnsResolver(second), DnsResolver.parse("127.0.0.53")));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyLanConfiguration(disabled, false);
        when(service.getConfig()).thenReturn(disabled);

        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(DnsResolver.parse("2001:db8::53")));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyLanConfiguration(disabled, false);

        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(new DnsResolver(second)));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier, Mockito.times(2)).applyLanConfiguration(switched, true);
    }

    @Test
    void pairedLanListenerKeepsSplitDnsOnTheSingleSupportedStub() throws IOException, KuraException {
        givenNetworkProperties();
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        DnsServerConfigurationApplier applier = (DnsServerConfigurationApplier) service;
        when(applier.supportsLanListener()).thenReturn(true);
        this.monitor = new DnsServerMonitor(service, mock(CommandExecutorService.class));
        this.monitor.setNetworkProperties(this.networkProperties);
        var lan = new NetworkPair<>((IP4Address) IPAddress.parseHostAddress("172.16.1.0"), (short) 24);
        IP4Address stub = (IP4Address) IPAddress.parseHostAddress("127.0.0.53");
        IPAddress direct = IPAddress.parseHostAddress("192.0.2.10");
        var active = new DnsServerConfigIP4(Set.of(stub), Set.of(lan));
        var disabled = new DnsServerConfigIP4(Set.of(), Set.of(lan));
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(new DnsResolver(stub), new DnsResolver(direct)));

        whenDnsServerMonitorIsStarted();

        verify(applier).applyLanConfiguration(active, true);
        when(service.getConfig()).thenReturn(active);
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(new DnsResolver(stub), new DnsResolver(direct),
                DnsResolver.parse("::1")));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyLanConfiguration(disabled, false);
    }

    @ParameterizedTest
    @ValueSource(strings = { "WIFI", "VLAN" })
    void dualStackListenerSeparatesExplicitLanFamiliesFromUpstreamTransport(String interfaceType)
            throws IOException, KuraException {
        givenNetworkProperties();
        Map<String, Object> properties = this.networkProperties.getProperties();
        properties.put("net.interface.wlan0.type", interfaceType);
        properties.put("net.interface.wlan0.config.vlan.parent", "eth0");
        properties.put("net.interface.wlan0.config.vlan.id", 227);
        properties.put("net.interface.eth0.config.ip6.dnsProxy.enabled", true);
        properties.put("net.interface.eth0.config.ip6.status", "netIPv6StatusEnabledLAN");
        properties.put("net.interface.eth0.config.ip6.address.method", "netIPv6MethodManual");
        properties.put("net.interface.eth0.config.ip6.address", "fd37::1");
        properties.put("net.interface.eth0.config.ip6.prefix", (short) 64);
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        DnsServerConfigurationApplier applier = (DnsServerConfigurationApplier) service;
        when(applier.supportsDualStackLan()).thenReturn(true);
        this.monitor = new DnsServerMonitor(service, mock(CommandExecutorService.class));
        this.monitor.setNetworkProperties(this.networkProperties);
        DnsResolver resolver = DnsResolver.parse("2001:db8:2::53");
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(resolver));
        var lan4 = new NetworkPrefix(IPAddress.parseHostAddress("172.16.1.1"), (short) 24);
        var lan6 = new NetworkPrefix(IPAddress.parseHostAddress("fd37::"), (short) 64);
        var dual = new DualStackDnsConfiguration(Set.of(resolver), Set.of(lan4, lan6));
        var onlyV4 = new DualStackDnsConfiguration(Set.of(resolver), Set.of(lan4));

        whenDnsServerMonitorIsStarted();
        verify(applier).applyDualStackLanConfiguration(dual);
        when(applier.getDualStackLanConfiguration()).thenReturn(dual);
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyDualStackLanConfiguration(dual);

        properties.put("net.interface.eth0.config.ip6.status", "netIPv6StatusEnabledWAN");
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyDualStackLanConfiguration(onlyV4);
    }

    @Test
    void dualStackListenerLeavesOnLinkPeersButCannotForwardToItself() throws IOException, KuraException {
        givenNetworkProperties(false);
        var properties = this.networkProperties.getProperties();
        properties.put("net.interface.eth0.config.ip6.dnsProxy.enabled", true);
        properties.put("net.interface.eth0.config.ip6.status", "netIPv6StatusEnabledLAN");
        properties.put("net.interface.eth0.config.ip6.address.method", "netIPv6MethodManual");
        properties.put("net.interface.eth0.config.ip6.address", "fd37:0:0:0:8000::1");
        properties.put("net.interface.eth0.config.ip6.prefix", (short) 65);
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        var applier = (DnsServerConfigurationApplier) service;
        when(applier.supportsDualStackLan()).thenReturn(true);
        this.monitor = new DnsServerMonitor(service, mock(CommandExecutorService.class));
        this.monitor.setNetworkProperties(this.networkProperties);
        var own = DnsResolver.parse("fd37:0:0:0:8000::1");
        var peer = DnsResolver.parse("fd37:0:0:0:8000::53");
        var outside = DnsResolver.parse("fd37::53");
        var lan = new NetworkPrefix(own.address(), (short) 65);
        var active = new DualStackDnsConfiguration(Set.of(peer, outside), Set.of(lan));
        var disabled = new DualStackDnsConfiguration(Set.of(), Set.of());
        var nic = mock(NetworkInterface.class);
        var ownAddress = InetAddress.getByAddress(own.address().getAddress());
        var outsideAddress = InetAddress.getByAddress(outside.address().getAddress());
        try (MockedStatic<NetworkInterface> interfaces = Mockito.mockStatic(NetworkInterface.class)) {
            interfaces.when(() -> NetworkInterface.getByInetAddress(ownAddress)).thenReturn(nic);
            interfaces.when(() -> NetworkInterface.getByInetAddress(outsideAddress)).thenReturn(nic);
            when(this.dns.readResolverEndpoints()).thenReturn(Set.of(own, peer, outside));

            whenDnsServerMonitorIsStarted();
            verify(applier).applyDualStackLanConfiguration(active);
            when(applier.getDualStackLanConfiguration()).thenReturn(active);

            when(this.dns.readResolverEndpoints()).thenReturn(Set.of(own));
            this.scheduledTasks.advance(Duration.ofMinutes(1));
            verify(applier).applyDualStackLanConfiguration(disabled);
        }
    }

    @Test
    void startsWithTheVerifiedInstalledModelWithoutPublishingItAgain() throws IOException, KuraException {
        givenNetworkProperties();
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of());
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        var applier = (DnsServerConfigurationApplier) service;
        when(applier.supportsDualStackLan()).thenReturn(true);
        this.monitor = new DnsServerMonitor(mock(CommandExecutorService.class), () -> service);
        this.monitor.setNetworkProperties(this.networkProperties);
        var disabled = new DualStackDnsConfiguration(Set.of(), Set.of());
        when(applier.restoreDualStackLanConfiguration(disabled)).thenReturn(true);

        whenDnsServerMonitorIsStarted();
        verify(applier).restoreDualStackLanConfiguration(disabled);
        verify(applier, never()).applyDualStackLanConfiguration(any());
    }

    @Test
    void aRecreatedZoneReappliesAResolverWithTheSameAddressAndInterfaceName() throws IOException, KuraException {
        givenNetworkProperties();
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        var applier = (DnsServerConfigurationApplier) service;
        when(applier.supportsDualStackLan()).thenReturn(true);
        when(applier.supportsScopedResolvers()).thenReturn(true);
        this.monitor = new DnsServerMonitor(service, mock(CommandExecutorService.class));
        this.monitor.setNetworkProperties(this.networkProperties);
        IPAddress address = IPAddress.parseHostAddress("fe80::53");
        var first = new DnsResolver(address, "wan0", 12);
        var next = new DnsResolver(address, "wan0", 13);
        var lan = new NetworkPrefix(IPAddress.parseHostAddress("172.16.1.0"), (short) 24);
        var established = new DualStackDnsConfiguration(Set.of(first), Set.of(lan));
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(first));

        whenDnsServerMonitorIsStarted();
        verify(applier).applyDualStackLanConfiguration(established);
        when(applier.getDualStackLanConfiguration()).thenReturn(established);
        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(next));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyDualStackLanConfiguration(new DualStackDnsConfiguration(Set.of(next), Set.of(lan)));

        when(this.dns.readResolverEndpoints()).thenReturn(Set.of(new DnsResolver(address)));
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(applier).applyDualStackLanConfiguration(new DualStackDnsConfiguration(Set.of(), Set.of()));
    }

    @Test
    void reconcilesOnlyNewlyObservedDelegationChangesAndPreservesStateOnReadFailure() throws Exception {
        givenNetworkProperties(false);
        var properties = this.networkProperties.getProperties();
        properties.put("net.interface.eth0.config.ip6.status", "netIPv6StatusEnabledLAN");
        properties.put("net.interface.eth0.config.ip6.address.method", "netIPv6MethodShared");
        properties.put("net.interface.eth0.config.ip6.dnsProxy.enabled", true);
        DnsServerService service = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        var applier = (DnsServerConfigurationApplier) service;
        when(applier.supportsDualStackLan()).thenReturn(true);
        NMDbusConnector manager = mock(NMDbusConnector.class);
        this.monitor = new DnsServerMonitor(mock(CommandExecutorService.class), () -> service, manager);
        this.monitor.setNetworkProperties(this.networkProperties);
        var upstream = DnsResolver.parse("192.0.2.10");
        var oldPrefix = new NetworkPrefix(IPAddress.parseHostAddress("fd40:10::1"), (short) 64);
        var newPrefix = new NetworkPrefix(IPAddress.parseHostAddress("fd40:20::1"), (short) 64);
        var original = new DualStackDnsConfiguration(Set.of(upstream), Set.of(oldPrefix));
        var changed = new DualStackDnsConfiguration(Set.of(upstream), Set.of(newPrefix));
        when(manager.getActiveSharedIpv6Networks("eth0")).thenReturn(Set.of(oldPrefix), Set.of(oldPrefix))
                .thenThrow(new IOException("delegation observation raced"))
                .thenReturn(Set.of(newPrefix), Set.of());

        whenDnsServerMonitorIsStarted();
        verify(applier).applyDualStackLanConfiguration(original);
        when(applier.getDualStackLanConfiguration()).thenReturn(original);
        this.scheduledTasks.advance(Duration.ofSeconds(10));
        verify(applier).applyDualStackLanConfiguration(original);

        this.scheduledTasks.advance(Duration.ofSeconds(5));
        verify(applier).applyDualStackLanConfiguration(changed);
        when(applier.getDualStackLanConfiguration()).thenReturn(changed);
        this.scheduledTasks.advance(Duration.ofSeconds(5));
        verify(applier).applyDualStackLanConfiguration(new DualStackDnsConfiguration(Set.of(), Set.of()));
    }

    @Test
    void followsLateProviderButDoesNotReplaceUnresolvedWriter() throws KuraException {
        givenNetworkProperties();
        var reference = new AtomicReference<DnsServerService>();
        DnsServerService first = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        DnsServerService next = mock(DnsServerService.class,
                withSettings().extraInterfaces(DnsServerConfigurationApplier.class));
        var firstWriter = (DnsServerConfigurationApplier) first;
        var nextWriter = (DnsServerConfigurationApplier) next;
        this.monitor = new DnsServerMonitor(mock(CommandExecutorService.class), reference::get);
        this.monitor.setNetworkProperties(this.networkProperties);

        whenDnsServerMonitorIsStarted();
        verifyNoInteractions(this.dns);
        reference.set(first);
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(firstWriter).applyLanConfiguration(any(), eq(true));

        when(firstWriter.hasUnresolvedWrite()).thenReturn(true);
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(firstWriter).confirmPendingDelivery();
        verify(firstWriter).applyLanConfiguration(any(), eq(true));

        reference.set(next);
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verifyNoInteractions(next);

        when(firstWriter.hasUnresolvedWrite()).thenReturn(false);
        this.scheduledTasks.advance(Duration.ofMinutes(1));
        verify(nextWriter).applyLanConfiguration(any(), eq(true));
    }

    @Test
    public void isDhcpServerAndPassDnsEnabledShouldReturnTrueWhenDhcpServerEnabledAndPassDnsEnabled() {
        givenDnsServerMonitorInstance();
        givenDhcpServerConfig(true, true);

        assertTrue(this.monitor.isDhcpServerAndPassDnsEnabled(this.dhcpServerConfigMock));
    }

    @Test
    public void isDhcpServerAndPassDnsEnabledShouldReturnFalseWhenDhcpServerDisabled() {
        givenDnsServerMonitorInstance();
        givenDhcpServerConfig(false, true);

        assertFalse(this.monitor.isDhcpServerAndPassDnsEnabled(this.dhcpServerConfigMock));
    }

    @Test
    public void isDhcpServerAndPassDnsEnabledShouldReturnFalseWhenPassDnsDisabled() {
        givenDnsServerMonitorInstance();
        givenDhcpServerConfig(true, false);

        assertFalse(this.monitor.isDhcpServerAndPassDnsEnabled(this.dhcpServerConfigMock));
    }

    @Test
    public void isDhcpServerAndPassDnsEnabledShouldReturnFalseForNonDhcpServerConfig() {
        givenDnsServerMonitorInstance();

        assertFalse(this.monitor.isDhcpServerAndPassDnsEnabled(mock(NetConfig.class)));
    }

    private void givenDnsServerMonitorInstance() {
        this.monitor = new DnsServerMonitor(mock(DnsServerService.class), mock(CommandExecutorService.class));
    }

    private void givenDnsServerMonitor() throws UnknownHostException {
        this.commandExecutorServiceMock = mock(CommandExecutorService.class);
        this.dnsServerServiceMock = mock(DnsServerService.class);

        Set<IP4Address> dnsServers = new HashSet<>();

        dnsServers.add((IP4Address) IP4Address.parseHostAddress(this.dnsServer1));
        dnsServers.add((IP4Address) IP4Address.parseHostAddress(this.dnsServer2));

        when(this.dnsServerServiceMock.getConfig()).thenReturn(new DnsServerConfigIP4(dnsServers, null));

        this.monitor = new DnsServerMonitor(this.dnsServerServiceMock, this.commandExecutorServiceMock);

        this.monitor.setNetworkProperties(this.networkProperties);
    }

    private void givenNetworkProperties() {
        givenNetworkProperties(true);
    }

    private void givenNetworkPropertiesWithDhcpServerDisabledAndPassDnsEnabled() {
        givenNetworkProperties(false);
    }

    private void givenNetworkProperties(boolean wlan0DhcpServerEnabled) {
        Map<String, Object> properties = new HashMap<String, Object>();

        properties.put("net.interfaces", "wlan0,lo,eth0");
        properties.put("net.interface.eth0.config.dhcpServer4.rangeEnd", "172.16.0.110");
        properties.put("net.interface.wlan0.config.wifi.master.mode", "MASTER");
        properties.put("net.interface.wlan0.config.dhcpServer4.rangeStart", "172.16.1.100");
        properties.put("net.interface.lo.config.ip4.status", "netIPv4StatusUnmanaged");
        properties.put("net.interface.eth0.config.dhcpServer4.prefix", "24");
        properties.put("net.interface.wlan0.config.wifi.master.radioMode", "RADIO_MODE_80211a");
        properties.put("net.interface.wlan0.config.ip4.address", "172.16.1.1");
        properties.put("net.interface.wlan0.config.wifi.mode", "MASTER");
        properties.put("net.interface.wlan0.config.dhcpServer4.prefix", "24");
        properties.put("net.interface.wlan0.config.wifi.master.securityType", "SECURITY_WPA2");
        properties.put("net.interface.eth0.config.dhcpClient4.enabled", true);
        properties.put("net.interface.wlan0.config.wifi.master.channel", "0");
        properties.put("net.interface.wlan0.config.wifi.master.ignoreSSID", false);
        properties.put("net.interface.wlan0.config.dhcpServer4.passDns", true);
        properties.put("net.interface.wlan0.config.wifi.master.ssid", "kura_gateway_test_dns");
        properties.put("net.interface.wlan0.type", "WIFI");
        properties.put("net.interface.wlan0.config.wifi.infra.mode", "INFRA");
        properties.put("net.interface.eth0.config.dhcpServer4.enabled", false);
        properties.put("net.interface.wlan0.config.ip4.dnsServers", "");
        properties.put("net.interface.wlan0.config.winsServers", "");
        properties.put("net.interface.eth0.config.ip4.dnsServers", String.join(",", this.dnsServer1, this.dnsServer2));
        properties.put("net.interface.eth0.config.dhcpServer4.defaultLeaseTime", "7200");
        properties.put("net.interface.wlan0.config.wifi.master.driver", "nl80211");
        properties.put("net.interface.wlan0.config.wifi.infra.ssid", "");
        properties.put("net.interface.wlan0.config.dhcpServer4.defaultLeaseTime", "7200");
        properties.put("net.interface.wlan0.config.dhcpServer4.enabled", wlan0DhcpServerEnabled);
        properties.put("net.interface.lo.type", "LOOPBACK");
        properties.put("net.interface.wlan0.config.dhcpServer4.maxLeaseTime", "7200");
        properties.put("net.interface.wlan0.config.dhcpServer4.rangeEnd", "172.16.1.110");
        properties.put("net.interface.wlan0.config.wifi.infra.passphrase", "wepKeyInfraWlan0");
        properties.put("net.interface.wlan0.config.ip4.prefix", "24");
        properties.put("net.interface.wlan0.config.dhcpClient4.enabled", false);
        properties.put("net.interface.eth0.type", "ETHERNET");
        properties.put("net.interface.eth0.config.dhcpServer4.rangeStart", "172.16.0.100");
        properties.put("net.interface.wlan0.config.nat.enabled", true);
        properties.put("net.interface.wlan0.config.wifi.master.groupCiphers", "CCMP");
        properties.put("net.interface.wlan0.config.wifi.master.passphrase", "testKEYS");
        properties.put("net.interface.wlan0.config.wifi.infra.securityType", "NONE");
        properties.put("net.interface.wlan0.config.ip4.gateway", "");
        properties.put("net.interface.eth0.config.dhcpServer4.maxLeaseTime", "7200");
        properties.put("net.interface.wlan0.config.wifi.master.pairwiseCiphers", "CCMP");
        properties.put("net.interface.wlan0.config.wifi.infra.driver", "nl80211");
        properties.put("net.interface.eth0.config.nat.enabled", false);
        properties.put("net.interface.eth0.config.dhcpServer4.passDns", false);
        properties.put("net.interface.wlan0.config.ip4.status", "netIPv4StatusEnabledLAN");
        properties.put("net.interface.wlan0.config.wifi.infra.broadcast", false);
        properties.put("net.interface.eth0.config.ip4.status", "netIPv4StatusEnabledWAN");

        this.networkProperties = new NetworkProperties(properties);
    }

    private void givenDhcpServerConfig(boolean isEnabled, boolean isPassDns) {
        this.dhcpServerConfigMock = mock(DhcpServerConfig.class);
        when(dhcpServerConfigMock.isEnabled()).thenReturn(isEnabled);
        when(dhcpServerConfigMock.isPassDns()).thenReturn(isPassDns);
    }

    private void whenDnsServerMonitorIsStarted() {
        this.scheduledTasks.capture(this.monitor::start);
        this.scheduledTasks.advance(Duration.ZERO);
    }

    private void whenDnsServerMonitorIsStopped() {
        this.scheduledTasks.capture(this.monitor::start);
        this.monitor.stop();
    }

    private void thenDnsServerIsStarted() throws KuraException, InterruptedException {
        verify(this.dnsServerServiceMock, atLeast(1)).start();
    }

    private void thenDnsServerIsNotStarted() throws KuraException, InterruptedException {
        verify(this.dnsServerServiceMock, never()).start();
    }

    private void thenDnsMonitorIsStopped() throws KuraException, InterruptedException, NoSuchFieldException {

        Future<?> monitorTask = (Future<?>) TestUtil.getFieldValue(this.monitor, "monitorTask");
        ScheduledExecutorService executor = (ScheduledExecutorService) TestUtil.getFieldValue(this.monitor, "executor");

        assertNull(monitorTask);
        assertNull(executor);
    }

}
