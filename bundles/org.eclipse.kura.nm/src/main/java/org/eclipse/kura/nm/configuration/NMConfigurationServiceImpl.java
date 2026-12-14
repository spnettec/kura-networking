/*******************************************************************************
 * Copyright (c) 2023, 2025 Eurotech and/or its affiliates and others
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
package org.eclipse.kura.nm.configuration;

import java.net.UnknownHostException;
import java.security.KeyStore.PrivateKeyEntry;
import java.security.KeyStore.TrustedCertificateEntry;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.configuration.Password;
import org.eclipse.kura.configuration.SelfConfiguringComponent;
import org.eclipse.kura.crypto.CryptoService;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.dhcp.ManagedDhcpClient.InterfaceConfiguration;
import org.eclipse.kura.linux.net.util.LinuxNetworkUtil;
import org.eclipse.kura.net.NetInterfaceStatus;
import org.eclipse.kura.net.NetInterfaceType;
import org.eclipse.kura.net.NetworkService;
import org.eclipse.kura.net.configuration.NetworkConfigurationServiceCommon;
import org.eclipse.kura.net.dns.DnsServerService;
import org.eclipse.kura.nm.NMDbusConnector;
import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.eclipse.kura.nm.NetworkOwnership;
import org.eclipse.kura.nm.NetworkProperties;
import org.eclipse.kura.nm.configuration.event.NetworkConfigurationChangeEvent;
import org.eclipse.kura.nm.configuration.monitor.DhcpServerMonitor;
import org.eclipse.kura.nm.configuration.monitor.DnsServerMonitor;
import org.eclipse.kura.nm.configuration.writer.DhcpServerConfigWriter;
import org.eclipse.kura.nm.configuration.writer.FirewallNatConfigWriter;
import org.eclipse.kura.security.keystore.KeystoreService;
import org.eclipse.kura.system.SystemService;
import org.freedesktop.dbus.exceptions.DBusException;
import org.freedesktop.dbus.exceptions.DBusExecutionException;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.event.EventAdmin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class NMConfigurationServiceImpl implements SelfConfiguringComponent, org.eclipse.kura.net.transaction.NetworkWriterStateService,
        org.eclipse.kura.net.transaction.NetworkConfigurationMetadataService {

    private static final Logger logger = LoggerFactory.getLogger(NMConfigurationServiceImpl.class);

    private static final String PREFIX = "net.interface.";
    private static final String NET_INTERFACES = "net.interfaces";
    private static final String MODIFIED_INTERFACE_NAMES = "modified.interface.names";
    private static final String MODEM_PORT_REGEX = "^\\d+-\\d+";
    private static final Pattern PPP_INTERFACE = Pattern.compile("ppp\\d+");

    private static final List<NetInterfaceType> SUPPORTED_NAT_INTERFACE_TYPES = Arrays.asList(NetInterfaceType.ETHERNET,
            NetInterfaceType.WIFI, NetInterfaceType.MODEM, NetInterfaceType.VLAN);
    private static final List<NetInterfaceType> SUPPORTED_DHCP_SERVER_INTERFACE_TYPES = Arrays
            .asList(NetInterfaceType.ETHERNET, NetInterfaceType.WIFI, NetInterfaceType.VLAN);

    private NetworkService networkService;
    private final AtomicReference<DnsServerService> dnsServer = new AtomicReference<>();
    private EventAdmin eventAdmin;
    private CommandExecutorService commandExecutorService;
    private CryptoService cryptoService;
    private SystemService systemService;

    private Map<String, KeystoreService> keystoreServices = new HashMap<>();

    private DhcpServerMonitor dhcpServerMonitor;
    private DnsServerMonitor dnsServerMonitor;

    private LinuxNetworkUtil linuxNetworkUtil;
    private NetworkProperties networkProperties;

    private volatile NMDbusConnector nmDbusConnector;
    private final boolean ownsConnector;
    private ScheduledExecutorService modemNatMonitor;
    private NatTopology modemNatTopology;
    private NatInterfaces appliedNatInterfaces;

    // ----------------------------------------------------------------
    //
    // Dependencies
    //
    // ----------------------------------------------------------------
    public void setNetworkService(NetworkService networkService) {
        this.networkService = networkService;
    }

    public void unsetNetworkService(NetworkService networkService) {
        if (this.networkService.equals(networkService)) {
            this.networkService = null;
        }
    }

    public void setEventAdmin(EventAdmin eventAdmin) {
        this.eventAdmin = eventAdmin;
    }

    public void unsetEventAdmin(EventAdmin eventAdmin) {
        if (this.eventAdmin.equals(eventAdmin)) {
            this.eventAdmin = null;
        }
    }

    public void setExecutorService(CommandExecutorService executorService) {
        this.commandExecutorService = executorService;
    }

    public void unsetExecutorService(CommandExecutorService executorService) {
        if (this.commandExecutorService.equals(executorService)) {
            this.commandExecutorService = null;
        }
    }

    public void setCryptoService(CryptoService cryptoService) {
        this.cryptoService = cryptoService;
    }

    public void unsetCryptoService(CryptoService cryptoService) {
        if (this.cryptoService.equals(cryptoService)) {
            this.cryptoService = null;
        }
    }

    public void setKeystoreService(KeystoreService keystoreService, Map<String, Object> properties) {
        this.keystoreServices.put((String) properties.get(ConfigurationService.KURA_SERVICE_PID), keystoreService);
    }

    public void unsetKeystoreService(KeystoreService keystoreService, Map<String, Object> properties) {
        if (this.keystoreServices.containsValue(keystoreService)) {
            this.keystoreServices.remove(properties.get(ConfigurationService.KURA_SERVICE_PID));
        }
    }

    public void setDnsServerService(DnsServerService dnsServer) {
        this.dnsServer.set(dnsServer);
    }

    public void unsetDnsServerService(DnsServerService dnsServer) {
        this.dnsServer.compareAndSet(dnsServer, null);
    }

    public void setSystemService(SystemService systemService) {
        this.systemService = systemService;
    }

    public NMConfigurationServiceImpl() {
        this.ownsConnector = true;
    }

    public NMConfigurationServiceImpl(NMDbusConnector nmDbusConnector) {
        this.ownsConnector = false;
        this.nmDbusConnector = Objects.requireNonNull(nmDbusConnector);
    }

    // ----------------------------------------------------------------
    //
    // Activation APIs
    //
    // ----------------------------------------------------------------
    public synchronized void activate(ComponentContext componentContext, Map<String, Object> properties) {
        logger.info("Activate NetworkConfigurationService...");

        if (this.ownsConnector && this.nmDbusConnector == null) {
            try {
                this.nmDbusConnector = NMDbusConnector.acquire();
            } catch (DBusExecutionException | DBusException e) {
                logger.error("Cannot initialize NMDbusConnector", e);
            }
        }
        try {
            activateNetwork(properties);
        } catch (RuntimeException failure) {
            releaseConnector();
            throw failure;
        }
    }

    private void releaseConnector() {
        if (this.ownsConnector && this.nmDbusConnector != null) {
            this.nmDbusConnector = null;
            NMDbusConnector.release();
        }
    }

    private void activateNetwork(Map<String, Object> properties) {
        this.linuxNetworkUtil = new LinuxNetworkUtil(this.commandExecutorService);
        this.dhcpServerMonitor = new DhcpServerMonitor(this.commandExecutorService);
        this.dnsServerMonitor = new DnsServerMonitor(this.commandExecutorService, this.dnsServer::get,
                this.nmDbusConnector);
        this.dhcpServerMonitor.setOwnedRefresh(this::updateOwnedServices);
        this.dnsServerMonitor.setOwnedRefresh(this::updateOwnedServices);
        this.ownedConfirmed = null;

        if (Objects.nonNull(this.nmDbusConnector)) {
            try {
                this.nmDbusConnector.checkPermissions();
                this.nmDbusConnector.setSystemService(this.systemService);
            } catch (DBusExecutionException e) {
                logger.error("Cannot check NetworkManager permissions due to: ", e);
            }
        } else {
            logger.warn("Detected null NMDbusConnector, some network configuration functionalities will not work.");
        }

        if (properties == null) {
            logger.debug("Received null properties...");
        } else {
            logger.debug("Properties... {}", properties);
            this.networkProperties = new NetworkProperties(discardModifiedNetworkInterfaces(new HashMap<>(properties)));
            update(this.networkProperties.getProperties());
        }

        logger.info("Activate NetworkConfigurationService... Done.");
    }

    public synchronized void deactivate(ComponentContext componentContext) {
        logger.info("Deactivate NetworkConfigurationService...");
        try {
            stopModemNatMonitor();
            if (this.dhcpServerMonitor != null) {
                this.dhcpServerMonitor.stop();
                this.dhcpServerMonitor.clear();
            }
            if (this.dnsServerMonitor != null) {
                this.dnsServerMonitor.stop();
                this.dnsServerMonitor.clear();
            }
        } finally {
            releaseConnector();
        }
        logger.info("Deactivate NetworkConfigurationService... Done.");
    }

    @Override public java.util.List<org.eclipse.kura.net.transaction.NetworkWriterStateService.LegacyFirewallFamily> observeLegacyFirewall() throws KuraException {
        try {
            return org.eclipse.kura.nm.NetworkOwnership.observeLegacyState(()->FirewallOwnership.observeLegacyState(()->java.util.List.of(
                    org.eclipse.kura.linux.net.iptables.LinuxFirewall.observeExistingModel(),
                    org.eclipse.kura.linux.net.iptables.LinuxFirewallIPv6.observeExistingModel())));
        } catch(org.eclipse.kura.nm.NetworkOwnership.Refused | FirewallOwnership.Refused e){
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,e.getMessage(),e);
        }
    }

    @Override public void requireAgentQuiescent() throws KuraException {
        // Do not hold the component monitor while draining backend callbacks.
        try {
            org.eclipse.kura.nm.NetworkOwnership.requireAgentQuiescent();
            FirewallOwnership.requireAgentQuiescent();
        } catch(org.eclipse.kura.nm.NetworkOwnership.Refused | FirewallOwnership.Refused e){
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,e.getMessage(),e);
        }
    }
    public synchronized void update(Map<String, Object> receivedProperties) {
        if(org.eclipse.kura.nm.NetworkOwnership.isAgentOwned()){
            // The Agent owns NetworkManager and firewall writes, and the network PID is an
            // external PID whose Config Admin view is only a mirror. Core still owns the DHCP
            // and DNS server daemons and restores them from the Agent-confirmed configuration,
            // so a taken-over gateway keeps serving its LAN after a real boot (R297, option A).
            updateOwnedServices();
            return;
        }
        try(var lease=org.eclipse.kura.nm.NetworkOwnership.enterLegacy()){updateLegacy(receivedProperties);}
        catch(org.eclipse.kura.nm.NetworkOwnership.Refused e){logger.warn("Network update refused: {}",e.getMessage());}
    }
    private volatile org.eclipse.kura.configuration.ConfigurationRevisionService configurationRevisions;
    private Map<String, Object> ownedConfirmed;

    public void setConfigurationRevisionService(org.eclipse.kura.configuration.ConfigurationRevisionService revisions) {
        this.configurationRevisions = revisions;
    }

    public void unsetConfigurationRevisionService(org.eclipse.kura.configuration.ConfigurationRevisionService revisions) {
        if (this.configurationRevisions == revisions) {
            this.configurationRevisions = null;
        }
    }

    private void ensureOwnedMonitors() {
        if (!this.dhcpServerMonitor.isRunning()) {
            this.dhcpServerMonitor.start();
        }
        if (!this.dnsServerMonitor.isRunning()) {
            this.dnsServerMonitor.start();
        }
    }

    /** The Agent-confirmed network configuration, or null while it is not readable yet. */
    private Map<String, Object> confirmedOwnedProperties() {
        org.eclipse.kura.configuration.ConfigurationRevisionService revisions = this.configurationRevisions;
        if (revisions == null) {
            return null;
        }
        try {
            ComponentConfiguration confirmed = revisions
                    .readExternalConfirmedConfiguration(NetworkConfigurationServiceCommon.PID);
            if (confirmed == null || confirmed.getConfigurationProperties() == null) {
                return null;
            }
            return new HashMap<>(confirmed.getConfigurationProperties());
        } catch (KuraException | RuntimeException e) {
            logger.info("Agent-confirmed network configuration is not readable yet: {}", e.getMessage());
            return null;
        }
    }

    private void updateOwnedServices() {
        if (!org.eclipse.kura.nm.NetworkOwnership.isAgentOwned()) {
            return;
        }
        final Map<String, Object> confirmed = confirmedOwnedProperties();
        if (confirmed == null) {
            // Never stop the LAN services on an unreadable mirror; the periodic monitor ticks retry.
            logger.info("Network owned by the Agent: DHCP/DNS services wait for the confirmed network configuration");
            ensureOwnedMonitors();
            return;
        }
        if (confirmed.equals(this.ownedConfirmed)) {
            return;
        }
        logger.info("Update NetworkConfigurationService (network owned by the Agent; DHCP/DNS services only)...");
        try {
            final Map<String, Object> modifiedProps = migrateModemConfigs(new HashMap<>(confirmed));
            final Set<String> interfaces = NetworkConfigurationServiceCommon
                    .getNetworkInterfaceNamesInConfig(modifiedProps);

            mergeNetworkConfigurationProperties(modifiedProps, this.networkProperties.getProperties());
            this.networkProperties = new NetworkProperties(
                    discardModifiedNetworkInterfaces(new HashMap<>(modifiedProps)));
            decryptAndConvertPasswordProperties(modifiedProps);
            decryptAndConvertCertificatesProperties(modifiedProps, interfaces);

            // The monitors keep running and pick the new configuration up on their own threads:
            // stopping them here would await a tick that is itself waiting for this lock.
            writeDhcpServerConfiguration(interfaces);
            this.dnsServerMonitor.setNetworkProperties(this.networkProperties);
            ensureOwnedMonitors();
            this.dhcpServerMonitor.reconcileSoon();
            this.dnsServerMonitor.refreshSoon();
            this.ownedConfirmed = confirmed;
        } catch (KuraException e) {
            logger.error("Failed to restore the DHCP/DNS server services of the agent-owned network", e);
        }
        logger.info("Update NetworkConfigurationService (services only)... Done.");
    }

    private void updateLegacy(Map<String, Object> receivedProperties) {
        logger.info("Update NetworkConfigurationService...");
        if (receivedProperties == null) {
            logger.debug("Received null properties...");
            return;
        }

        final Map<String, Object> modifiedProps = migrateModemConfigs(receivedProperties);
        final Set<String> interfaces = NetworkConfigurationServiceCommon
                .getNetworkInterfaceNamesInConfig(modifiedProps);
        try {
            for (final String interfaceName : interfaces) {
                Optional<NetInterfaceType> interfaceTypeProperty = NetworkConfigurationServiceCommon
                        .getNetworkTypeFromProperties(interfaceName, modifiedProps);
                if (!interfaceTypeProperty.isPresent()) {
                    interfaceTypeProperty = Optional.of(getNetworkTypeFromSystem(interfaceName));
                    setInterfaceType(modifiedProps, interfaceName, interfaceTypeProperty.get());
                }
                if (NetInterfaceType.MODEM.equals(interfaceTypeProperty.get())) {
                    setModemPppNumber(modifiedProps, interfaceName);
                }
            }

            // A rejected NAT addition/removal must not stop monitors, mutate the
            // cached configuration or invoke NM before ownership is admitted.
            preflightFirewallNatRules(this.networkProperties.getProperties());
            preflightFirewallNatRules(modifiedProps);
            stopModemNatMonitor();

            this.dhcpServerMonitor.stop();
            this.dhcpServerMonitor.clear();

            this.dnsServerMonitor.stop();
            this.dnsServerMonitor.clear();

            mergeNetworkConfigurationProperties(modifiedProps, this.networkProperties.getProperties());

            this.networkProperties = new NetworkProperties(
                    discardModifiedNetworkInterfaces(new HashMap<>(modifiedProps)));

            decryptAndConvertPasswordProperties(modifiedProps);
            decryptAndConvertCertificatesProperties(modifiedProps, interfaces);

            writeNetworkConfigurationSettings(modifiedProps);
            writeFirewallNatRules(natTopology(this.networkProperties));
            writeDhcpServerConfiguration(interfaces);
            this.dnsServerMonitor.setNetworkProperties(this.networkProperties);

            this.dhcpServerMonitor.start();
            this.dnsServerMonitor.start();
            this.eventAdmin.postEvent(new NetworkConfigurationChangeEvent(modifiedProps));
        } catch (KuraException e) {
            logger.error("Failed to apply network configuration", e);
        }
        logger.info("Update NetworkConfigurationService... Done.");
    }

    protected NetInterfaceType getNetworkTypeFromSystem(String interfaceName) throws KuraException {
        // To be done with NM...
        if (isUsbPort(interfaceName)) {
            return this.linuxNetworkUtil.getType(this.networkService.getModemPppInterfaceName(interfaceName));
        } else {
            return this.linuxNetworkUtil.getType(interfaceName);
        }
    }

    private boolean isUsbPort(String interfaceName) {
        return interfaceName.split("\\.")[0].matches(MODEM_PORT_REGEX);
    }

    protected void setModemPppNumber(Map<String, Object> modifiedProps, String interfaceName) {
        Integer pppNum = Integer.valueOf(this.networkService.getModemPppInterfaceName(interfaceName).substring(3));
        modifiedProps.put(String.format(PREFIX + "%s.config.pppNum", interfaceName), pppNum);
    }

    protected void setInterfaceType(Map<String, Object> modifiedProps, String interfaceName, NetInterfaceType type) {
        modifiedProps.put(String.format(PREFIX + "%s.type", interfaceName), type.toString());
    }

    private boolean isEncrypted(String password) {
        try {
            this.cryptoService.decryptAes(password.toCharArray());
            return true;
        } catch (Exception unableToDecryptAes) {
            return false;
        }
    }

    private Password decryptPassword(String password) throws KuraException {
        String decryptedPassword = "";
        if (!password.isEmpty()) {
            if (isEncrypted(password)) {
                decryptedPassword = new String(this.cryptoService.decryptAes(password.toCharArray()));
            } else {
                decryptedPassword = password;
            }
        }
        return new Password(decryptedPassword);
    }

    private void decryptAndConvertPasswordProperties(Map<String, Object> modifiedProps) throws KuraException {
        for (Entry<String, Object> prop : modifiedProps.entrySet()) {
            if (prop.getKey().contains("passphrase") || prop.getKey().contains("password")) {

                Object value = prop.getValue();

                if (value instanceof Password) {
                    modifiedProps.put(prop.getKey(), decryptPassword(((Password) value).toString()));
                } else if (value instanceof String) {
                    modifiedProps.put(prop.getKey(), decryptPassword(value.toString()));
                } else {
                    modifiedProps.put(prop.getKey(), value);
                }
            }
        }
    }

    private void decryptAndConvertCertificatesProperties(Map<String, Object> modifiedProps, Set<String> interfaces) {

        interfaces.forEach(interfaceName -> {
            String key = String.format("net.interface.%s.config.802-1x.keystore.pid", interfaceName);
            if (modifiedProps.containsKey(key)) {

                Object prop = modifiedProps.get(key);

                if (prop instanceof String) {
                    String keystorePid = (String) prop;
                    if (keystorePid != null && !keystorePid.equals("")) {

                        findAndDecodeCertificatesForInterface(interfaceName, modifiedProps,
                                this.keystoreServices.get(keystorePid));
                    }
                }
            }
        });
    }

    private void findAndDecodeCertificatesForInterface(String interfaceName, Map<String, Object> modifiedProps,
            KeystoreService keystoreService) {

        if (keystoreService == null) {
            logger.error("Cannot find keystore service for interface {}", interfaceName);
            return;
        }

        final String clientCertString = String.format("net.interface.%s.config.802-1x.client-cert-name", interfaceName);
        final String caCertString = String.format("net.interface.%s.config.802-1x.ca-cert-name", interfaceName);
        final String privateKeyString = String.format("net.interface.%s.config.802-1x.private-key-name", interfaceName);
        final List<String> keyCertStrings = Arrays.asList(clientCertString, caCertString, privateKeyString);

        for (String key : keyCertStrings) {
            Object value = modifiedProps.get(key);
            if (Objects.isNull(value) || !(value instanceof String) || value.toString().isEmpty()) {
                continue;
            }

            try {
                String valueString = value.toString();
                if (isCertificate(key)) {
                    modifiedProps.put(key, getTrustedCertificateFromKeystore(valueString, keystoreService));
                } else {
                    modifiedProps.put(key, getTrustedPrivateKeyFromKeystore(valueString, keystoreService));
                }
            } catch (KuraException e) {
                logger.error("Unable to decode key/certificate {} from keystore.", key, e);
            }
        }
    }

    private boolean isCertificate(String key) {
        return key.contains("802-1x.client-cert-name") || key.contains("802-1x.ca-cert-name");
    }

    private Certificate getTrustedCertificateFromKeystore(String certificateName, KeystoreService keystoreService)
            throws KuraException {
        if (keystoreService.getEntry(certificateName) instanceof TrustedCertificateEntry) {
            TrustedCertificateEntry cert = (TrustedCertificateEntry) keystoreService.getEntry(certificateName);
            return cert.getTrustedCertificate();
        } else if (keystoreService.getEntry(certificateName) instanceof PrivateKeyEntry) {
            PrivateKeyEntry cert = (PrivateKeyEntry) keystoreService.getEntry(certificateName);
            return cert.getCertificate();
        } else {
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,
                    String.format("Certificate \"%s\" is not of the expected key type or not found.", certificateName));
        }
    }

    private PrivateKey getTrustedPrivateKeyFromKeystore(String privateKeyName, KeystoreService keystoreService)
            throws KuraException {
        if (!(keystoreService.getEntry(privateKeyName) instanceof PrivateKeyEntry)) {
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,
                    String.format("Private key \"%s\" is not of the expected key type or not found.", privateKeyName));
        }

        PrivateKeyEntry key = (PrivateKeyEntry) keystoreService.getEntry(privateKeyName);
        return key.getPrivateKey();
    }

    @Override
    @SuppressWarnings("restriction")
    public synchronized ComponentConfiguration getConfiguration() throws KuraException {

        ComponentConfiguration configuration = NetworkConfigurationServiceCommon.getConfiguration(
                NetworkConfigurationServiceCommon.PID, this.networkProperties.getProperties(), Optional.empty());
        // update() caches received CM properties before converting the separate backend write map.
        ((org.eclipse.kura.core.configuration.ComponentConfigurationImpl) configuration).setLogicalPasswords(false);
        return configuration;

    }
    @Override
    public ComponentConfiguration describeConfirmedConfiguration(Map<String,Object> properties) throws KuraException {
        Map<String,Object> detached=new HashMap<>(properties);
        var configuration=new org.eclipse.kura.core.configuration.ComponentConfigurationImpl(
            NetworkConfigurationServiceCommon.PID,
            NetworkConfigurationServiceCommon.getDefinition(detached,Optional.empty()),detached);
        configuration.setLogicalPasswords(true);
        return configuration;
    }

    private void mergeNetworkConfigurationProperties(final Map<String, Object> source, final Map<String, Object> dest) {
        final Set<String> interfaces = NetworkConfigurationServiceCommon.getNetworkInterfaceNamesInConfig(source);
        interfaces.addAll(NetworkConfigurationServiceCommon.getNetworkInterfaceNamesInConfig(dest));

        dest.putAll(source);
        dest.put(NET_INTERFACES, interfaces.stream().collect(Collectors.joining(",")));
    }

    private void writeNetworkConfigurationSettings(Map<String, Object> networkProperties) {
        if (Objects.isNull(this.nmDbusConnector)) {
            logger.error("Found null NMDbusConnector. Couldn't apply network configuration settings.");
            return;
        }

        try {
            this.nmDbusConnector.asyncApply(networkProperties);
        } catch (DBusExecutionException e) {
            logger.error("Couldn't apply network configuration settings due to: ", e);
        }
    }

    private void preflightFirewallNatRules(Map<String, Object> properties) throws KuraException {
        if (FirewallOwnership.isAgentOwned()) {
            var topology = natTopology(new NetworkProperties(properties));
            // Missing runtime interfaces must not bypass agent-ownership admission.
            FirewallNatConfigWriter.preflightOwnership(topology.wanIds(), topology.lanIds());
        }
    }

    private record NatTopology(List<String> wanIds, List<String> lanIds, Set<String> modems) {
    }

    private record NatInterfaces(List<String> wan, List<String> lan) {
    }

    private static NatTopology natTopology(NetworkProperties properties) {
        List<String> wan = new ArrayList<>();
        List<String> lan = new ArrayList<>();
        Set<String> modems = new HashSet<>();
        for (String id : NetworkConfigurationServiceCommon.getNetworkInterfaceNamesInConfig(properties.getProperties())
                .stream().sorted().toList()) {
            boolean wanInterface = isWanInterface(id, properties);
            boolean lanInterface = isNatValid(id, properties);
            if (wanInterface) {
                wan.add(id);
            }
            if (lanInterface) {
                lan.add(id);
            }
            if ((wanInterface || lanInterface) && NetworkConfigurationServiceCommon
                    .getNetworkTypeFromProperties(id, properties.getProperties()).orElse(NetInterfaceType.UNKNOWN)
                    == NetInterfaceType.MODEM) {
                modems.add(id);
            }
        }
        if (wan.isEmpty() || lan.isEmpty()) {
            modems.clear();
        }
        return new NatTopology(List.copyOf(wan), List.copyOf(lan), Set.copyOf(modems));
    }

    private NatInterfaces observeNatInterfaces(NatTopology topology) throws DBusException {
        if (topology.modems().isEmpty()) {
            return new NatInterfaces(topology.wanIds(), topology.lanIds());
        }
        if (this.nmDbusConnector == null) {
            throw new DBusException("NetworkManager connector unavailable for modem NAT");
        }
        Map<String, String> live = this.nmDbusConnector.getActiveIpv4ModemInterfaces(topology.modems());
        return new NatInterfaces(resolveEndpoints(topology.wanIds(), topology.modems(), live),
                resolveEndpoints(topology.lanIds(), topology.modems(), live));
    }

    private static List<String> resolveEndpoints(List<String> identifiers, Set<String> modems,
            Map<String, String> live) {
        return identifiers.stream().map(id -> modems.contains(id) ? live.get(id) : id).filter(Objects::nonNull)
                .distinct().sorted().toList();
    }

    private void writeFirewallNatRules(NatTopology topology) throws KuraException {
        FirewallNatConfigWriter.preflightOwnership(topology.wanIds(), topology.lanIds());
        NatInterfaces interfaces;
        try {
            interfaces = observeNatInterfaces(topology);
        } catch (DBusException | DBusExecutionException e) {
            throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR, "Cannot observe modem NAT interfaces", e);
        }
        publishNatInterfaces(interfaces);
        if (!topology.modems().isEmpty() && !FirewallOwnership.isAgentOwned()) {
            this.modemNatTopology = topology;
            this.appliedNatInterfaces = interfaces;
            this.modemNatMonitor = Executors.newSingleThreadScheduledExecutor(
                    Thread.ofVirtual().name("kura-modem-nat").factory());
            this.modemNatMonitor.scheduleWithFixedDelay(() -> refreshModemNat(topology), 5, 5, TimeUnit.SECONDS);
        }
    }

    private void publishNatInterfaces(NatInterfaces interfaces) throws KuraException {
        new FirewallNatConfigWriter(this.commandExecutorService, interfaces.wan(), interfaces.lan())
                .writeConfiguration();
    }

    private synchronized void refreshModemNat(NatTopology topology) {
        if (topology == null || this.modemNatTopology != topology) {
            return;
        }
        try (var lease = NetworkOwnership.enterLegacy()) {
            if (FirewallOwnership.isAgentOwned()) {
                stopModemNatMonitor();
                return;
            }
            NatInterfaces observed = observeNatInterfaces(topology);
            if (!observed.equals(this.appliedNatInterfaces)) {
                publishNatInterfaces(observed);
                this.appliedNatInterfaces = observed;
            }
        } catch (DBusException | DBusExecutionException e) {
            // An incomplete observation gives no authority to replace the applied rules.
            logger.debug("Cannot refresh the modem NAT link observation", e);
        } catch (NetworkOwnership.Refused | FirewallOwnership.Refused e) {
            stopModemNatMonitor();
        } catch (KuraException | IllegalStateException e) {
            // A failed legacy firewall write can have taken effect. Never retry it from the monitor.
            stopModemNatMonitor();
            logger.error("Stopped modem NAT updates after an unconfirmed rule change", e);
        }
    }

    private void stopModemNatMonitor() {
        this.modemNatTopology = null;
        this.appliedNatInterfaces = null;
        if (this.modemNatMonitor != null) {
            this.modemNatMonitor.shutdown();
            this.modemNatMonitor = null;
        }
    }

    private static boolean isWanInterface(String interfaceName, NetworkProperties properties) {
        Optional<NetInterfaceStatus> status = getNetInterfaceStatus(interfaceName, properties);

        if (status.isPresent()) {
            return status.get() == NetInterfaceStatus.netIPv4StatusEnabledWAN;
        }
        return false;
    }

    private static boolean isNatValid(String interfaceName, NetworkProperties properties) {
        Optional<NetInterfaceType> type = NetworkConfigurationServiceCommon.getNetworkTypeFromProperties(interfaceName,
                properties.getProperties());
        Optional<Boolean> isNatEnabled = properties.getOpt(Boolean.class,
                "net.interface.%s.config.nat.enabled", interfaceName);
        Optional<NetInterfaceStatus> status = getNetInterfaceStatus(interfaceName, properties);

        if (type.isPresent() && isNatEnabled.isPresent() && status.isPresent()) {
            boolean isSupportedType = SUPPORTED_NAT_INTERFACE_TYPES.contains(type.get());
            boolean isNat = isNatEnabled.get();
            boolean isLan = status.get() == NetInterfaceStatus.netIPv4StatusEnabledLAN;

            return isSupportedType && isNat && isLan;
        }

        return false;
    }

    private void writeDhcpServerConfiguration(Set<String> interfaceNames) {
        if (this.dhcpServerMonitor.usesManagedConfiguration()) {
            List<InterfaceConfiguration> configurations = new ArrayList<>();
            try {
                Set<String> configured = NetworkConfigurationServiceCommon
                        .getNetworkInterfaceNamesInConfig(this.networkProperties.getProperties());
                for (String interfaceName : configured) {
                    if (isDhcpServerValid(interfaceName)) {
                        configurations.add(buildDhcpServerConfigWriter(interfaceName, this.networkProperties)
                                .buildManagedConfiguration());
                    }
                }
                this.dhcpServerMonitor.setManagedConfiguration(configurations);
            } catch (UnknownHostException | KuraException e) {
                logger.error("Failed to prepare the managed DHCP server configuration", e);
            }
            return;
        }
        interfaceNames.forEach(interfaceName -> {
            if (isDhcpServerValid(interfaceName)) {
                DhcpServerConfigWriter dhcpServerConfigWriter = buildDhcpServerConfigWriter(interfaceName,
                        this.networkProperties);
                try {
                    this.dhcpServerMonitor.disable(interfaceName); // Side effect: we rely on the monitor bringing the
                                                                   // server back up so that the configuration change
                                                                   // takes effect
                    dhcpServerConfigWriter.writeConfiguration();
                    this.dhcpServerMonitor.putDhcpServerInterfaceConfiguration(interfaceName, true);

                } catch (UnknownHostException | KuraException e) {
                    logger.error("Failed to write DHCP Server configuration", e);
                    this.dhcpServerMonitor.putDhcpServerInterfaceConfiguration(interfaceName, false);
                }
            } else {
                this.dhcpServerMonitor.putDhcpServerInterfaceConfiguration(interfaceName, false);
            }
        });
    }

    protected DhcpServerConfigWriter buildDhcpServerConfigWriter(final String interfaceName,
            final NetworkProperties properties) {
        return new DhcpServerConfigWriter(interfaceName, properties);
    }

    private boolean isDhcpServerValid(String interfaceName) {

        final NetInterfaceType type = NetworkConfigurationServiceCommon
                .getNetworkTypeFromProperties(interfaceName, this.networkProperties.getProperties())
                .orElse(NetInterfaceType.UNKNOWN);
        final boolean isDhcpServerEnabled = this.networkProperties
                .getOpt(Boolean.class, "net.interface.%s.config.dhcpServer4.enabled", interfaceName).orElse(false);
        final NetInterfaceStatus status = getNetInterfaceStatus(interfaceName)
                .orElse(NetInterfaceStatus.netIPv4StatusUnknown);

        if (!SUPPORTED_DHCP_SERVER_INTERFACE_TYPES.contains(type) || !isDhcpServerEnabled) {
            return false;
        }

        return status != NetInterfaceStatus.netIPv4StatusDisabled && status != NetInterfaceStatus.netIPv4StatusUnmanaged
                && status != NetInterfaceStatus.netIPv4StatusL2Only
                && status != NetInterfaceStatus.netIPv4StatusUnknown;
    }

    private Optional<NetInterfaceStatus> getNetInterfaceStatus(String interfaceName) {
        return getNetInterfaceStatus(interfaceName, this.networkProperties);
    }

    private static Optional<NetInterfaceStatus> getNetInterfaceStatus(String interfaceName, NetworkProperties properties) {
        Optional<String> interfaceStatus = properties.getOpt(String.class,
                "net.interface.%s.config.ip4.status", interfaceName);
        if (interfaceStatus.isPresent()) {
            return Optional.of(NetInterfaceStatus.valueOf(interfaceStatus.get()));
        } else {
            return Optional.empty();
        }
    }

    private Map<String, Object> migrateModemConfigs(final Map<String, Object> properties) {

        Map<String, Object> result = new HashMap<>(properties);
        final Set<String> interfaceNames = NetworkConfigurationServiceCommon
                .getNetworkInterfaceNamesInConfig(properties);
        final Set<String> resultInterfaceNames = new HashSet<>();

        for (final String existingInterfaceName : interfaceNames) {
            if (!PPP_INTERFACE.matcher(existingInterfaceName).matches()) {
                resultInterfaceNames.add(existingInterfaceName);
                continue;
            }

            logger.info("migrating configuration for interface: {}...", existingInterfaceName);
            final String migratedInterfaceName = this.networkService.getModemUsbPort(existingInterfaceName);

            logger.debug("renaming {} to {}", existingInterfaceName, migratedInterfaceName);
            result = replaceModemPropertyKeys(migratedInterfaceName, existingInterfaceName, result);
            resultInterfaceNames.add(migratedInterfaceName);

            logger.info("migrating configuration for interface: {}...done", existingInterfaceName);

        }

        result.put(NET_INTERFACES, resultInterfaceNames.stream().collect(Collectors.joining(",")));
        return result;
    }

    private Map<String, Object> replaceModemPropertyKeys(String migratedInterfaceName, String existingInterfaceName,
            Map<String, Object> properties) {
        Map<String, Object> result = new HashMap<>();
        final String migratedPrefix = PREFIX + migratedInterfaceName + ".";
        final String existingPrefix = PREFIX + existingInterfaceName + ".";

        for (final Entry<String, Object> e : properties.entrySet()) {
            final String key = e.getKey();

            if (key.startsWith(existingPrefix)) {
                final String suffix = key.substring(existingPrefix.length());
                final String migratedPropertyKey = migratedPrefix + suffix;
                final Object existingProperty = properties.get(migratedPropertyKey);

                if (existingProperty == null) {
                    result.put(migratedPropertyKey, e.getValue());
                }
            } else {
                result.put(key, e.getValue());
            }
        }
        return result;
    }

    private static Map<String, Object> discardModifiedNetworkInterfaces(final Map<String, Object> properties) {
        if (!properties.containsKey(MODIFIED_INTERFACE_NAMES)) {
            return properties;
        }

        final Map<String, Object> result = new HashMap<>(properties);
        result.remove(MODIFIED_INTERFACE_NAMES);
        return result;
    }
}
