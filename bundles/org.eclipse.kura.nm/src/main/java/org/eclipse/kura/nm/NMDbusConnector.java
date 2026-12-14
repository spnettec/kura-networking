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
 *  Areti
 *******************************************************************************/
package org.eclipse.kura.nm;

import java.util.ArrayList;
import java.util.Arrays;
import java.io.IOException;
import java.net.NetworkInterface;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeoutException;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.linux.net.dns.DualStackDnsConfiguration.NetworkPrefix;
import org.eclipse.kura.linux.net.util.IwCapabilityTool;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.status.NetworkInterfaceStatus;
import org.eclipse.kura.net.wifi.WifiChannel;
import org.eclipse.kura.net.wifi.WifiMode;
import org.eclipse.kura.net.wifi.WifiSecurity;
import org.eclipse.kura.nm.configuration.NMSettingsConverter;
import org.eclipse.kura.nm.enums.MMModemLocationSource;
import org.eclipse.kura.nm.enums.MMModemState;
import org.eclipse.kura.nm.enums.NMDeviceState;
import org.eclipse.kura.nm.enums.NMDeviceType;
import org.eclipse.kura.nm.signal.handlers.DeviceCreationLock;
import org.eclipse.kura.nm.signal.handlers.DeviceStateLock;
import org.eclipse.kura.nm.signal.handlers.NMConfigurationEnforcementHandler;
import org.eclipse.kura.nm.signal.handlers.NMDeviceAddedHandler;
import org.eclipse.kura.nm.status.AccessPointsProperties;
import org.eclipse.kura.nm.status.DevicePropertiesWrapper;
import org.eclipse.kura.nm.status.NMStatusConverter;
import org.eclipse.kura.nm.status.SimProperties;
import org.eclipse.kura.nm.status.SupportedChannelsProperties;
import org.eclipse.kura.system.SystemService;
import org.freedesktop.NetworkManager;
import org.freedesktop.dbus.DBusPath;
import org.freedesktop.dbus.connections.impl.DBusConnection;
import org.freedesktop.dbus.connections.impl.DBusConnectionBuilder;
import org.freedesktop.dbus.exceptions.DBusException;
import org.freedesktop.dbus.exceptions.DBusExecutionException;
import org.freedesktop.dbus.interfaces.Properties;
import org.freedesktop.dbus.types.UInt32;
import org.freedesktop.dbus.types.Variant;
import org.freedesktop.modemmanager1.Modem;
import org.freedesktop.modemmanager1.modem.Location;
import org.freedesktop.networkmanager.Device;
import org.freedesktop.networkmanager.Settings;
import org.freedesktop.networkmanager.device.Vlan;
import org.freedesktop.networkmanager.device.Wired;
import org.freedesktop.networkmanager.device.Wireless;
import org.freedesktop.networkmanager.settings.Connection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class NMDbusConnector {

    private static final Logger logger = LoggerFactory.getLogger(NMDbusConnector.class);

    private static final String NM_BUS_NAME = "org.freedesktop.NetworkManager";
    private static final String NM_BUS_PATH = "/org/freedesktop/NetworkManager";
    private static final String NM_DEVICE_BUS_NAME = "org.freedesktop.NetworkManager.Device";
    private static final String NM_DEVICE_WIRELESS_BUS_NAME = "org.freedesktop.NetworkManager.Device.Wireless";
    private static final String NM_DEVICE_VLAN_BUS_NAME = "org.freedesktop.NetworkManager.Device.Vlan";
    private static final String NM_SETTINGS_BUS_PATH = "/org/freedesktop/NetworkManager/Settings";

    private static final String NM_DEVICE_PROPERTY_INTERFACE = "Interface";
    private static final String NM_DEVICE_PROPERTY_IP4CONFIG = "Ip4Config";
    private static final String NM_DEVICE_PROPERTY_IP6CONFIG = "Ip6Config";
    private static final String NM_IP6_CONFIG_BUS_NAME = "org.freedesktop.NetworkManager.IP6Config";
    private static final Path KERNEL_IPV6_ADDRESSES = Path.of("/proc/net/if_inet6");

    private static final List<NMDeviceType> CONFIGURATION_SUPPORTED_DEVICE_TYPES = Arrays.asList(
            NMDeviceType.NM_DEVICE_TYPE_VETH, NMDeviceType.NM_DEVICE_TYPE_ETHERNET, NMDeviceType.NM_DEVICE_TYPE_WIFI,
            NMDeviceType.NM_DEVICE_TYPE_MODEM, NMDeviceType.NM_DEVICE_TYPE_VLAN);
    private static final List<NMDeviceType> CONFIGURATION_SUPPORTED_VIRTUAL_DEVICE_TYPES = Arrays
            .asList(NMDeviceType.NM_DEVICE_TYPE_VLAN);
    private static final List<KuraIpStatus> CONFIGURATION_SUPPORTED_STATUSES = Arrays.asList(KuraIpStatus.DISABLED,
            KuraIpStatus.ENABLEDLAN, KuraIpStatus.ENABLEDWAN, KuraIpStatus.UNMANAGED, KuraIpStatus.L2ONLY);

    private static final List<NMDeviceType> STATUS_SUPPORTED_DEVICE_TYPES = Arrays.asList(
            NMDeviceType.NM_DEVICE_TYPE_VETH, NMDeviceType.NM_DEVICE_TYPE_MODEM, NMDeviceType.NM_DEVICE_TYPE_ETHERNET,
            NMDeviceType.NM_DEVICE_TYPE_WIFI, NMDeviceType.NM_DEVICE_TYPE_LOOPBACK, NMDeviceType.NM_DEVICE_TYPE_VLAN);

    private static final long MAX_SCAN_TIME_SECONDS = 30L;

    private static NMDbusConnector instance;
    private static int references;
    private final DBusConnection dbusConnection;
    private final NetworkManagerDbusWrapper networkManager;
    private final ModemManagerDbusWrapper modemManager;
    private final ModemResetClient modemControl;
    private final NetworkManagerWirelessScan wirelessScan;
    private Optional<SystemService> optionalSystemService = Optional.empty();

    private Map<String, Object> cachedConfiguration = null;

    private NMConfigurationEnforcementHandler configurationEnforcementHandler = null;
    private NMDeviceAddedHandler deviceAddedHandler = null;

    private ModemTaskManager modemTaskManager;
    private int timeout = 30;
    private final ExecutorService executorService = Executors.newSingleThreadExecutor(Thread.ofVirtual().factory());
    private CompletableFuture<Void> configurationTask;

    NMDbusConnector(DBusConnection dbusConnection, ModemResetClient modemControl) throws DBusException {
        this.dbusConnection = Objects.requireNonNull(dbusConnection);
        this.networkManager = new NetworkManagerDbusWrapper(this.dbusConnection);
        this.modemManager = new ModemManagerDbusWrapper(this.dbusConnection);
        this.modemControl = modemControl;
        this.wirelessScan = new NetworkManagerWirelessScan(this.dbusConnection);
        this.modemTaskManager = new ModemTaskManager(this, this.dbusConnection);
    }

    public static synchronized NMDbusConnector acquire() throws DBusException {
        if (instance == null) {
            return acquire(DBusConnectionBuilder.forSystemBus().receivingThreadConfig().withSignalThreadCount(4)
                    .withMethodCallThreadCount(4).withMethodReturnThreadCount(4).connectionConfig().withShared(false)
                    .build());
        }
        references++;
        return instance;
    }

    public static synchronized NMDbusConnector acquire(DBusConnection connection) throws DBusException {
        if (instance == null) {
            try {
                instance = new NMDbusConnector(connection, new ModemResetClient());
            } catch (DBusException | RuntimeException failure) {
                connection.disconnect();
                throw failure;
            }
        }
        references++;
        return instance;
    }

    public static synchronized void release() {
        if (instance == null || --references > 0) {
            return;
        }
        try {
            instance.close();
        } finally {
            instance = null;
            references = 0;
        }
    }

    private void close() {
        this.executorService.shutdownNow();
        synchronized (this) {
            try {
                try {
                    configurationEnforcementDisable();
                } catch (DBusException | DBusExecutionException failure) {
                    logger.warn("Cannot remove NetworkManager signal handlers", failure);
                }
                this.modemTaskManager.modemTaskHandlerDisable();
            } finally {
                this.dbusConnection.disconnect();
            }
        }
    }

    public DBusConnection getDbusConnection() {
        return this.dbusConnection;
    }

    public void setSystemService(SystemService systemService) {
        this.optionalSystemService = Optional.of(systemService);
        this.timeout = systemService.getNetworkConfigurationTimeout();
    }

    protected boolean modemTaskHandlerIsPresent(String deviceId) {
        return this.modemTaskManager.isModemTaskHandlerPresent(deviceId);
    }

    public void checkPermissions() {
        Map<String, String> getPermissions = this.networkManager.getPermissions();
        if (logger.isDebugEnabled()) {
            for (Entry<String, String> entry : getPermissions.entrySet()) {
                logger.debug("Permission for {}: {}", entry.getKey(), entry.getValue());
            }
        }
    }

    public void checkVersion() {
        SemanticVersion nmVersion = this.networkManager.getVersion();
        logger.debug("NM Version: {}", nmVersion);
    }

    public List<String> getInterfaceIds() throws DBusException {
        List<Device> availableDevices = this.networkManager.getAllDevices();

        List<String> supportedDeviceNames = new ArrayList<>();
        for (Device device : availableDevices) {
            NMDeviceType deviceType = this.networkManager.getDeviceType(device.getObjectPath());
            if (STATUS_SUPPORTED_DEVICE_TYPES.contains(deviceType)) {
                supportedDeviceNames.add(getInterfaceIdByDBusPath(device.getObjectPath()));
            }

        }

        return supportedDeviceNames;
    }

    public String getInterfaceName(String interfaceId) throws DBusException {
        Optional<Device> device = getNetworkManagerDeviceByInterfaceId(interfaceId);
        if (device.isPresent()) {
            NMDeviceType deviceType = this.networkManager.getDeviceType(device.get().getObjectPath());
            if (!NMDeviceType.NM_DEVICE_TYPE_MODEM.equals(deviceType)) {
                return interfaceId;
            } else {
                Properties deviceProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME,
                        device.get().getObjectPath(), Properties.class);
                try {
                    String ipInterface = deviceProperties.Get(NM_DEVICE_BUS_NAME, "IpInterface");
                    if (Objects.nonNull(ipInterface) && !ipInterface.isEmpty()) {
                        return ipInterface;
                    } else {
                        return "";
                    }
                } catch (DBusExecutionException e) {
                    logger.debug("Cannot retrieve IpInterface for {} interface Id", interfaceId, e);
                    return "";
                }
            }
        }
        return "";
    }

    /**
     * Resolve configured modem IDs to their observed IPv4 data interfaces.
     * An absent modem or a connection without IPv4 contributes no NAT endpoint.
     */
    public Map<String, String> getActiveIpv4ModemInterfaces(Set<String> identifiers) throws DBusException {
        String nmOwner = this.dbusConnection.getDBusOwnerName(NM_BUS_NAME);
        Map<String, String> interfaces = new HashMap<>();
        for (Device device : this.networkManager.getAllDevices()) {
            String path = device.getObjectPath();
            Properties properties = this.dbusConnection.getRemoteObject(nmOwner, path, Properties.class);
            Map<String, Variant<?>> snapshot = properties.GetAll(NM_DEVICE_BUS_NAME);
            if (NMDeviceType.fromUInt32(requiredProperty(snapshot, "DeviceType", UInt32.class))
                    != NMDeviceType.NM_DEVICE_TYPE_MODEM
                    || NMDeviceState.fromUInt32(requiredProperty(snapshot, "State", UInt32.class))
                            != NMDeviceState.NM_DEVICE_STATE_ACTIVATED) {
                continue;
            }
            DBusPath ipv4 = requiredProperty(snapshot, "Ip4Config", DBusPath.class);
            DBusPath active = requiredProperty(snapshot, "ActiveConnection", DBusPath.class);
            if ("/".equals(ipv4.getPath()) || "/".equals(active.getPath())) {
                continue;
            }

            String modem = requiredProperty(snapshot, "Udi", String.class);
            if (!modem.matches("/org/freedesktop/ModemManager1/Modem/[0-9]+")) {
                throw new DBusException("Activated NetworkManager modem lacks a valid ModemManager object");
            }
            String modemOwner = this.dbusConnection.getDBusOwnerName("org.freedesktop.ModemManager1");
            String id;
            try {
                id = this.modemManager.getHardwareSysfsPath(Optional.of(modem));
            } catch (IllegalStateException unavailable) {
                throw new DBusException("Could not identify the active modem " + modem);
            }
            if (!modemOwner.equals(this.dbusConnection.getDBusOwnerName("org.freedesktop.ModemManager1"))) {
                throw new DBusException("ModemManager changed while observing NAT interfaces");
            }
            if (!identifiers.contains(id)) {
                continue;
            }

            if (!ipv4.getPath().matches("/org/freedesktop/NetworkManager/IP4Config/[0-9]+")) {
                throw new DBusException("Invalid NetworkManager IPv4 configuration for " + id);
            }
            Properties ipProperties = this.dbusConnection.getRemoteObject(nmOwner, ipv4.getPath(), Properties.class);
            Object addressData = ipProperties.Get("org.freedesktop.NetworkManager.IP4Config", "AddressData");
            if (!(addressData instanceof List<?> addresses)) {
                throw new DBusException("Could not read IPv4 addresses for " + id);
            }
            String name = requiredProperty(snapshot, "IpInterface", String.class);
            if (addresses.isEmpty() || name.isEmpty()) {
                continue;
            }
            if (!name.matches("[A-Za-z0-9_.:-]{1,15}")) {
                throw new DBusException("Unsupported NetworkManager data interface for " + id);
            }
            var current = properties.GetAll(NM_DEVICE_BUS_NAME);
            for (String field : List.of("DeviceType", "State", "Udi", "IpInterface", "Ip4Config", "ActiveConnection")) {
                if (!Objects.equals(snapshot.get(field), current.get(field))) {
                    throw new DBusException("NetworkManager data link changed while observing " + id);
                }
            }
            if (interfaces.containsValue(name) || interfaces.putIfAbsent(id, name) != null) {
                throw new DBusException("Ambiguous NetworkManager modem association for " + id);
            }
        }
        if (!nmOwner.equals(this.dbusConnection.getDBusOwnerName(NM_BUS_NAME))) {
            throw new DBusException("NetworkManager changed while observing NAT interfaces");
        }
        return Map.copyOf(interfaces);
    }

    private static <T> T requiredProperty(Map<String, Variant<?>> properties, String key, Class<T> type)
            throws DBusException {
        Variant<?> value = properties.get(key);
        if (value == null || !type.isInstance(value.getValue())) {
            throw new DBusException("Missing or invalid NetworkManager property " + key);
        }
        return type.cast(value.getValue());
    }

    public Set<NetworkPrefix> getActiveSharedIpv6Networks(String name) throws DBusException, IOException {
        String owner = this.dbusConnection.getDBusOwnerName(NM_BUS_NAME);
        NetworkManager manager = this.dbusConnection.getRemoteObject(owner, NM_BUS_PATH, NetworkManager.class);
        for (DBusPath devicePath : manager.GetAllDevices()) {
            Properties deviceProperties = this.dbusConnection.getRemoteObject(owner, devicePath.getPath(),
                    Properties.class);
            Map<String, Variant<?>> initial = deviceProperties.GetAll(NM_DEVICE_BUS_NAME);
            if (!name.equals(requiredProperty(initial, "Interface", String.class))) {
                continue;
            }
            Set<NetworkPrefix> result = readSharedNetworks(owner, devicePath, deviceProperties, initial, name);
            if (!owner.equals(this.dbusConnection.getDBusOwnerName(NM_BUS_NAME))) {
                throw new DBusException("NetworkManager changed while observing delegated IPv6 networks");
            }
            return result;
        }
        if (!owner.equals(this.dbusConnection.getDBusOwnerName(NM_BUS_NAME))) {
            throw new DBusException("NetworkManager changed while observing delegated IPv6 networks");
        }
        return Set.of();
    }

    private Set<NetworkPrefix> readSharedNetworks(String owner, DBusPath path, Properties properties,
            Map<String, Variant<?>> initial, String name) throws DBusException, IOException {
        if (NMDeviceState.fromUInt32(requiredProperty(initial, "State", UInt32.class))
                != NMDeviceState.NM_DEVICE_STATE_ACTIVATED) {
            return Set.of();
        }
        DBusPath config = requiredProperty(initial, "Ip6Config", DBusPath.class);
        if ("/".equals(config.getPath())) {
            return Set.of();
        }
        if (!name.equals(requiredProperty(initial, "IpInterface", String.class))
                || !config.getPath().matches("/org/freedesktop/NetworkManager/IP6Config/[0-9]+")) {
            throw new DBusException("Invalid active IPv6 LAN association");
        }
        Device device = this.dbusConnection.getRemoteObject(owner, path.getPath(), Device.class);
        var applied = device.GetAppliedConnection(new UInt32(0));
        var ipv6 = applied.getConnection().getOrDefault("ipv6", Map.of());
        var connection = applied.getConnection().getOrDefault("connection", Map.of());
        if (!"shared".equals(requiredProperty(ipv6, "method", String.class))
                || !("kura-" + name + "-connection").equals(requiredProperty(connection, "id", String.class))) {
            return Set.of();
        }

        Properties ipv6Properties = this.dbusConnection.getRemoteObject(owner, config.getPath(), Properties.class);
        Set<IP6Address> addresses = readSharedAddresses(ipv6Properties);
        NetworkInterface nic = NetworkInterface.getByName(name);
        if (nic == null) {
            throw new IOException("Active IPv6 LAN disappeared while observing delegated prefixes");
        }
        Set<NetworkPrefix> result = DelegatedIpv6Networks.preferred(name, nic.getIndex(), addresses,
                Files.readAllLines(KERNEL_IPV6_ADDRESSES));
        NetworkInterface currentNic = NetworkInterface.getByName(name);
        var current = properties.GetAll(NM_DEVICE_BUS_NAME);
        for (String field : List.of("Interface", "IpInterface", "State", "Ip6Config", "ActiveConnection")) {
            if (!Objects.equals(initial.get(field), current.get(field))) {
                throw new DBusException("IPv6 LAN changed while observing delegated prefixes");
            }
        }
        if (currentNic == null || currentNic.getIndex() != nic.getIndex()
                || !Objects.equals(applied.getVersionId(), device.GetAppliedConnection(new UInt32(0)).getVersionId())
                || !addresses.equals(readSharedAddresses(ipv6Properties))) {
            throw new DBusException("IPv6 LAN changed while observing delegated prefixes");
        }
        return result;
    }

    private static Set<IP6Address> readSharedAddresses(Properties ip6Properties) throws DBusException, IOException {
        Object raw = ip6Properties.Get(NM_IP6_CONFIG_BUS_NAME, "AddressData");
        if (!(raw instanceof List<?> addressData)) {
            throw new DBusException("Could not observe NetworkManager's IPv6 addresses");
        }
        Set<IP6Address> addresses = new HashSet<>();
        for (Object value : addressData) {
            if (!(value instanceof Map<?, ?> address)
                    || !(address.get("address") instanceof Variant<?> text) || !(text.getValue() instanceof String host)
                    || !(address.get("prefix") instanceof Variant<?> length) || !(length.getValue() instanceof UInt32 bits)
                    || !(IPAddress.parseHostAddress(host) instanceof IP6Address ip)) {
                throw new DBusException("Invalid NetworkManager IPv6 address");
            }
            if (DelegatedIpv6Networks.isSharedRouterAddress(ip, bits.intValue())) {
                addresses.add(ip);
            }
        }
        return addresses;
    }

    private Optional<Device> getNetworkManagerDeviceByInterfaceId(String interfaceId) throws DBusException {
        for (Device nmDevice : this.networkManager.getAllDevices()) {
            String deviceInterfaceId = getInterfaceIdByDBusPath(nmDevice.getObjectPath());
            if (deviceInterfaceId.equals(interfaceId)) {
                return Optional.of(nmDevice);
            }
        }
        return Optional.empty();
    }

    public String getInterfaceIdByDBusPath(String dbusPath) throws DBusException {
        NMDeviceType deviceType = this.networkManager.getDeviceType(dbusPath);
        if (deviceType.equals(NMDeviceType.NM_DEVICE_TYPE_MODEM)) {
            Optional<String> modemPath = this.networkManager.getModemManagerDbusPath(dbusPath);
            return this.modemManager.getHardwareSysfsPath(modemPath);
        } else {
            Properties deviceProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME, dbusPath, Properties.class);
            return deviceProperties.Get(NM_DEVICE_BUS_NAME, NM_DEVICE_PROPERTY_INTERFACE);
        }
    }

    public boolean refreshWifiScan(String interfaceName) throws DBusException {
        for (Device device : this.networkManager.getAllDevices()) {
            String path = device.getObjectPath();
            if (this.networkManager.getDeviceType(path) == NMDeviceType.NM_DEVICE_TYPE_WIFI) {
                Properties properties = this.dbusConnection.getRemoteObject(NM_BUS_NAME, path, Properties.class);
                if (interfaceName.equals(properties.Get(NM_DEVICE_BUS_NAME, NM_DEVICE_PROPERTY_INTERFACE))) {
                    this.wirelessScan.refresh(interfaceName, path, MAX_SCAN_TIME_SECONDS);
                    return true;
                }
            }
        }
        return false;
    }

    public NetworkInterfaceStatus getInterfaceStatus(String interfaceId, boolean recompute,
            CommandExecutorService commandExecutorService) throws DBusException, KuraException {
        NetworkInterfaceStatus networkInterfaceStatus = null;

        Optional<Device> device = getNetworkManagerDeviceByInterfaceId(interfaceId);
        if (device.isPresent()) {
            NMDeviceType deviceType = this.networkManager.getDeviceType(device.get().getObjectPath());
            Properties deviceProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME, device.get().getObjectPath(),
                    Properties.class);

            DBusPath ip4configPath = deviceProperties.Get(NM_DEVICE_BUS_NAME, NM_DEVICE_PROPERTY_IP4CONFIG);
            Optional<Properties> ip4configProperties = Optional.empty();

            if (!ip4configPath.getPath().equals("/")) {
                ip4configProperties = Optional.of(
                        this.dbusConnection.getRemoteObject(NM_BUS_NAME, ip4configPath.getPath(), Properties.class));
            }

            DBusPath ip6configPath = deviceProperties.Get(NM_DEVICE_BUS_NAME, NM_DEVICE_PROPERTY_IP6CONFIG);
            Optional<Properties> ip6configProperties = Optional.empty();

            if (!ip6configPath.getPath().equals("/")) {
                ip6configProperties = Optional.of(
                        this.dbusConnection.getRemoteObject(NM_BUS_NAME, ip6configPath.getPath(), Properties.class));
            }

            if (!STATUS_SUPPORTED_DEVICE_TYPES.contains(deviceType)) {
                logger.warn("Device \"{}\" of type \"{}\" currently not supported", interfaceId, deviceType);
                return null;
            }

            switch (deviceType) {
            case NM_DEVICE_TYPE_VETH:
            case NM_DEVICE_TYPE_ETHERNET:
                Wired wiredDevice = this.dbusConnection.getRemoteObject(NM_BUS_NAME, device.get().getObjectPath(),
                        Wired.class);
                Properties wiredDeviceProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME,
                        wiredDevice.getObjectPath(), Properties.class);

                DevicePropertiesWrapper ethernetPropertiesWrapper = new DevicePropertiesWrapper(deviceProperties,
                        Optional.of(wiredDeviceProperties), NMDeviceType.NM_DEVICE_TYPE_ETHERNET);

                networkInterfaceStatus = NMStatusConverter.buildEthernetStatus(interfaceId, ethernetPropertiesWrapper,
                        ip4configProperties, ip6configProperties);
                break;
            case NM_DEVICE_TYPE_VLAN:
                Vlan vlanDevice = this.dbusConnection.getRemoteObject(NM_BUS_NAME, device.get().getObjectPath(),
                        Vlan.class);
                Properties vlanDeviceProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME,
                        vlanDevice.getObjectPath(), Properties.class);

                DBusPath parent = (DBusPath) vlanDeviceProperties.Get(NM_DEVICE_VLAN_BUS_NAME, "Parent");
                Properties parentProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME, parent.getPath(),
                        Properties.class);

                DevicePropertiesWrapper vlanPropertiesWrapper = new DevicePropertiesWrapper(deviceProperties,
                        Optional.of(vlanDeviceProperties), NMDeviceType.NM_DEVICE_TYPE_VLAN);
                networkInterfaceStatus = NMStatusConverter.buildVlanStatus(interfaceId, vlanPropertiesWrapper,
                        ip4configProperties, ip6configProperties, parentProperties);
                break;
            case NM_DEVICE_TYPE_LOOPBACK:
                DevicePropertiesWrapper loopbackPropertiesWrapper = new DevicePropertiesWrapper(deviceProperties,
                        Optional.empty(), NMDeviceType.NM_DEVICE_TYPE_LOOPBACK);

                networkInterfaceStatus = NMStatusConverter.buildLoopbackStatus(interfaceId, loopbackPropertiesWrapper,
                        ip4configProperties, ip6configProperties);
                break;
            case NM_DEVICE_TYPE_WIFI:
                if (recompute) {
                    this.wirelessScan.refresh(interfaceId, device.get().getObjectPath(), MAX_SCAN_TIME_SECONDS);
                }

                networkInterfaceStatus = createWirelessStatus(interfaceId, commandExecutorService, device.get(),
                        deviceProperties, ip4configProperties, ip6configProperties);
                break;
            case NM_DEVICE_TYPE_MODEM:
                networkInterfaceStatus = createModemStatus(interfaceId, device.get(), deviceProperties,
                        ip4configProperties, ip6configProperties);
                break;
            default:
                break;
            }
        }
        return networkInterfaceStatus;
    }

    private NetworkInterfaceStatus createModemStatus(String interfaceId, Device device, Properties deviceProperties,
            Optional<Properties> ip4configProperties, Optional<Properties> ip6configProperties) throws DBusException {
        NetworkInterfaceStatus networkInterfaceStatus;
        Optional<String> modemPath = this.networkManager.getModemManagerDbusPath(device.getObjectPath());
        Optional<Properties> modemDeviceProperties = Optional.empty();
        List<SimProperties> simProperties = Collections.emptyList();
        List<Properties> bearerProperties = Collections.emptyList();
        if (modemPath.isPresent()) {
            modemDeviceProperties = this.modemManager.getModemProperties(modemPath.get());
            if (modemDeviceProperties.isPresent()) {
                simProperties = this.modemManager.getModemSimProperties(modemDeviceProperties.get());
                bearerProperties = this.modemManager.getModemBearersProperties(modemPath.get(),
                        modemDeviceProperties.get());
            }
        }
        DevicePropertiesWrapper modemPropertiesWrapper = new DevicePropertiesWrapper(deviceProperties,
                modemDeviceProperties, NMDeviceType.NM_DEVICE_TYPE_MODEM);
        networkInterfaceStatus = NMStatusConverter.buildModemStatus(interfaceId, modemPropertiesWrapper,
                ip4configProperties, ip6configProperties, simProperties, bearerProperties);
        return networkInterfaceStatus;
    }

    private NetworkInterfaceStatus createWirelessStatus(String interfaceId,
            CommandExecutorService commandExecutorService, Device device, Properties deviceProperties,
            Optional<Properties> ip4configProperties, Optional<Properties> ip6configProperties)
            throws DBusException, KuraException {
        NetworkInterfaceStatus networkInterfaceStatus = null;
        Wireless wirelessDevice = this.dbusConnection.getRemoteObject(NM_BUS_NAME, device.getObjectPath(),
                Wireless.class);
        Properties wirelessDeviceProperties = this.dbusConnection.getRemoteObject(NM_BUS_NAME,
                wirelessDevice.getObjectPath(), Properties.class);

        List<Properties> accessPoints = this.networkManager.getAllAccessPoints(wirelessDevice);

        DBusPath activeAccessPointPath = wirelessDeviceProperties.Get(NM_DEVICE_WIRELESS_BUS_NAME, "ActiveAccessPoint");
        Optional<Properties> activeAccessPoint = Optional.empty();
        String countryCode = IwCapabilityTool.getWifiCountryCode(commandExecutorService);
        List<WifiChannel> supportedChannels = IwCapabilityTool.probeChannels(interfaceId, commandExecutorService);

        if (!activeAccessPointPath.getPath().equals("/")) {
            activeAccessPoint = Optional.of(this.dbusConnection.getRemoteObject(NM_BUS_NAME,
                    activeAccessPointPath.getPath(), Properties.class));
        }
        DevicePropertiesWrapper wirelessPropertiesWrapper = new DevicePropertiesWrapper(deviceProperties,
                Optional.of(wirelessDeviceProperties), NMDeviceType.NM_DEVICE_TYPE_WIFI);

        networkInterfaceStatus = NMStatusConverter.buildWirelessStatus(interfaceId, wirelessPropertiesWrapper,
                ip4configProperties, ip6configProperties, new AccessPointsProperties(activeAccessPoint, accessPoints),
                new SupportedChannelsProperties(countryCode, supportedChannels));
        return networkInterfaceStatus;
    }

    private void runAsync(Runnable task) {
        cancelConfigurationTask();
        this.configurationTask = CompletableFuture.runAsync(task, this.executorService);
    }

    private void cancelConfigurationTask() {
        if (this.configurationTask != null && !this.configurationTask.isDone()) {
            logger.warn("A previous configuration task is still running. Aborting current configuration task.");
            this.configurationTask.cancel(true);
        }
    }

    public synchronized void apply(Map<String, Object> networkConfiguration) throws DBusException {
        try(var lease=NetworkOwnership.enterLegacy()){applyLegacy(networkConfiguration);}
    }
    private synchronized void applyLegacy(Map<String, Object> networkConfiguration) throws DBusException {
        logger.debug("Apply networkConfiguration");
        try {
            configurationEnforcementDisable();
            // Disable ModemTaskHandler since it is supposed to be a new configuration
            this.modemTaskManager.modemTaskHandlerDisable();
            doApply(networkConfiguration);
            this.cachedConfiguration = networkConfiguration;
        } finally {
            configurationEnforcementEnable();
        }
    }

    public synchronized void apply() throws DBusException {
        try(var lease=NetworkOwnership.enterLegacy()){applyLegacy();}
    }
    private synchronized void applyLegacy() throws DBusException {
        logger.debug("Apply cached networkConfiguration");
        if (Objects.isNull(this.cachedConfiguration)) {
            logger.warn("No cached network configuration found.");
            return;
        }

        try {
            configurationEnforcementDisable();
            doApply(this.cachedConfiguration);
        } finally {
            configurationEnforcementEnable();
        }
    }

    public synchronized void apply(String deviceId) throws DBusException {
        try(var lease=NetworkOwnership.enterLegacy()){applyLegacy(deviceId);}
    }
    private synchronized void applyLegacy(String deviceId) throws DBusException {
        logger.debug("Apply cached networkConfiguration for device {}", deviceId);
        if (Objects.isNull(deviceId) || deviceId.isEmpty()) {
            throw new IllegalArgumentException("DeviceId cannot be null or empty.");
        }
        if (Objects.isNull(this.cachedConfiguration)) {
            logger.warn("No cached network configuration found.");
            return;
        }

        try {
            configurationEnforcementDisable();
            doApply(deviceId, this.cachedConfiguration);
        } finally {
            configurationEnforcementEnable();
        }
    }

    public synchronized void asyncApply(Map<String, Object> networkConfiguration) {
        logger.debug("Apply networkConfiguration with asynchronous task");
        runAsync(() -> {
            try {
                apply(networkConfiguration);
            } catch (DBusException e) {
                logger.error("Couldn't apply network configuration settings due to: ", e);
            }
        });
    }

    private synchronized void doApply(Map<String, Object> networkConfiguration) throws DBusException {
        logger.info("Applying configuration using NetworkManager Dbus connector");
        NetworkProperties properties = new NetworkProperties(networkConfiguration);
        List<String> availableDeviceIds = getInterfaceIds();
        Set<String> availableDevices = new LinkedHashSet<>(availableDeviceIds);
        Optional<List<String>> configuredInterfaceIds = properties.getOptStringList("net.interfaces");
        if (configuredInterfaceIds.isPresent()) {
            availableDevices.addAll(configuredInterfaceIds.get());
        }
        availableDevices.forEach(device -> {
            try {
                doApply(device, networkConfiguration);
            } catch (DBusException | DBusExecutionException | IllegalArgumentException | NoSuchElementException e) {
                logger.error("Unable to apply configuration to the device {}", device, e);
            }
        });
    }

    private synchronized void doApply(String deviceIdToBeConfigured, Map<String, Object> networkConfiguration)
            throws DBusException {
        NetworkProperties properties = new NetworkProperties(networkConfiguration);
        List<String> configuredInterfaceIds = properties.getStringList("net.interfaces");

        Optional<Device> device = getNetworkManagerDeviceByInterfaceId(deviceIdToBeConfigured);
        if (device.isPresent()) {
            if (configuredInterfaceIds.contains(deviceIdToBeConfigured)) {
                manageConfiguredInterface(device, deviceIdToBeConfigured, properties);
            } else {
                manageNonConfiguredInterface(device, deviceIdToBeConfigured);
            }
        } else {
            NMDeviceType propertyDeviceType = NMDeviceType.fromPropertiesString(
                    properties.get(String.class, "net.interface.%s.type", deviceIdToBeConfigured));
            if (CONFIGURATION_SUPPORTED_VIRTUAL_DEVICE_TYPES.contains(propertyDeviceType)) {
                manageConfiguredInterface(Optional.empty(), deviceIdToBeConfigured, properties);
            } else {
                this.modemTaskManager.modemTaskHandlerDisable(deviceIdToBeConfigured);
                logger.warn("Can't apply configuration to disconnected or unsupported virtual device "
                        + "\"{}\" of type \"{}\"", deviceIdToBeConfigured, propertyDeviceType);
            }
        }
    }

    private synchronized void manageConfiguredInterface(Optional<Device> device, String deviceId,
            NetworkProperties properties) throws DBusException {
        NMDeviceType deviceType;
        if (device.isPresent()) {
            deviceType = this.networkManager.getDeviceType(device.get().getObjectPath());
        } else {
            deviceType = NMDeviceType
                    .fromPropertiesString(properties.get(String.class, "net.interface.%s.type", deviceId));
        }

        KuraIpStatus ip4Status = KuraIpStatus
                .fromString(properties.get(String.class, "net.interface.%s.config.ip4.status", deviceId));

        Optional<KuraIpStatus> ip6OptStatus = KuraIpStatus
                .fromString(properties.getOpt(String.class, "net.interface.%s.config.ip6.status", deviceId));
        KuraIpStatus ip6Status;

        if (!ip6OptStatus.isPresent()) {
            ip6Status = ip4Status == KuraIpStatus.UNMANAGED ? KuraIpStatus.UNMANAGED : KuraIpStatus.DISABLED;
        } else {
            ip6Status = ip6OptStatus.get();
        }

        KuraInterfaceStatus interfaceStatus = KuraInterfaceStatus.fromKuraIpStatus(ip4Status, ip6Status);

        if (!CONFIGURATION_SUPPORTED_DEVICE_TYPES.contains(deviceType)
                || !CONFIGURATION_SUPPORTED_STATUSES.contains(ip4Status)
                || !CONFIGURATION_SUPPORTED_STATUSES.contains(ip6Status)) {
            logger.warn("Device \"{}\" of type \"{}\" with status \"{}\"/\"{}\" currently not supported", deviceId,
                    deviceType, ip4Status, ip6Status);
            return;
        }

        if (NMDeviceType.NM_DEVICE_TYPE_WIFI.equals(deviceType) && !isWPA3WifiSecuritySupported()
                && shouldConfigureWPA3WifiSecurity(deviceId, properties)) {
            logger.warn("WPA3 is not supported. Cannot configure device \"{}\"", deviceId);
            return;
        }

        logger.info("Settings iface \"{}\":{}", deviceId, deviceType);

        if (interfaceStatus == KuraInterfaceStatus.DISABLED) {
            disable(device, deviceId);
        } else if (interfaceStatus == KuraInterfaceStatus.UNMANAGED) {
            logger.info("Iface \"{}\" set as UNMANAGED in Kura. Skipping configuration.", deviceId);
        } else { // NMDeviceEnable.ENABLED
            enableInterface(deviceId, properties, device, deviceType);
        }

        // Manage GPS independently of device ip status
        if (deviceType == NMDeviceType.NM_DEVICE_TYPE_MODEM && device.isPresent()) {
            Optional<Boolean> enableGPS = properties.getOpt(Boolean.class, "net.interface.%s.config.gpsEnabled",
                    deviceId);
            Optional<String> gpsModeString = properties.getOpt(String.class, "net.interface.%s.config.gpsMode",
                    deviceId);
            configureModemLocation(device.get(), deviceId, enableGPS.orElse(false), gpsModeString);
        }

    }

    private boolean isWPA3WifiSecuritySupported() {
        boolean isWPA3Supported = false;
        if (this.optionalSystemService.isPresent()) {
            isWPA3Supported = this.optionalSystemService.get().isWPA3WifiSecurityEnabled();
        }
        return isWPA3Supported;
    }

    private boolean shouldConfigureWPA3WifiSecurity(String deviceId, NetworkProperties properties) {
        Optional<String> optionalWifiMode = properties.getOpt(String.class, "net.interface.%s.config.wifi.mode",
                deviceId);
        if (!optionalWifiMode.isPresent() || (!optionalWifiMode.get().equals(WifiMode.INFRA.toString())
                && !optionalWifiMode.get().equals(WifiMode.MASTER.toString()))) {
            return false;
        }

        String wifiMode = optionalWifiMode.get().toLowerCase();
        Optional<String> optionalWifiSecurity = properties.getOpt(String.class,
                "net.interface.%s.config.wifi.%s.securityType", deviceId, wifiMode);

        if (optionalWifiSecurity.isPresent()) {
            return optionalWifiSecurity.get().equals(WifiSecurity.SECURITY_WPA3.toString())
                    || optionalWifiSecurity.get().equals(WifiSecurity.SECURITY_WPA2_WPA3.toString());
        }

        return false;
    }

    private void enableInterface(String deviceId, NetworkProperties properties, Optional<Device> device,
            NMDeviceType deviceType) throws DBusException {
        if (device.isPresent()) {
            enableInterface(deviceId, properties, device.get(), deviceType);
        } else {
            createVirtualInterface(deviceId, properties, deviceType);
        }
    }

    public void disconnect(String deviceId) throws DBusException {
        Optional<Device> device = getNetworkManagerDeviceByInterfaceId(deviceId);
        try {
            configurationEnforcementDisable();
            this.modemTaskManager.modemTaskHandlerDisable(deviceId);
            this.disconnect(device, deviceId);
        } finally {
            configurationEnforcementEnable();
        }

    }

    private void enableInterface(String deviceId, NetworkProperties properties, Device device, NMDeviceType deviceType)
            throws DBusException {
        if (Boolean.FALSE.equals(this.networkManager.isDeviceManaged(device))) {
            this.networkManager.setDeviceManaged(device, true);
        }
        String interfaceName = this.networkManager.getDeviceInterface(device);

        Optional<Connection> connection = this.networkManager.getAssociatedConnection(device);
        Map<String, Map<String, Variant<?>>> newConnectionSettings = NMSettingsConverter.buildSettings(properties,
                connection, deviceId, interfaceName, deviceType, this.networkManager.getVersion());

        boolean updateExistingConnection = false;

        if (connection.isPresent()) {
            Connection availableConnection = connection.get();
            Map<String, Map<String, Variant<?>>> availableConnectionSettings = availableConnection.GetSettings();
            String availableConnectionId = (String) availableConnectionSettings.get("connection").get("id").getValue();
            String expectedConnectionName = String.format("kura-%s-connection", interfaceName);
            if (availableConnectionId.equals(expectedConnectionName)) {
                updateExistingConnection = true;
            } else {
                newConnectionSettings = NMSettingsConverter.buildSettings(properties, Optional.empty(), deviceId,
                        interfaceName, deviceType, this.networkManager.getVersion());
            }
        }
        try (DeviceStateLock dsLock = new DeviceStateLock(this.dbusConnection, device.getObjectPath(),
                Arrays.asList(NMDeviceState.NM_DEVICE_STATE_CONFIG), this.timeout)) {
            if (updateExistingConnection) {
                connection.get().Update(newConnectionSettings);
            } else {
                Settings settings = this.dbusConnection.getRemoteObject(NM_BUS_NAME, NM_SETTINGS_BUS_PATH, Settings.class);
                DBusPath createdConnectionPath = settings.AddConnection(newConnectionSettings);
                Connection createdConnection = this.dbusConnection.getRemoteObject(NM_BUS_NAME,
                        createdConnectionPath.getPath(), Connection.class);
                connection = Optional.of(createdConnection);
            }

            try {
                this.networkManager.activateConnection(connection.get(), device);
                dsLock.waitForSignal();
            } catch (DBusExecutionException e) {
                if (e.getMessage().contains("because device has no carrier")) {
                    try {
                        this.disconnect(Optional.of(device), deviceId);
                    } catch (Exception e1) {
                        logger.error("error deactive connection", e1);
                    }
                    logger.warn("Couldn't complete activation of {} interface, caused by:{}", deviceId, e.getMessage());
                } else {
                    logger.warn("Couldn't complete activation of {} interface, caused by:", deviceId, e);
                }
                logger.warn("Couldn't complete activation of {} interface, caused by:", deviceId, e);
            }
        }

        if (deviceType == NMDeviceType.NM_DEVICE_TYPE_MODEM) {
            this.modemTaskManager.modemTaskHandlerEnable(deviceId, device, properties);
        }

        // Housekeeping
        List<Connection> availableConnections = this.networkManager.getHousekeepingConnections(device);
        for (Connection availableConnection : availableConnections) {
            if (!connection.get().getObjectPath().equals(availableConnection.getObjectPath())) {
                availableConnection.Delete();
            }
        }

    }

    private void createVirtualInterface(String deviceId, NetworkProperties properties, NMDeviceType deviceType)
            throws DBusException {
        Map<String, Map<String, Variant<?>>> newConnectionSettings = NMSettingsConverter.buildSettings(properties,
                Optional.empty(), deviceId, deviceId, deviceType, this.networkManager.getVersion());
        DeviceCreationLock dcLock = new DeviceCreationLock(this, deviceId);
        Settings settings = this.dbusConnection.getRemoteObject(NM_BUS_NAME, NM_SETTINGS_BUS_PATH, Settings.class);
        DBusPath createdConnectionPath = settings.AddConnection(newConnectionSettings);
        Connection createdConnection = this.dbusConnection.getRemoteObject(NM_BUS_NAME, createdConnectionPath.getPath(),
                Connection.class);
        try {
            Optional<Device> returnedDevice = dcLock.waitForDeviceCreation(1L);
            if (!returnedDevice.isPresent()) {
                logger.warn("Could not obtain device for {}", deviceId);
                return;
            }
            Device createdDevice = returnedDevice.get();
            if (Boolean.FALSE.equals(this.networkManager.isDeviceManaged(createdDevice))) {
                this.networkManager.setDeviceManaged(createdDevice, true);
            }
            try (DeviceStateLock dsLock = new DeviceStateLock(this.dbusConnection, createdDevice.getObjectPath(),
                    Arrays.asList(NMDeviceState.NM_DEVICE_STATE_ACTIVATED), this.timeout)) {
                this.networkManager.activateConnection(createdConnection, createdDevice);
                dsLock.waitForSignal();
            }
        } catch (DBusExecutionException | DBusException | TimeoutException e) {
            logger.warn("Couldn't complete creation of device {}, caused by:", deviceId, e);
        }
    }

    private void manageNonConfiguredInterface(Optional<Device> optDevice, String deviceId) throws DBusException {
        if (!optDevice.isPresent()) {
            logger.warn("Ignoring missing, non configured device \"{}\"", deviceId);
            return;
        }
        Device device = optDevice.get();

        NMDeviceType deviceType = this.networkManager.getDeviceType(device.getObjectPath());

        if (!CONFIGURATION_SUPPORTED_DEVICE_TYPES.contains(deviceType)) {
            logger.warn("Device \"{}\" of type \"{}\" currently not supported", deviceId, deviceType);
            return;
        }

        if (Boolean.FALSE.equals(this.networkManager.isDeviceManaged(device))) {
            this.networkManager.setDeviceManaged(device, true);
        }

        logger.warn("Device \"{}\" of type \"{}\" not configured. Disabling...", deviceId, deviceType);

        disable(optDevice, deviceId);

        if (deviceType == NMDeviceType.NM_DEVICE_TYPE_MODEM) {
            configureModemLocation(device, deviceId, false, Optional.empty());
        }
    }

    private void disable(Optional<Device> optDevice, String deviceId) throws DBusException {
        if (!optDevice.isPresent()) {
            logger.warn("Can't disable missing device {}", deviceId);
            return;
        }
        this.modemTaskManager.modemTaskHandlerDisable(deviceId);
        Device device = optDevice.get();
        Optional<Connection> appliedConnection = this.networkManager.getAppliedConnection(device);
        disconnect(optDevice, deviceId);
        // Housekeeping
        if (appliedConnection.isPresent()) {
            appliedConnection.get().Delete();
        }

        List<Connection> availableConnections = this.networkManager.getAvaliableConnections(device);
        for (Connection connection : availableConnections) {
            connection.Delete();
        }
    }

    public synchronized void disconnect(Optional<Device> optDevice, String deviceId) throws DBusException {
        try(var lease=NetworkOwnership.enterLegacy()){disconnectLegacy(optDevice,deviceId);}
    }
    private void disconnectLegacy(Optional<Device> optDevice, String deviceId) throws DBusException {
        if (!optDevice.isPresent()) {
            logger.warn("Can't disable missing device {}", deviceId);
            return;
        }
        Device device = optDevice.get();
        NMDeviceState deviceState = this.networkManager.getDeviceState(device);
        if (Boolean.TRUE.equals(NMDeviceState.isConnected(deviceState))) {
            try (DeviceStateLock dsLock = new DeviceStateLock(this.dbusConnection, device.getObjectPath(),
                    Arrays.asList(NMDeviceState.NM_DEVICE_STATE_DISCONNECTED), this.timeout)) {
                device.Disconnect();
                dsLock.waitForSignal();
            }
        }
    }

    private void configurationEnforcementEnable() throws DBusException {
        if(NetworkOwnership.isAgentOwned()){return;}
        if (Objects.isNull(this.configurationEnforcementHandler)) {
            this.configurationEnforcementHandler = new NMConfigurationEnforcementHandler(this);
        }
        if (Objects.isNull(this.deviceAddedHandler)) {
            this.deviceAddedHandler = new NMDeviceAddedHandler(this);
        }
        this.dbusConnection.addSigHandler(Device.StateChanged.class, this.configurationEnforcementHandler);
        this.dbusConnection.addSigHandler(NetworkManager.DeviceAdded.class, this.deviceAddedHandler);
    }

    private void configurationEnforcementDisable() throws DBusException {
        if (Objects.nonNull(this.configurationEnforcementHandler)) {
            this.dbusConnection.removeSigHandler(Device.StateChanged.class, this.configurationEnforcementHandler);
        }
        if (Objects.nonNull(this.deviceAddedHandler)) {
            this.dbusConnection.removeSigHandler(NetworkManager.DeviceAdded.class, this.deviceAddedHandler);
        }
    }

    public boolean configurationEnforcementIsActive() {
        return Objects.nonNull(this.configurationEnforcementHandler) && Objects.nonNull(this.deviceAddedHandler);
    }

    public List<Location> getAvailableMMLocations() {
        List<Location> availableLocations = new ArrayList<>();

        this.getNMModemsPaths().forEach(modemPath -> {
            try {
                Properties locationProperties = this.modemManager
                        .getLocationProperties(this.modemManager.getModemManagerLocation(modemPath));

                Set<MMModemLocationSource> locationSources = MMModemLocationSource.toMMModemLocationSourceFromBitMask(
                        locationProperties.Get("org.freedesktop.ModemManager1.Modem.Location", "Enabled"));

                if (locationSources.contains(MMModemLocationSource.MM_MODEM_LOCATION_SOURCE_GPS_NMEA)
                        && locationSources.contains(MMModemLocationSource.MM_MODEM_LOCATION_SOURCE_GPS_RAW)) {
                    availableLocations.add(this.modemManager.getModemManagerLocation(modemPath));
                }
            } catch (DBusException ex) {
                logger.debug("Impossible to retrieve information regarding modem: {}", modemPath);
            }
        });

        return availableLocations;

    }

    private List<String> getNMModemsPaths() {
        List<String> modemsPath = new ArrayList<>();

        try {
            for (Device device : this.networkManager.getAllDevices()) {
                getNMModemPath(device).ifPresent(modemsPath::add);
            }
        } catch (DBusException ex) {
            logger.debug("Impossible to retrieve information regarding available modems");
        }

        return modemsPath;
    }

    private Optional<String> getNMModemPath(Device device) throws DBusException {
        return this.networkManager.getModemManagerDbusPath(device.getObjectPath());
    }

    public boolean isModemConnected(Device modemDevice) throws DBusException {
        Optional<String> mmDbusPath = Optional.empty();
        try {
            mmDbusPath = getNMModemPath(modemDevice);
        } catch (DBusException e) {
            logger.warn("Could not get ModemManager dbus path for device {} because: ", modemDevice.getObjectPath(), e);
        }

        if (!mmDbusPath.isPresent()) {
            return false;
        }
        MMModemState modemState = this.modemManager.getMMModemState(mmDbusPath.get());
        return MMModemState.MM_MODEM_STATE_CONNECTED.equals(modemState);
    }

    public boolean isConnectionActivated(Device device) throws DBusException {
        NMDeviceState deviceState = this.networkManager.getDeviceState(device);
        return NMDeviceState.NM_DEVICE_STATE_ACTIVATED.equals(deviceState);
    }

    void configureModemLocation(Device device, String deviceId, boolean enabled, Optional<String> mode)
            throws DBusException {
        if (getNMModemPath(device).isEmpty()) {
            logger.warn("Cannot retrieve MM.Modem from NM.Modem. Skipping GPS configuration.");
            return;
        }
        var desired = mode.map(KuraModemGPSMode::fromString).orElse(KuraModemGPSMode.KURA_MODEM_GPS_MODE_UNMANAGED);
        this.modemControl.configureLocation(device.getObjectPath(), deviceId, enabled, desired);
    }

    void resetModem(Device device, String deviceId) throws DBusException {
        this.modemControl.reset(device.getObjectPath(), deviceId);
    }

    public Optional<Modem> getModem(Device device) throws DBusException {
        Optional<Modem> modem = Optional.empty();
        Optional<String> mmDbusPath = getNMModemPath(device);
        if (mmDbusPath.isPresent()) {
            modem = Optional.of(this.modemManager.getModem(mmDbusPath.get()));
        }
        return modem;
    }

}
