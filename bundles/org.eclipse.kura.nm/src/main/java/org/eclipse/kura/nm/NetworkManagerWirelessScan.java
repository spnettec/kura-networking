/*******************************************************************************
 * Copyright (c) 2026 YOFC and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0, available at
 * https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.nm;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.eclipse.kura.nm.enums.NMDeviceType;
import org.freedesktop.dbus.connections.impl.DBusConnection;
import org.freedesktop.dbus.exceptions.DBusException;
import org.freedesktop.dbus.exceptions.DBusExecutionException;
import org.freedesktop.dbus.interfaces.Properties;
import org.freedesktop.dbus.interfaces.Properties.PropertiesChanged;
import org.freedesktop.networkmanager.device.Wireless;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

final class NetworkManagerWirelessScan {

    static final String SERVICE = "org.freedesktop.NetworkManager";
    static final String WIRELESS = SERVICE + ".Device.Wireless";
    private static final String DEVICE = SERVICE + ".Device";
    private static final String LAST_SCAN = "LastScan";
    private static final Set<String> REJECTED = Set.of(SERVICE + ".Device.NotAllowed", SERVICE + ".PermissionDenied",
            "org.freedesktop.DBus.Error.AccessDenied", "org.freedesktop.DBus.Error.InvalidArgs",
            "org.freedesktop.DBus.Error.UnknownMethod", "org.freedesktop.DBus.Error.UnknownObject");
    private static final Logger logger = LoggerFactory.getLogger(NetworkManagerWirelessScan.class);

    private record Target(String owner, String path) {
    }

    private record Pending(Target target, long baseline) {
    }

    private final DBusConnection connection;
    private final Map<String, Pending> pending = new HashMap<>();

    NetworkManagerWirelessScan(DBusConnection connection) {
        this.connection = connection;
    }

    void refresh(String interfaceName, String devicePath, long timeoutSeconds) throws DBusException {
        String owner = this.connection.getDBusOwnerName(SERVICE);
        if (owner == null || !owner.startsWith(":")) {
            throw new DBusException("Cannot identify the NetworkManager Wi-Fi scan owner");
        }
        Target target = new Target(owner, devicePath);
        Properties properties = this.connection.getRemoteObject(owner, devicePath, Properties.class);
        if (!interfaceName.equals(properties.Get(DEVICE, "Interface"))
                || !NMDeviceType.toUInt32(NMDeviceType.NM_DEVICE_TYPE_WIFI).equals(properties.Get(DEVICE, "DeviceType"))) {
            throw new DBusException("NetworkManager Wi-Fi scan device changed");
        }

        Pending request;
        synchronized (this.pending) {
            long baseline = lastScan(properties);
            Pending earlier = this.pending.get(interfaceName);
            if (earlier != null && earlier.target().equals(target)) {
                if (baseline > earlier.baseline()) {
                    this.pending.remove(interfaceName, earlier);
                }
                return;
            }
            request = new Pending(target, baseline);
            this.pending.put(interfaceName, request);
        }
        dispatch(interfaceName, request, properties, timeoutSeconds);
    }

    private void dispatch(String interfaceName, Pending request, Properties properties, long timeoutSeconds)
            throws DBusException {
        Target target = request.target();
        CountDownLatch completed = new CountDownLatch(1);
        boolean dispatched = false;
        try {
            Wireless wireless = this.connection.getRemoteObject(target.owner(), target.path(), Wireless.class);
            try (var subscription = this.connection.addSigHandler(PropertiesChanged.class, target.owner(), wireless,
                    signal -> observe(signal, request, completed))) {
                if (!target.owner().equals(this.connection.getDBusOwnerName(SERVICE))) {
                    throw new DBusException("NetworkManager Wi-Fi scan owner changed");
                }
                dispatched = true;
                wireless.RequestScan(Map.of());
                if (lastScan(properties) > request.baseline()
                        || completed.await(timeoutSeconds, TimeUnit.SECONDS)
                        || lastScan(properties) > request.baseline()) {
                    clear(interfaceName, request);
                } else {
                    logger.warn("NetworkManager Wi-Fi scan completion is still pending for {}", interfaceName);
                }
            }
        } catch (DBusExecutionException failure) {
            if (!dispatched || (failure.getType() != null && REJECTED.contains(failure.getType()))) {
                clear(interfaceName, request);
            }
            throw failure;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (Exception failure) {
            if (!dispatched) {
                clear(interfaceName, request);
            }
            throw new DBusException("Could not observe the NetworkManager Wi-Fi scan", failure);
        }
    }

    private void clear(String interfaceName, Pending request) {
        synchronized (this.pending) {
            this.pending.remove(interfaceName, request);
        }
    }

    private static void observe(PropertiesChanged signal, Pending request, CountDownLatch completed) {
        Target target = request.target();
        if (target.owner().equals(signal.getSource()) && target.path().equals(signal.getPath())
                && WIRELESS.equals(signal.getInterfaceName())) {
            var changed = signal.getPropertiesChanged().get(LAST_SCAN);
            if (changed != null && changed.getValue() instanceof Long value && value > request.baseline()) {
                completed.countDown();
            }
        }
    }

    private static long lastScan(Properties properties) throws DBusException {
        if (properties.Get(WIRELESS, LAST_SCAN) instanceof Long value && value >= -1) {
            return value;
        }
        throw new DBusException("NetworkManager did not provide a valid LastScan");
    }
}
