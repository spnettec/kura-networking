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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Map;

import org.freedesktop.dbus.connections.impl.DBusConnection;
import org.freedesktop.dbus.exceptions.DBusException;
import org.freedesktop.dbus.exceptions.DBusExecutionException;
import org.freedesktop.dbus.interfaces.Properties;
import org.freedesktop.dbus.interfaces.Properties.PropertiesChanged;
import org.freedesktop.dbus.types.UInt32;
import org.freedesktop.networkmanager.device.Wireless;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class NetworkManagerWirelessScanTest {

    private static final String SERVICE = NetworkManagerWirelessScan.SERVICE;
    private static final String WIRELESS = NetworkManagerWirelessScan.WIRELESS;
    private static final String DEVICE = SERVICE + ".Device";
    private static final String OWNER = ":1.4";
    private static final String PATH = "/org/freedesktop/NetworkManager/Devices/3";
    private static final String IFACE = "wlan0";

    private final DBusConnection connection = mock(DBusConnection.class);
    private final Properties properties = mock(Properties.class);
    private final Wireless wireless = mock(Wireless.class);
    private final AutoCloseable subscription = mock(AutoCloseable.class);
    private final NetworkManagerWirelessScan scan = new NetworkManagerWirelessScan(this.connection);

    @BeforeEach
    void pairTarget() throws DBusException {
        when(this.connection.getDBusOwnerName(SERVICE)).thenReturn(OWNER);
        when(this.connection.getRemoteObject(OWNER, PATH, Properties.class)).thenReturn(this.properties);
        when(this.connection.getRemoteObject(OWNER, PATH, Wireless.class)).thenReturn(this.wireless);
        when(this.connection.addSigHandler(eq(PropertiesChanged.class), eq(OWNER), eq(this.wireless), any()))
                .thenReturn(this.subscription);
        when(this.properties.Get(DEVICE, "Interface")).thenReturn(IFACE);
        when(this.properties.Get(DEVICE, "DeviceType")).thenReturn(new UInt32(2));
        when(this.properties.Get(WIRELESS, "LastScan")).thenReturn(50L);
    }

    @Test
    void pendingScanUsesObservedCompletionWithoutAnotherDispatch() throws Exception {
        this.scan.refresh(IFACE, PATH, 0);
        this.scan.refresh(IFACE, PATH, 0);
        when(this.properties.Get(WIRELESS, "LastScan")).thenReturn(51L);
        this.scan.refresh(IFACE, PATH, 0);

        verify(this.wireless, times(1)).RequestScan(Map.of());
        verify(this.subscription, times(1)).close();

        this.scan.refresh(IFACE, PATH, 0);
        verify(this.wireless, times(2)).RequestScan(Map.of());
    }

    @Test
    void rejectsChangedOwnerBeforeSending() {
        when(this.connection.getDBusOwnerName(SERVICE)).thenReturn(OWNER, ":1.9");
        assertThrows(DBusException.class, () -> this.scan.refresh(IFACE, PATH, 0));
        verifyNoInteractions(this.wireless);
    }

    @Test
    void rejectsNonWirelessDeviceBeforeSending() {
        when(this.properties.Get(DEVICE, "DeviceType")).thenReturn(new UInt32(1));
        assertThrows(DBusException.class, () -> this.scan.refresh(IFACE, PATH, 0));
        verifyNoInteractions(this.wireless);
    }

    @Test
    void ambiguousReplyKeepsOriginalRequestPending() throws DBusException {
        DBusExecutionException missing = new DBusExecutionException("no reply");
        missing.setType("org.freedesktop.DBus.Error.NoReply");
        doThrow(missing).when(this.wireless).RequestScan(Map.of());

        assertThrows(DBusExecutionException.class, () -> this.scan.refresh(IFACE, PATH, 0));
        this.scan.refresh(IFACE, PATH, 0);
        verify(this.wireless, times(1)).RequestScan(Map.of());
    }
}
