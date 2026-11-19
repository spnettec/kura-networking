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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import org.freedesktop.dbus.exceptions.DBusException;

final class ModemResetClient {

    private static final String SCRIPT = "/opt/eclipse/kura/bin/kura_modem_reset.py";
    private static final UUID READ_SCOPE = new UUID(0, 0);
    private static Operation pending;

    private ModemResetClient() {
    }

    private record Operation(String action, String deviceId, String scope, UUID id) {
        DBusException unknown() {
            return new DBusException("Modem operation outcome UNKNOWN (" + this.id + ", " + this.scope + ")");
        }
    }

    private record Reply(int code, String proof) {
        boolean hasProof() {
            return this.code == 0 && this.proof.matches("[0-9a-f]{64}");
        }
    }

    static void reset(String device, String deviceId) throws DBusException {
        apply("reset", device, deviceId);
    }

    static void configureLocation(String device, String deviceId, boolean enabled, KuraModemGPSMode mode)
            throws DBusException {
        String action = !enabled ? "gps-disabled" : switch (mode) {
            case KURA_MODEM_GPS_MODE_UNMANAGED -> "gps-unmanaged";
            case KURA_MODEM_GPS_MODE_MANAGED_GPS -> "gps-managed";
        };
        apply(action, device, deviceId);
    }

    private static synchronized void apply(String action, String device, String deviceId) throws DBusException {
        if (!device.matches("/org/freedesktop/NetworkManager/Devices/[0-9]{1,10}")
                || !deviceId.matches("[a-zA-Z0-9_.:@-]{1,96}")) {
            throw new DBusException("Invalid NetworkManager modem device");
        }
        Operation original = pending;
        if (original != null) {
            Reply scope = execute("scope", original.id());
            if (!scope.hasProof() || !scope.proof().equals(original.scope())) {
                throw original.unknown();
            }
            acknowledge(original, execute("outcome:" + original.scope(), original.id()));
            if (action.equals(original.action()) && deviceId.equals(original.deviceId())) {
                return;
            }
        }

        boolean configuring = !action.equals("reset");
        Reply scope = execute(configuring ? "ready-gps" : "ready", READ_SCOPE);
        if (!scope.hasProof()) {
            throw new DBusException("Cannot admit a new paired modem operation");
        }
        UUID id = UUID.randomUUID();
        Operation operation = new Operation(action, deviceId, scope.proof(), id);
        pending = operation;
        Reply result = execute(action + ":" + operation.scope() + ":" + device + ":" + deviceId, id);
        if (configuring && result.code() == 4) {
            pending = null;
            return;
        }
        if (result.code() == 1) {
            pending = null;
            throw new DBusException("Modem " + (configuring ? "location configuration" : "reset") + " refused (" + id
                    + ")");
        }
        acknowledge(operation, result);
    }

    private static void acknowledge(Operation operation, Reply result) throws DBusException {
        if (!result.hasProof()
                || execute("acknowledge:" + operation.scope() + ":" + result.proof(), operation.id()).code() != 0) {
            throw operation.unknown();
        }
        pending = null;
    }

    private static Reply execute(String action, UUID id) {
        Process process = null;
        try {
            process = new ProcessBuilder("/usr/bin/python3", "-I", "-B", SCRIPT, "client", action, id.toString())
                    .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            if (process.waitFor(108, TimeUnit.SECONDS)) {
                try (var output = process.getInputStream()) {
                    return new Reply(process.exitValue(),
                            new String(output.readNBytes(66), StandardCharsets.US_ASCII).strip());
                }
            }
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
        } catch (IOException error) {
            // The parent cannot establish whether a request already reached the actor.
        } finally {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
        }
        return new Reply(2, "");
    }
}
