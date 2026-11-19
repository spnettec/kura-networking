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

    private record Operation(String target, String scope, UUID id) {
        DBusException unknown() {
            return new DBusException("Modem reset outcome UNKNOWN (" + this.id + ", " + this.scope + ")");
        }
    }

    private record Reply(int code, String proof) {
        boolean hasProof() {
            return this.code == 0 && this.proof.matches("[0-9a-f]{64}");
        }
    }

    static synchronized void reset(String device, String deviceId) throws DBusException {
        if (!device.matches("/org/freedesktop/NetworkManager/Devices/[0-9]{1,10}")
                || !deviceId.matches("[a-zA-Z0-9_.:@-]{1,96}")) {
            throw new DBusException("Invalid NetworkManager modem device");
        }
        String target = device + ":" + deviceId;
        Operation original = pending;
        if (original != null) {
            // Only query against the Root that admitted the original operation.
            // Acknowledging its receipt consumes this scheduler invocation.
            if (!target.equals(original.target())) {
                throw original.unknown();
            }
            Reply scope = execute("scope", original.id());
            if (!scope.hasProof() || !scope.proof().equals(original.scope())) {
                throw original.unknown();
            }
            acknowledge(original, execute("outcome:" + original.scope(), original.id()));
            return;
        }

        Reply scope = execute("ready", READ_SCOPE);
        if (!scope.hasProof()) {
            throw new DBusException("Cannot admit a new paired modem reset");
        }
        UUID id = UUID.randomUUID();
        Operation operation = new Operation(target, scope.proof(), id);
        pending = operation;
        Reply result = execute("reset:" + operation.scope() + ":" + target, id);
        if (result.code() == 1) {
            pending = null;
            throw new DBusException("Modem reset refused (" + id + ")");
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
            if (process.waitFor(68, TimeUnit.SECONDS)) {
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
