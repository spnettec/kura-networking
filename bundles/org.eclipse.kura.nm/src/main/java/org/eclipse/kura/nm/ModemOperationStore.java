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
import java.nio.file.Path;
import java.util.Set;
import java.util.UUID;

import org.eclipse.kura.linux.net.util.PendingNetworkOperation;

final class ModemOperationStore implements AutoCloseable {

    record Operation(String action, String device, String deviceId, String scope, UUID id) {
        byte[] encode() {
            return String.join("\n", "1", this.action, this.device, this.deviceId, this.scope, this.id.toString(), "")
                    .getBytes(StandardCharsets.US_ASCII);
        }
    }

    private final PendingNetworkOperation store;

    ModemOperationStore(Path data) throws IOException {
        this.store = new PendingNetworkOperation(data.resolve("modem-control"), 512);
    }

    Operation pending() throws IOException {
        byte[] raw = this.store.pending();
        if (raw == null) {
            return null;
        }
        String[] fields = new String(raw, StandardCharsets.US_ASCII).split("\n", -1);
        if (fields.length != 7 || !fields[0].equals("1") || !fields[6].isEmpty()
                || !Set.of("reset", "gps-disabled", "gps-managed", "gps-unmanaged").contains(fields[1])
                || !ModemResetClient.validTarget(fields[2], fields[3]) || !fields[4].matches("[0-9a-f]{64}")
                || !fields[5].matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
            throw new IOException("Incomplete or invalid pending modem operation");
        }
        return new Operation(fields[1], fields[2], fields[3], fields[4], UUID.fromString(fields[5]));
    }

    void begin(Operation operation) throws IOException {
        this.store.begin(operation.encode());
    }

    void finish(Operation operation) throws IOException {
        this.store.finish(operation.encode());
    }

    @Override
    public void close() throws IOException {
        this.store.close();
    }
}
