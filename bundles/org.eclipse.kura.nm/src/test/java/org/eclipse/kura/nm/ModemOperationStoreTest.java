/*******************************************************************************
 * Copyright (c) 2026 YOFC and others
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.nm;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ModemOperationStoreTest {
    @TempDir
    Path data;

    private final ModemOperationStore.Operation operation = new ModemOperationStore.Operation("reset",
            "/org/freedesktop/NetworkManager/Devices/7", "ttyUSB0", "a".repeat(64), UUID.randomUUID());

    @Test
    void preservesTheOriginalOperationAcrossOwners() throws Exception {
        try (var store = new ModemOperationStore(this.data)) {
            assertNull(store.pending());
            store.begin(this.operation);
            assertThrows(IOException.class, () -> store.begin(this.operation));
        }
        try (var reopened = new ModemOperationStore(this.data)) {
            assertEquals(this.operation, reopened.pending());
            var other = new ModemOperationStore.Operation("gps-disabled", this.operation.device(),
                    this.operation.deviceId(), this.operation.scope(), UUID.randomUUID());
            assertThrows(IOException.class, () -> reopened.finish(other));
            assertEquals(this.operation, reopened.pending());
            reopened.finish(this.operation);
            assertNull(reopened.pending());
        }
    }

    @Test
    void onlyUnpublishedStagingMayBeReused() throws Exception {
        try (var store = new ModemOperationStore(this.data)) {
            Path directory = this.data.resolve("modem-control");
            Path staging = Files.createFile(directory.resolve("preparing"),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.writeString(staging, "incomplete staging");
            store.begin(this.operation);
            assertFalse(Files.exists(staging));
            assertEquals(this.operation, store.pending());
            Path pending = directory.resolve("pending");
            Files.writeString(pending, "incomplete published record");
            assertThrows(IOException.class, store::pending);
            assertThrows(IOException.class, () -> store.begin(this.operation));
            assertEquals("incomplete published record", Files.readString(pending));
        }
    }

    @Test
    void leavesLinkedOrSharedRecordsUntouched() throws Exception {
        try (var store = new ModemOperationStore(this.data)) {
            Path directory = this.data.resolve("modem-control");
            Path other = Files.createFile(this.data.resolve("other"));
            Path staging = Files.createSymbolicLink(directory.resolve("preparing"), other);
            assertThrows(IOException.class, () -> store.begin(this.operation));
            assertEquals(0, Files.size(other));
            Files.delete(staging);
            store.begin(this.operation);
            Path pending = directory.resolve("pending");
            Files.createLink(this.data.resolve("duplicate"), pending);
            assertThrows(IOException.class, store::pending);
            assertThrows(IOException.class, () -> store.finish(this.operation));
            assertArrayEquals(this.operation.encode(), Files.readAllBytes(pending));
        }
    }
}
