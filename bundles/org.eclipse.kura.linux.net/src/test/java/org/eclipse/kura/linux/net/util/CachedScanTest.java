/*******************************************************************************
 * Copyright (c) 2022, 2026 Eurotech and/or its affiliates and others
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
package org.eclipse.kura.linux.net.util;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import org.eclipse.kura.KuraIOException;
import org.eclipse.kura.core.linux.executor.LinuxExitStatus;
import org.eclipse.kura.core.util.IOUtil;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.executor.CommandStatus;
import org.junit.jupiter.api.Test;

class CachedScanTest {

    private CommandExecutorService executor(List<String> args, String text, int code) {
        var executor = mock(CommandExecutorService.class);
        when(executor.execute(any(Command.class))).thenAnswer(invocation -> {
            Command command = invocation.getArgument(0);
            assertEquals(args, List.of(command.getCommandLine()));
            command.getOutputStream().write(text.getBytes(UTF_8));
            return new CommandStatus(command, new LinuxExitStatus(code));
        });
        return executor;
    }

    @Test
    void iwDumpPreservesCompleteBssidAndLegacyProperties() throws Exception {
        String sample = "BSS 42:8c:8d:9b:e6:c6(on wlan0)\n"
                + IOUtil.readResource("iw-scan-output.txt").replace("@SSID@", "legacy");
        var executor = executor(List.of("iw", "dev", "wlan0", "scan", "dump"), sample, 0);
        var points = new IwScanTool("wlan0", executor).readCached();
        assertEquals(1, points.size());
        var ap = points.get(0);
        assertEquals("legacy", ap.getSSID());
        assertArrayEquals(new byte[] { 0x42, (byte) 0x8c, (byte) 0x8d, (byte) 0x9b, (byte) 0xe6, (byte) 0xc6 },
                ap.getHardwareAddress());
        assertTrue(ap.getBitrate().containsAll(List.of(1000000L, 5500000L)));
        assertTrue(ap.getCapabilities().contains("Privacy"));
        assertFalse(ap.getRsnSecurity().isEmpty());
        verify(executor).execute(any(Command.class));
    }

    @Test
    void wextReadsOnlyLastResults() throws Exception {
        var executor = executor(List.of("iwlist", "wlan0", "scanning", "last"),
                "Cell 01 - Address: 42:8C:8D:9B:E6:C6\n ESSID:\"wext\"\n", 0);
        var points = new IwlistScanTool("wlan0", executor).readCached();
        assertEquals("wext", points.get(0).getSSID());
        verify(executor).execute(any(Command.class));
    }

    @Test
    void timedOutDumpDoesNotPublishPartialResults() {
        var executor = executor(List.of("iw", "dev", "wlan0", "scan", "dump"), "BSS 42:8c:8d:9b:e6:c6", 124);
        assertThrows(KuraIOException.class, () -> new IwScanTool("wlan0", executor).readCached());
        verify(executor).execute(any(Command.class));
    }
}
