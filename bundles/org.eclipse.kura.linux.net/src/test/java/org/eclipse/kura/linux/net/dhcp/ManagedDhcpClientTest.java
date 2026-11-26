/*******************************************************************************
 * Copyright (c) 2026 YOFC and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0, available at
 * https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.linux.net.dhcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;
import java.util.UUID;

import org.eclipse.kura.KuraException;
import org.eclipse.kura.executor.Command;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.executor.CommandStatus;
import org.eclipse.kura.executor.ExitStatus;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.dhcp.DhcpServerConfigIP4;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ManagedDhcpClientTest {

    private static final String SCOPE = "a".repeat(64);
    private static final String TOKEN = "b".repeat(64);
    private final Queue<Step> steps = new ArrayDeque<>();
    @TempDir
    Path data;
    private CommandExecutorService executor;
    private ManagedDhcpClient client;
    private UUID id;
    private UUID previousId;

    private record Step(String action, int exit, String output) {
    }

    @BeforeEach
    void setup() {
        this.executor = mock(CommandExecutorService.class);
        when(executor.execute(any(Command.class))).thenAnswer(call -> {
            Command command = call.getArgument(0);
            String[] args = command.getCommandLine();
            Step step = this.steps.remove();
            assertEquals(step.action(), args[5]);
            UUID current = UUID.fromString(args[6]);
            if (args[5].startsWith("compare:") && this.id != null) {
                this.previousId = this.id;
                assertNotEquals(this.id, current);
                this.id = current;
            }
            if (this.id == null) {
                this.id = current;
            }
            assertEquals(this.id, current);
            if (step.output() != null) {
                command.getOutputStream().write(step.output().getBytes(StandardCharsets.US_ASCII));
            }
            ExitStatus status = mock(ExitStatus.class);
            when(status.getExitCode()).thenReturn(step.exit());
            return new CommandStatus(command, status);
        });
        this.client = new ManagedDhcpClient(this.executor, this.data.resolve("dhcp-control"));
    }

    private void initialApply(int result, String proof) {
        this.steps.add(new Step("compare:", 3, null));
        this.steps.add(new Step("scope", 0, SCOPE));
        this.steps.add(new Step("apply:" + SCOPE + ":", result, proof));
    }

    @Test
    void interruptedAcknowledgementCompletesWithTheOriginalProofAndId() throws KuraException {
        initialApply(0, TOKEN);
        String ack = "acknowledge:" + SCOPE + ":" + TOKEN;
        this.steps.add(new Step(ack, 2, null));
        assertThrows(KuraException.class, () -> this.client.reconcile(List.of()));
        this.steps.add(new Step("scope", 0, SCOPE));
        this.steps.add(new Step("paired-outcome:apply:" + SCOPE + ":", 0, TOKEN));
        this.steps.add(new Step(ack, 0, null));
        this.client.reconcile(List.of());
        assertTrue(this.steps.isEmpty());
    }

    @Test
    void changedDesiredConfigurationIsComparedAfterTheOriginalAcknowledgement() throws Exception {
        initialApply(2, null);
        assertThrows(KuraException.class, () -> this.client.reconcile(List.of()));
        UUID original = this.id;
        IP4Address host = (IP4Address) IP4Address.parseHostAddress("192.0.2.1");
        DhcpServerConfigIP4 config = mock(DhcpServerConfigIP4.class);
        when(config.getInterfaceName()).thenReturn("lan0");
        when(config.getPrefix()).thenReturn((short) 24);
        when(config.getRangeStart()).thenReturn((IP4Address) IP4Address.parseHostAddress("192.0.2.2"));
        when(config.getRangeEnd()).thenReturn((IP4Address) IP4Address.parseHostAddress("192.0.2.9"));
        when(config.getDefaultLeaseTime()).thenReturn(120);
        this.steps.add(new Step("scope", 0, SCOPE));
        this.steps.add(new Step("paired-outcome:apply:" + SCOPE + ":", 0, TOKEN));
        this.steps.add(new Step("acknowledge:" + SCOPE + ":" + TOKEN, 0, null));
        this.steps.add(new Step("compare:lan0,192.0.2.1,24,192.0.2.2,192.0.2.9,,120,0", 0, null));
        this.client.reconcile(List.of(new ManagedDhcpClient.InterfaceConfiguration(host, config)));
        assertEquals(original, this.previousId);
        assertTrue(this.steps.isEmpty());
    }

    @Test
    void changedRootMissingResultAndMalformedProofKeepTheOriginalOperationPending() throws KuraException {
        initialApply(2, null);
        assertThrows(KuraException.class, () -> this.client.reconcile(List.of()));
        this.client = new ManagedDhcpClient(this.executor, this.data.resolve("dhcp-control"));
        this.steps.add(new Step("scope", 0, "c".repeat(64)));
        assertThrows(KuraException.class, () -> this.client.reconcile(List.of()));
        assertTrue(this.steps.isEmpty());
        for (Step inconclusive : List.of(new Step("paired-outcome:apply:" + SCOPE + ":", 4, null),
                new Step("paired-outcome:apply:" + SCOPE + ":", 2, null), new Step("paired-outcome:apply:" + SCOPE + ":", 0, "malformed"))) {
            this.steps.add(new Step("scope", 0, SCOPE));
            this.steps.add(inconclusive);
            assertThrows(KuraException.class, () -> this.client.reconcile(List.of()));
            assertTrue(this.steps.isEmpty());
        }
        this.steps.add(new Step("scope", 0, SCOPE));
        this.steps.add(new Step("paired-outcome:apply:" + SCOPE + ":", 0, TOKEN));
        this.steps.add(new Step("acknowledge:" + SCOPE + ":" + TOKEN, 0, null));
        this.client.reconcile(List.of());
        assertTrue(this.steps.isEmpty());
    }
}
