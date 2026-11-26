/*
 * Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 */
package org.eclipse.kura.internal.linux.net.firewall;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Dictionary;

import org.eclipse.kura.linux.net.iptables.FirewallOwnership;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;
import org.osgi.framework.FrameworkUtil;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.condition.Condition;

class FirewallProfileSelectionTest {
    @TempDir Path home;
    private BundleContext context;
    private ServiceRegistration<Condition> registration;
    private MockedStatic<FrameworkUtil> framework;
    private FirewallProfileSelection selection;

    @SuppressWarnings("unchecked")
    @BeforeEach void setUp() throws Exception {
        assertFalse(Files.exists(Path.of(FirewallOwnership.SYSTEM_OWNER_MARKER), java.nio.file.LinkOption.NOFOLLOW_LINKS));
        context = mock(BundleContext.class);
        Bundle bundle = mock(Bundle.class);
        when(bundle.getBundleContext()).thenReturn(context);
        when(context.getProperty("kura.home")).thenReturn(home.toString());
        registration = mock(ServiceRegistration.class);
        when(context.registerService(eq(Condition.class), same(Condition.INSTANCE), any(Dictionary.class))).thenReturn(registration);
        framework = mockStatic(FrameworkUtil.class);
        framework.when(() -> FrameworkUtil.getBundle(FirewallOwnership.class)).thenReturn(bundle);
        selection = new FirewallProfileSelection();
    }

    @AfterEach void tearDown() {
        selection.deactivate();
        framework.close();
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private void selected(String expected) {
        ArgumentCaptor<Dictionary> properties = ArgumentCaptor.forClass(Dictionary.class);
        verify(context).registerService(eq(Condition.class), same(Condition.INSTANCE), properties.capture());
        assertEquals(expected, properties.getValue().get(Condition.CONDITION_ID));
    }

    @Test void standaloneMissingProviderSelectsLegacyWithoutAgent() {
        selection.activate(context);
        selected(FirewallProfileSelection.LEGACY);
    }

    @Test void standaloneExplicitLegacySelectsLegacy() {
        when(context.getProperty(FirewallOwnership.PROVIDER_PROPERTY)).thenReturn("legacy");
        selection.activate(context);
        selected(FirewallProfileSelection.LEGACY);
    }

    @Test void agentProfileSelectsOnlyAgentWithoutMakingTransportAnActivationDependency() {
        when(context.getProperty(FirewallOwnership.PROVIDER_PROPERTY)).thenReturn("agent");
        selection.activate(context);
        selected(FirewallProfileSelection.AGENT);
    }

    @Test void unknownProviderPublishesNoCondition() {
        when(context.getProperty(FirewallOwnership.PROVIDER_PROPERTY)).thenReturn("unexpected");
        assertThrows(IllegalStateException.class, () -> selection.activate(context));
        verify(context, never()).registerService(eq(Condition.class), any(Condition.class), any(Dictionary.class));
    }

    @Test void retainedFenceWithMissingProviderCannotFallBackToLegacy() throws Exception {
        Files.createDirectories(home.resolve("framework"));
        Files.writeString(home.resolve("framework").resolve(FirewallOwnership.OWNER_MARKER), "owned test fence");
        selection.activate(context);
        verify(context, never()).registerService(eq(Condition.class), any(Condition.class), any(Dictionary.class));
    }

    @Test void selectionDoesNotReplaceThePerCallFenceAndReactivationDoesNotFallBack() throws Exception {
        selection.activate(context);
        selected(FirewallProfileSelection.LEGACY);
        Files.createDirectories(home.resolve("framework"));
        Files.writeString(home.resolve("framework").resolve(FirewallOwnership.OWNER_MARKER), "owned test fence");
        assertThrows(FirewallOwnership.Refused.class, FirewallOwnership::enterLegacy);
        selection.deactivate();
        selection.deactivate();
        verify(registration).unregister();
        clearInvocations(context);
        selection.activate(context);
        verify(context, never()).registerService(eq(Condition.class), any(Condition.class), any(Dictionary.class));
    }
}
