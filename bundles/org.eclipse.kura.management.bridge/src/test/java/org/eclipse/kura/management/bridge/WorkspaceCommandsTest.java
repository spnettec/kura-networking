// SPDX-License-Identifier: EPL-2.0
package org.eclipse.kura.management.bridge;

import java.util.Set;
import org.junit.jupiter.api.Test;
import com.google.gson.JsonObject;
import static org.junit.jupiter.api.Assertions.*;

class WorkspaceCommandsTest {
    @Test void exactPolicySupportsLargeScenesAndRejectsAmbiguity() throws Exception {
        var lines = java.util.stream.IntStream.range(0, 1251).mapToObj(i -> "asset-" + i)
                .collect(java.util.stream.Collectors.joining("\n"));
        assertEquals(1251, WorkspaceCommands.parse(lines.getBytes()).size());
        assertTrue(WorkspaceCommands.parse(null).isEmpty());
        for (var invalid : new String[]{"asset-*", "x\nx", "x\n y", "x\n\ny"}) {
            assertThrows(IllegalArgumentException.class, () -> WorkspaceCommands.parse(invalid.getBytes()));
        }
    }

    @Test void graphPermissionIsSeparateAndCannotBeUsedForRawGraphReplacement() {
        var params = new JsonObject();
        var policy = Set.of(WorkspaceCommands.GRAPH);
        params.addProperty("pid", WorkspaceCommands.GRAPH);
        assertTrue(WorkspaceCommands.allowed("kura.workspace.delta", params, policy));
        assertFalse(WorkspaceCommands.allowed("kura.workspace.properties", params, policy));
    }

    @Test void componentAuthorizationIsExactAndDoesNotAuthorizeTheCanvas() {
        var params = new JsonObject();
        var policy = Set.of("sim1");
        params.addProperty("pid", "sim1");
        assertTrue(WorkspaceCommands.allowed("kura.workspace.properties", params, policy));
        assertFalse(WorkspaceCommands.allowed("kura.workspace.delta", params, policy));
        assertFalse(WorkspaceCommands.allowed("kura.workspace.detail", params, Set.of()));
        params.addProperty("pid", "sim11");
        assertFalse(WorkspaceCommands.allowed("kura.workspace.properties", params, policy));
    }

    @Test void writingRequiresBothAssetAndDriverInBothPolicies() {
        var params = new JsonObject();
        params.addProperty("pid", "test.asset");
        params.addProperty("driver", "test.driver");
        var both = Set.of("test.asset","test.driver");
        assertTrue(WorkspaceCommands.pointsAllowed(params,both,both));
        assertFalse(WorkspaceCommands.pointsAllowed(params,both,Set.of("test.asset")));
        assertFalse(WorkspaceCommands.pointsAllowed(params,Set.of("test.driver"),both));
        assertFalse(WorkspaceCommands.pointsAllowed(params,both,Set.of()));
    }

    @Test void exchangeCannotExpandEitherPermissionList() {
        var files = Set.of("asset", "component", "other");
        assertEquals(Set.of("asset", "component"), WorkspaceCommands.fileAccess(
                Set.of("asset","driver"), Set.of("component"), files));
        assertTrue(WorkspaceCommands.fileAccess(files, files, Set.of()).isEmpty());
    }
}
