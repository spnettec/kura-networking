/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

class AgentPeerPolicyTest {
    private static JsonObject identity() {
        JsonObject value = new JsonObject();
        value.addProperty("schemaVersion", 1);
        value.addProperty("profile", "native-nonroot-v1");
        value.addProperty("user", "kura-management-agent");
        value.addProperty("uid", 995);
        value.addProperty("gid", 993);
        value.addProperty("readerGid", 994);
        value.addProperty("stateDirectory", "/var/lib/kura-management-agent-runtime");
        value.addProperty("socket", "/run/kura-management-agent-runtime/control.sock");
        value.addProperty("unitSha256", "a".repeat(64));
        value.addProperty("binarySha256", "b".repeat(64));
        value.addProperty("sourceManifestSha256", "c".repeat(64));
        return value;
    }
    private static byte[] bytes(JsonObject value) { return value.toString().getBytes(StandardCharsets.UTF_8); }
    private static AgentPeerPolicy nativePolicy() throws IOException {
        return AgentPeerPolicy.configured(true, bytes(identity()), null, null);
    }

    @Test void selectedNativeUsesOneExactNonRootUserAndSocket() throws Exception {
        AgentPeerPolicy policy = nativePolicy();
        assertEquals(AgentPeerPolicy.NATIVE_SOCKET, policy.socket());
        policy.verifyPrincipal("kura-management-agent", "kura-management");
        assertThrows(IOException.class, () -> policy.verifyPrincipal("root", "root"));
        assertThrows(IOException.class, () -> policy.verifyPrincipal("other-user", "kura-management"));
        assertThrows(IOException.class, () -> policy.verifyPrincipal("kura-management-agent", "root"));
    }

    @Test void selectedNativeNeverFallsBackWhenMetadataIsMissingOrMalformed() {
        for (byte[] value : new byte[][] {null, new byte[0], "{}".getBytes(StandardCharsets.UTF_8),
                "[]".getBytes(StandardCharsets.UTF_8), "false".getBytes(StandardCharsets.UTF_8), {(byte) 0xff}}) {
            assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, value, "root", "/run/kura-management-agent/control.sock"));
        }
    }

    @Test void explicitLegacyAndDevelopmentUserKeepTheirExistingExactScope() throws Exception {
        AgentPeerPolicy legacy = AgentPeerPolicy.configured(false, null, null, null);
        assertEquals(Path.of("/run/kura-management-agent/control.sock"), legacy.socket());
        legacy.verifyPrincipal("root", "root");
        assertThrows(IOException.class, () -> legacy.verifyPrincipal("kura-management-agent", "kura-management"));
        AgentPeerPolicy dev = AgentPeerPolicy.configured(false, null, "local-developer", "/tmp/explicit-dev.sock");
        dev.verifyPrincipal("local-developer", "staff");
        assertThrows(IOException.class, () -> dev.verifyPrincipal("root", "root"));
    }

    @Test void contradictoryPropertiesCannotTurnNativeIntoLegacy() throws Exception {
        AgentPeerPolicy.configured(true, bytes(identity()), "kura-management-agent", AgentPeerPolicy.NATIVE_SOCKET.toString());
        assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, bytes(identity()), "root", null));
        assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, bytes(identity()), null, "/run/kura-management-agent/control.sock"));
    }

    @Test void rootAndInvalidUidOrGroupsAreNotNativePrincipals() {
        for (String key : new String[] {"uid", "gid", "readerGid"}) {
            for (long invalid : new long[] {0, -1, 4294967295L}) {
                JsonObject value = identity(); value.addProperty(key, invalid);
                assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, bytes(value), null, null));
            }
            JsonObject value = identity(); value.addProperty(key, "995");
            assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, bytes(value), null, null));
        }
        JsonObject value = identity(); value.addProperty("readerGid", 993);
        assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, bytes(value), null, null));
    }

    @Test void unknownDuplicateBooleanAndTrailingMetadataAreRejected() {
        String raw = identity().toString();
        for (String value : new String[] {raw.substring(0, raw.length() - 1) + ",\"uid\":995}",
                raw.substring(0, raw.length() - 1) + ",\"path\":\"/etc/shadow\"}",
                raw.replace("\"schemaVersion\":1", "\"schemaVersion\":true"), raw + "{}",
                raw.replace("\"uid\":995", "\"uid\":9.95e2")}) {
            assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, value.getBytes(StandardCharsets.UTF_8), null, null));
        }
    }

    @Test void alternateUserSocketStateOrChecksumCannotChangeTheProfile() {
        for (String key : new String[] {"profile", "user", "stateDirectory", "socket", "unitSha256", "binarySha256", "sourceManifestSha256"}) {
            JsonObject value = identity(); value.addProperty(key, "unreviewed");
            assertThrows(IOException.class, () -> AgentPeerPolicy.configured(true, bytes(value), null, null), key);
        }
    }

    @Test void nativeSocketMustBelongToTheSelectedPrincipalAndHaveTheExactMode() throws Exception {
        Map<String, Object> attrs = new HashMap<>(Map.of("uid", 995, "gid", 993, "nlink", 1, "mode", 0140660));
        nativePolicy().verifySocket(attrs);
        for (Map<String, Object> change : List.<Map<String, Object>>of(Map.of("uid", 0), Map.of("gid", 0), Map.of("nlink", 2),
                Map.of("mode", 0140666), Map.of("mode", 0120777), Map.of("mode", 0100660))) {
            Map<String, Object> bad = new HashMap<>(attrs); bad.putAll(change);
            assertThrows(IOException.class, () -> nativePolicy().verifySocket(bad));
        }
    }

    @Test void rootAssetsAreSingleLinkRegularAndNeverWritableByOtherUsers() throws Exception {
        Map<String, Object> attrs = new HashMap<>(Map.of("uid", 0, "gid", 0, "mode", 0100644, "nlink", 1, "size", 128));
        AgentPeerPolicy.verifyRootFile(attrs, 0644, 8192);
        for (Map<String, Object> change : List.<Map<String, Object>>of(Map.of("uid", 995), Map.of("gid", 993), Map.of("nlink", 2),
                Map.of("mode", 0100664), Map.of("mode", 0120644), Map.of("size", 8193))) {
            Map<String, Object> bad = new HashMap<>(attrs); bad.putAll(change);
            assertThrows(IOException.class, () -> AgentPeerPolicy.verifyRootFile(bad, 0644, 8192));
        }
    }
}
