/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.util.*;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.junit.jupiter.api.Test;

class LegacyFirewallSourceRouteTest {
    static JsonObject frame(JsonElement params) {
        var result=new JsonObject();result.addProperty("version",1);result.addProperty("kind","request");
        result.addProperty("requestId",UUID.randomUUID().toString());result.addProperty("method","kura.firewall.source");result.add("params",params);return result;
    }
    static JsonObject params() {var p=new JsonObject();p.addProperty("networkRevision",NmTemplateExportTest.REV);return p;}
    @Test void actualHandlerExposesFixedStoredRuleDataAndNoNetworkPasswordOrWrite() throws Exception {
        var revisions=NmTemplateExportTest.revisions();var bridge=new ManagementBridge();bridge.setConfigurationRevisionService(revisions);
        var reply=bridge.handle(frame(params()));assertFalse(reply.has("error"),reply.toString());
        assertEquals("stored.cm.rules.v1",reply.getAsJsonObject("result").get("sourceKind").getAsString());
        assertFalse(reply.toString().contains("logical-secret"));
        verify(revisions,never()).updateRevision(anyString(),anyString(),anyMap());
        verify(revisions,never()).readRevision(NetworkRolesCommand.V4);verify(revisions,never()).readRevision(NetworkRolesCommand.V6);
    }
    @Test void arbitraryPidExtraFieldsOrMalformedParamsNeverReachAProvider() throws Exception {
        var revisions=NmTemplateExportTest.revisions();var bridge=new ManagementBridge();bridge.setConfigurationRevisionService(revisions);clearInvocations(revisions);
        var extra=params();extra.addProperty("pid","caller.pid");
        for(JsonElement value:List.of(extra,JsonNull.INSTANCE,new JsonPrimitive("bad"),new JsonObject())) {
            var reply=bridge.handle(frame(value));assertEquals("INVALID_ARGUMENT",reply.get("error").getAsString());
        }
        verifyNoInteractions(revisions);
    }
    @Test void changedRevisionProviderDuringStoredReadsCannotPublishAStaleSource() throws Exception {
        var revisions=NmTemplateExportTest.revisions();var bridge=new ManagementBridge();bridge.setConfigurationRevisionService(revisions);
        var original=NmTemplateExportTest.stored();when(revisions.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenAnswer(call->{bridge.unsetConfigurationRevisionService(revisions);return original;});
        var reply=bridge.handle(frame(params()));assertEquals("CONFLICT",reply.get("error").getAsString());
    }
}
