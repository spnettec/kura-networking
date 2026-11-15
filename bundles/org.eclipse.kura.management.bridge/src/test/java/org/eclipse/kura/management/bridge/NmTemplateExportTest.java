/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.*;
import org.eclipse.kura.configuration.*;
import org.eclipse.kura.crypto.CryptoService;
import org.junit.jupiter.api.Test;

class NmTemplateExportTest {
    static final String OP="12345678-1234-4123-8123-123456789abc",REV="opaque-cm-paired-revision",TOKEN="a".repeat(64);
    static JsonObject params() {
        var p=new JsonObject();p.addProperty("operationId",OP);p.addProperty("revision",REV);p.addProperty("depositToken",TOKEN);
        p.add("firewallSource",LegacyFirewallSource.project(REV,stored()));return p;
    }
    static Map<String,ConfigurationRevisionService.StoredReadView> stored() {
        Map<String,ConfigurationRevisionService.StoredReadView> result=new HashMap<>();
        for(String pid:List.of(NetworkRolesCommand.V4,NetworkRolesCommand.V6)) {
            String prefix=pid.equals(NetworkRolesCommand.V4)?"firewall.":"firewall.ipv6.";
            var configuration=mock(ComponentConfiguration.class);when(configuration.getPid()).thenReturn(pid);
            when(configuration.getConfigurationProperties()).thenReturn(Map.of(prefix+"open.ports","",prefix+"port.forwarding","",prefix+"nat",""));
            result.put(pid,new ConfigurationRevisionService.StoredRead(configuration,"stored:"+(pid.equals(NetworkRolesCommand.V4)?"a":"b").repeat(64),true));
        }
        return result;
    }
    static ConfigurationRevisionService revisions() throws Exception {
        var component=mock(ComponentConfiguration.class);when(component.getPid()).thenReturn(NetworkRolesCommand.PID);
        when(component.getConfigurationProperties()).thenReturn(Map.of("password",new Password("encrypted:logical-secret")));
        var service=mock(ConfigurationRevisionService.class);var read=new ConfigurationRevisionService.Read(component,REV);
        when(service.readLogicalRevisionView(NetworkRolesCommand.PID)).thenReturn(read);
        when(service.readRevision(NetworkRolesCommand.PID)).thenReturn(read);
        var original=stored();when(service.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenReturn(original);return service;
    }
    static CryptoService crypto() throws Exception {
        var c=mock(CryptoService.class);when(c.hasCustomEncryptionKey()).thenReturn(true);
        when(c.encryptAes(any(char[].class))).thenReturn("AAAA-BBBB".toCharArray());return c;
    }
    static JsonObject ack(JsonObject part) {
        var a=new JsonObject();a.addProperty("schemaVersion",1);a.add("operationId",part.get("operationId"));
        a.add("templateSha256",part.get("templateSha256"));a.add("chunkIndex",part.get("chunkIndex"));
        a.addProperty("state",part.get("chunkIndex").getAsInt()+1==part.get("chunkCount").getAsInt()?"EXPORTED":"STORED");return a;
    }
    @Test void encryptsOnceThenDepositsEveryBoundedChunkWithOnlyCiphertextAndOriginalBinding() throws Exception {
        var c=crypto();String cipher="A".repeat(NmTemplateCodec.CHUNK_SIZE)+"-BBBB";
        when(c.encryptAes(any(char[].class))).thenReturn(cipher.toCharArray());var r=revisions();var chunks=new ArrayList<JsonObject>();
        var result=NmTemplateExport.export(params(),r,c,()->true,(part,left)->{
            assertTrue(left.compareTo(Duration.ZERO)>0 && left.compareTo(Duration.ofSeconds(20))<=0);
            assertEquals(Set.of("operationId","revision","depositToken","templateSha256","chunkIndex","chunkCount","ciphertextChunk"),part.keySet());
            chunks.add(part.deepCopy());return ack(part);
        },Duration.ofSeconds(20));
        assertEquals(2,chunks.size());assertEquals(cipher,chunks.get(0).get("ciphertextChunk").getAsString()+chunks.get(1).get("ciphertextChunk").getAsString());
        assertEquals(NmTemplateCodec.hash(cipher),result.get("templateSha256").getAsString());
        assertEquals(Set.of("schemaVersion","pid","operationId","revision","templateSha256","chunkCount"),result.keySet());
        assertFalse(result.toString().contains(TOKEN));assertFalse(chunks.toString().contains("logical-secret"));
        verify(c,times(1)).encryptAes(any(char[].class));verify(r,times(1)).readLogicalRevisionView(NetworkRolesCommand.PID);
        verify(r,times(4)).readRevision(NetworkRolesCommand.PID);
    }
    @Test void rejectsCallerPidAndMissingCustomKeyBeforeReadingTheFullConfiguration() throws Exception {
        var r=revisions();var c=crypto();var p=params();p.addProperty("pid","another.pid");
        assertEquals("INVALID_ARGUMENT",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(p,r,c,()->true,(v,d)->fail(),Duration.ofSeconds(20))).code);
        when(c.hasCustomEncryptionKey()).thenReturn(false);
        assertEquals("UNSUPPORTED",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(v,d)->fail(),Duration.ofSeconds(20))).code);
        verify(r,never()).readLogicalRevisionView(anyString());verify(c,never()).encryptAes(any(char[].class));
    }
    @Test void changedPairedCmRevisionCannotDepositAnEncryptedStaleTemplate() throws Exception {
        var r=revisions();var c=crypto();var component=r.readLogicalRevisionView(NetworkRolesCommand.PID).configuration();
        when(r.readRevision(NetworkRolesCommand.PID)).thenReturn(new ConfigurationRevisionService.Read(component,"changed-revision"));
        assertEquals("CONFLICT",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(v,d)->fail(),Duration.ofSeconds(20))).code);
        verify(c,never()).encryptAes(any(char[].class));
    }
    @Test void lostFirstAcknowledgementNeverRetriesTheChunkOrReencrypts() throws Exception {
        var c=crypto();var r=revisions();var calls=new AtomicInteger();
        assertEquals("OUTCOME_UNKNOWN",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(v,d)->{
            calls.incrementAndGet();throw new java.io.IOException("synthetic lost acknowledgement");
        },Duration.ofSeconds(20))).code);
        assertEquals(1,calls.get());verify(c,times(1)).encryptAes(any(char[].class));
    }
    @Test void changedProviderOrConnectionAfterFirstChunkStopsAndKeepsOriginalOutcomeUnknown() throws Exception {
        var c=crypto();when(c.encryptAes(any(char[].class))).thenReturn(("A".repeat(NmTemplateCodec.CHUNK_SIZE)+"-BBBB").toCharArray());
        var bound=new AtomicBoolean(true);var calls=new AtomicInteger();var r=revisions();
        assertEquals("OUTCOME_UNKNOWN",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,bound::get,(part,d)->{
            calls.incrementAndGet();bound.set(false);return ack(part);
        },Duration.ofSeconds(20))).code);
        assertEquals(1,calls.get());verify(c,times(1)).encryptAes(any(char[].class));
    }
    @Test void forgedAcknowledgementCannotBecomeAnExportReceipt() throws Exception {
        for(String field:List.of("operationId","templateSha256","chunkIndex","state","schemaVersion")) {
            var r=revisions();var c=crypto();var calls=new AtomicInteger();
            assertEquals("OUTCOME_UNKNOWN",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(part,d)->{
                calls.incrementAndGet();var value=ack(part);value.addProperty(field,field.equals("chunkIndex")?"0":"forged");return value;
            },Duration.ofSeconds(20))).code);assertEquals(1,calls.get());
        }
    }
    @Test void expiredBudgetAndOldLogicalReaderNeverFallBackToGenericConfiguration() throws Exception {
        var c=crypto();var r=mock(ConfigurationRevisionService.class,org.mockito.Answers.CALLS_REAL_METHODS);
        assertEquals("TIMEOUT",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(v,d)->fail(),Duration.ofNanos(1))).code);
        assertEquals("UNSUPPORTED",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(v,d)->fail(),Duration.ofSeconds(20))).code);
        verify(c,never()).encryptAes(any(char[].class));verify(r,never()).readRevision(anyString());
    }
    @Test void mismatchedOriginalFirewallSourceRefusesBeforeEncryptionOrAnyDeposit() throws Exception {
        var r=revisions();var c=crypto();var input=params();
        input.getAsJsonObject("firewallSource").getAsJsonArray("families").get(0).getAsJsonObject().addProperty("revision","stored:"+"c".repeat(64));
        assertEquals("CONFLICT",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(input,r,c,()->true,(v,d)->fail(),Duration.ofSeconds(20))).code);
        verify(c,never()).encryptAes(any(char[].class));
    }
    @Test void firewallSourceChangeWhileEncryptingCannotDepositTheNetworkOnlyTemplate() throws Exception {
        var r=revisions();var c=crypto();var before=stored();var after=new HashMap<>(before);var original=before.get(NetworkRolesCommand.V4);
        after.put(NetworkRolesCommand.V4,new ConfigurationRevisionService.StoredRead(original.configuration(),"stored:"+"c".repeat(64),true));
        when(r.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenReturn(before,before,after,after);
        assertEquals("CONFLICT",assertThrows(NmTemplateExport.Rejected.class,()->NmTemplateExport.export(params(),r,c,()->true,(v,d)->fail(),Duration.ofSeconds(20))).code);
        verify(c,times(1)).encryptAes(any(char[].class));
    }
}
