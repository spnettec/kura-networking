/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.*;
import java.time.Duration;
import java.util.function.BooleanSupplier;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.crypto.CryptoService;

/** The agent's durable original intent admits this once-only export. No retries. */
final class NmTemplateExport {
    @FunctionalInterface interface Depositor {JsonElement send(JsonObject chunk,Duration remaining) throws Exception;}
    static final class Rejected extends Exception {
        final String code;
        Rejected(String code){super(code);this.code=code;}
    }
    private NmTemplateExport() { }
    static JsonObject export(JsonObject params,ConfigurationRevisionService revisions,CryptoService crypto,
            BooleanSupplier bound,Depositor depositor,Duration budget) throws Rejected {
        final String operation,revision,token;
        final JsonObject firewallSource;
        try {
            NmTemplateCodec.keys(params,"operationId","revision","depositToken","firewallSource");
            operation=NmTemplateCodec.string(params,"operationId");revision=NmTemplateCodec.string(params,"revision");
            token=NmTemplateCodec.string(params,"depositToken");NmTemplateCodec.identity(operation,revision);
            NmTemplateCodec.require(params.get("firewallSource").isJsonObject(),"INVALID_ARGUMENT");
            firewallSource=params.getAsJsonObject("firewallSource").deepCopy();
            NmTemplateCodec.require(token.matches("[0-9a-f]{64}"),"INVALID_ARGUMENT");
            NmTemplateCodec.require(budget!=null && !budget.isNegative() && !budget.isZero()
                && budget.compareTo(Duration.ofSeconds(20))<=0,"INVALID_ARGUMENT");
        } catch(Exception e){throw new Rejected("INVALID_ARGUMENT");}
        try {
            if(revisions==null || crypto==null || !crypto.hasCustomEncryptionKey())throw new Rejected("UNSUPPORTED");
        } catch(RuntimeException e){throw new Rejected("KURA_UNAVAILABLE");}
        long deadline=System.nanoTime()+budget.toNanos();boolean attempted=false;
        try {
            check(bound,deadline);
            var read=revisions.readLogicalRevisionView(NetworkRolesCommand.PID);
            NmTemplateCodec.require(firewallSource.equals(LegacyFirewallSource.read(revisions,revision)),
                "CONFLICT: original firewall source changed before template export");
            check(bound,deadline);
            var sealed=NmTemplateCodec.seal(operation,revision,read,crypto);
            NmTemplateCodec.require(firewallSource.equals(LegacyFirewallSource.read(revisions,revision)),
                "CONFLICT: original firewall source changed while sealing template");
            int count=(sealed.ciphertext().length()+NmTemplateCodec.CHUNK_SIZE-1)/NmTemplateCodec.CHUNK_SIZE;
            for(int index=0;index<count;index++) {
                check(bound,deadline);
                var chunk=new JsonObject();chunk.addProperty("operationId",operation);chunk.addProperty("revision",revision);
                chunk.addProperty("depositToken",token);chunk.addProperty("templateSha256",sealed.sha256());
                chunk.addProperty("chunkIndex",index);chunk.addProperty("chunkCount",count);
                chunk.addProperty("ciphertextChunk",sealed.ciphertext().substring(index*NmTemplateCodec.CHUNK_SIZE,
                    Math.min((index+1)*NmTemplateCodec.CHUNK_SIZE,sealed.ciphertext().length())));
                attempted=true;
                var acknowledgement=depositor.send(chunk,Duration.ofNanos(deadline-System.nanoTime())).getAsJsonObject();
                NmTemplateCodec.keys(acknowledgement,"schemaVersion","operationId","templateSha256","chunkIndex","state");
                NmTemplateCodec.require(acknowledgement.get("schemaVersion").isJsonPrimitive()
                    && acknowledgement.get("schemaVersion").getAsJsonPrimitive().isNumber()
                    && acknowledgement.get("schemaVersion").getAsString().equals("1")
                    && operation.equals(NmTemplateCodec.string(acknowledgement,"operationId"))
                    && sealed.sha256().equals(NmTemplateCodec.string(acknowledgement,"templateSha256"))
                    && acknowledgement.get("chunkIndex").isJsonPrimitive()
                    && acknowledgement.get("chunkIndex").getAsJsonPrimitive().isNumber()
                    && Integer.toString(index).equals(acknowledgement.get("chunkIndex").getAsString())
                    && (index+1==count?"EXPORTED":"STORED").equals(NmTemplateCodec.string(acknowledgement,"state")),
                    "OUTCOME_UNKNOWN: original deposit acknowledgement");
            }
            check(bound,deadline);
            var result=new JsonObject();result.addProperty("schemaVersion",1);result.addProperty("pid",NetworkRolesCommand.PID);
            result.addProperty("operationId",operation);result.addProperty("revision",revision);
            result.addProperty("templateSha256",sealed.sha256());result.addProperty("chunkCount",count);return result;
        } catch(Exception e) {
            if(attempted)throw new Rejected("OUTCOME_UNKNOWN");
            if(e instanceof UnsupportedOperationException)throw new Rejected("UNSUPPORTED");
            if(e instanceof ConfigurationRevisionService.Rejected rejected)throw new Rejected(rejected.getReason().name());
            String message=e.getMessage();
            for(String code:new String[]{"CONFLICT","RESOURCE_EXHAUSTED","UNSUPPORTED","TIMEOUT"})
                if(message!=null && (message.equals(code)||message.startsWith(code+":")))throw new Rejected(code);
            throw new Rejected("KURA_UNAVAILABLE");
        }
    }
    private static void check(BooleanSupplier bound,long deadline) {
        NmTemplateCodec.require(System.nanoTime()<deadline,"TIMEOUT: original export budget");
        NmTemplateCodec.require(bound.getAsBoolean(),"CONFLICT: original export provider/connection changed");
    }
}
