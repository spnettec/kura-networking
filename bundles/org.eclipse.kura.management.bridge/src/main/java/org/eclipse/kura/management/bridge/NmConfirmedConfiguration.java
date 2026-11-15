/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.*;
import java.lang.reflect.Array;
import java.time.Duration;
import java.util.*;
import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.*;
import org.eclipse.kura.configuration.metatype.OCD;
import org.eclipse.kura.crypto.CryptoService;
import org.eclipse.kura.net.transaction.NetworkConfigurationMetadataService;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

/** Fixed-PID confirmed mirror. Never calls ConfigurationService or writes NM. */
public final class NmConfirmedConfiguration implements ExternalConfigurationHandler {
    // Select only this protocol; a legacy owner's PID reservation is not ours.
    private final boolean reserved="nm-agent-v1".equals(System.getProperty("kura.network.confirmed.provider",""))
        && Arrays.stream(System.getProperty("kura.configuration.external.pids","").split(","))
        .map(String::trim).anyMatch(NetworkRolesCommand.PID::equals);
    private volatile boolean active;
    private volatile LocalAgentService local;
    private volatile CryptoService crypto;
    private volatile NetworkConfigurationMetadataService metadata;
    private ServiceRegistration<ExternalConfigurationHandler> registration;

    public void setLocalAgentService(LocalAgentService service){this.local=service;}
    public void unsetLocalAgentService(LocalAgentService service){if(this.local==service)this.local=null;}
    public void setCryptoService(CryptoService service){this.crypto=service;}
    public void unsetCryptoService(CryptoService service){if(this.crypto==service)this.crypto=null;}
    public void setNetworkConfigurationMetadataService(NetworkConfigurationMetadataService service){this.metadata=service;}
    public void unsetNetworkConfigurationMetadataService(NetworkConfigurationMetadataService service){if(this.metadata==service)this.metadata=null;}
    public synchronized void activate(BundleContext context) {
        this.active=true;
        if(this.reserved) {
            var properties=new Hashtable<String,Object>();properties.put("service.pid",NetworkRolesCommand.PID);
            this.registration=context.registerService(ExternalConfigurationHandler.class,this,properties);
        }
    }
    public synchronized void deactivate() {
        this.active=false;var current=this.registration;this.registration=null;
        if(current!=null)current.unregister();
    }
    @Override public String getPid(){return NetworkRolesCommand.PID;}

    @Override public ComponentConfiguration getConfirmedConfiguration() throws KuraException {
        var transport=this.local;var encryption=this.crypto;var descriptions=this.metadata;
        try {
            require(this.reserved && this.active && transport!=null && encryption!=null && descriptions!=null
                && encryption.hasCustomEncryptionKey());
            String connection=transport.connectionIdentity();require(connection!=null && !connection.isEmpty() && connection.length()<=64);
            long deadline=System.nanoTime()+Duration.ofSeconds(20).toNanos();
            var header=read(transport,connection,"network.nm.template.confirmed",new JsonObject(),deadline);
            NmTemplateCodec.keys(header,"schemaVersion","pid","operationId","planSha256","templateSha256","sourceRevision","confirmedRevision","roles","chunkCount");
            require(number(header,"schemaVersion")==1 && NetworkRolesCommand.PID.equals(NmTemplateCodec.string(header,"pid")));
            String operation=NmTemplateCodec.string(header,"operationId"),sourceRevision=NmTemplateCodec.string(header,"sourceRevision");
            String confirmedRevision=NmTemplateCodec.string(header,"confirmedRevision");
            NmTemplateCodec.identity(operation,sourceRevision);NmTemplateCodec.identity(operation,confirmedRevision);
            String plan=NmTemplateCodec.string(header,"planSha256"),hash=NmTemplateCodec.string(header,"templateSha256");
            require(plan.matches("[0-9a-f]{64}") && hash.matches("[0-9a-f]{64}"));
            int count=number(header,"chunkCount");require(count>0 && count<=NmTemplateCodec.CIPHER_LIMIT/NmTemplateCodec.CHUNK_SIZE);
            var ciphertext=new StringBuilder();
            for(int index=0;index<count;index++) {
                bound(transport,encryption,descriptions,connection,deadline);
                var request=new JsonObject();request.addProperty("operationId",operation);request.addProperty("planSha256",plan);
                request.addProperty("templateSha256",hash);request.addProperty("chunkIndex",index);
                var chunk=read(transport,connection,"network.nm.template.chunk",request,deadline);
                NmTemplateCodec.keys(chunk,"schemaVersion","operationId","planSha256","templateSha256","chunkIndex","chunkCount","ciphertextChunk");
                require(number(chunk,"schemaVersion")==1 && number(chunk,"chunkIndex")==index && number(chunk,"chunkCount")==count
                    && operation.equals(NmTemplateCodec.string(chunk,"operationId")) && plan.equals(NmTemplateCodec.string(chunk,"planSha256"))
                    && hash.equals(NmTemplateCodec.string(chunk,"templateSha256")));
                String part=NmTemplateCodec.string(chunk,"ciphertextChunk");
                require(!part.isEmpty() && part.length()<=NmTemplateCodec.CHUNK_SIZE && (index+1==count || part.length()==NmTemplateCodec.CHUNK_SIZE));
                ciphertext.append(part);require(ciphertext.length()<=NmTemplateCodec.CIPHER_LIMIT);
            }
            bound(transport,encryption,descriptions,connection,deadline);
            var opened=NmTemplateCodec.open(operation,sourceRevision,ciphertext.toString(),hash,encryption);
            Map<String,Object> properties=opened.properties();
            require(properties.keySet().stream().noneMatch(key->key.startsWith("nm.delegation.")));
            properties.put("nm.delegation.operationId",operation);properties.put("nm.delegation.planSha256",plan);
            properties.put("nm.delegation.mirrorSha256",hash);properties.put("nm.delegation.confirmedRevision",confirmedRevision);
            require(NetworkRolesCommand.project(properties,confirmedRevision).equals(header.getAsJsonObject("roles")));
            var described=descriptions.describeConfirmedConfiguration(Collections.unmodifiableMap(NmTemplateCodec.detached(properties)));
            require(described!=null && NetworkRolesCommand.PID.equals(described.getPid()) && described.getDefinition()!=null);
            ComponentConfiguration result=new ComponentConfiguration() {
                @Override public String getPid(){return NetworkRolesCommand.PID;}
                @Override public OCD getDefinition(){return described.getDefinition();}
                @Override public OCD getLocalizedDefinition(String locale){return described.getLocalizedDefinition(locale);}
                @Override public Map<String,Object> getConfigurationProperties(){return properties;}
                @Override public String toString(){return "NmConfirmedConfiguration[redacted]";}
            };
            require(NetworkRolesCommand.project(result,confirmedRevision).equals(header.getAsJsonObject("roles")));
            require(header.equals(read(transport,connection,"network.nm.template.confirmed",new JsonObject(),deadline)));
            bound(transport,encryption,descriptions,connection,deadline);return result;
        } catch(Exception e){throw new KuraException(KuraErrorCode.CONFIGURATION_ERROR,"NM_CONFIRMED_MIRROR_UNAVAILABLE");}
    }
    private void bound(LocalAgentService transport,CryptoService encryption,NetworkConfigurationMetadataService descriptions,String connection,long deadline) {
        require(this.active && this.local==transport && this.crypto==encryption && this.metadata==descriptions
            && connection.equals(transport.connectionIdentity()) && encryption.hasCustomEncryptionKey() && System.nanoTime()<deadline);
    }
    private static JsonObject read(LocalAgentService transport,String connection,String method,JsonObject params,long deadline) throws Exception {
        require(System.nanoTime()<deadline);
        return transport.requestOnConnection(connection,UUID.randomUUID().toString(),method,params,Duration.ofNanos(deadline-System.nanoTime())).getAsJsonObject();
    }
    private static int number(JsonObject object,String name) {
        var value=object.get(name);require(value!=null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber());
        String text=value.getAsString();require(text.matches("0|[1-9][0-9]{0,8}"));return Integer.parseInt(text);
    }
    private static void require(boolean value){if(!value)throw new IllegalArgumentException("CONFIRMED_NM_REQUIRED");}

    @Override public void validateConfiguration(Map<String,Object> properties,ChangeSource source) throws KuraException {
        var current=getConfirmedConfiguration().getConfigurationProperties();
        boolean equal=properties!=null && source!=null && (source!=ChangeSource.SNAPSHOT_ROLLBACK || properties.keySet().equals(current.keySet()));
        if(equal)for(var entry:properties.entrySet())if(!current.containsKey(entry.getKey()) || !same(entry.getValue(),current.get(entry.getKey()))) {equal=false;break;}
        if(!equal)throw new KuraException(KuraErrorCode.CONFIGURATION_UPDATE,"OWNED_NETWORK_CHANGE_REQUIRES_JOINT_PLAN");
    }
    @Override public void applyConfiguration(Map<String,Object> properties,ChangeSource source) throws KuraException {
        validateConfiguration(properties,source); // Identical state is a no-op, never an NM write.
    }
    private static boolean same(Object left,Object right) {
        if(left==null || right==null)return left==right;
        if(left instanceof List<?> a && right instanceof List<?> b) {
            if((a instanceof Vector<?>)!=(b instanceof Vector<?>) || a.size()!=b.size())return false;
            for(int i=0;i<a.size();i++)if(!same(a.get(i),b.get(i)))return false;return true;
        }
        if(left.getClass()!=right.getClass())return false;
        if(left instanceof Password a)return Arrays.equals(a.getPassword(),((Password)right).getPassword());
        if(left.getClass().isArray()) {
            if(Array.getLength(left)!=Array.getLength(right))return false;
            for(int i=0;i<Array.getLength(left);i++)if(!same(Array.get(left,i),Array.get(right,i)))return false;return true;
        }
        return left.equals(right);
    }
}
