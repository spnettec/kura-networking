/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.google.gson.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.*;
import org.eclipse.kura.configuration.metatype.OCD;
import org.eclipse.kura.crypto.CryptoService;
import org.eclipse.kura.net.transaction.NetworkConfigurationMetadataService;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.osgi.framework.BundleContext;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class NmConfirmedConfigurationTest {
    static final String OP="12345678-1234-4123-8123-123456789abc",REV="paired-original",PLAN="b".repeat(64);
    private String previous;
    private String previousProvider;
    @BeforeEach void setup(){previous=System.getProperty("kura.configuration.external.pids");previousProvider=System.getProperty("kura.network.confirmed.provider");
        System.setProperty("kura.configuration.external.pids",NetworkRolesCommand.PID);System.setProperty("kura.network.confirmed.provider","nm-agent-v1");}
    @AfterEach void cleanup(){if(previous==null)System.clearProperty("kura.configuration.external.pids");else System.setProperty("kura.configuration.external.pids",previous);
        if(previousProvider==null)System.clearProperty("kura.network.confirmed.provider");else System.setProperty("kura.network.confirmed.provider",previousProvider);}
    static final class Fixture {
        final NmConfirmedConfiguration owner=new NmConfirmedConfiguration();
        final CryptoService crypto=NmTemplateCodecTest.crypto(7);
        final LocalAgentService local=mock(LocalAgentService.class);
        final NetworkConfigurationMetadataService metadata=mock(NetworkConfigurationMetadataService.class);
        final Map<String,Object> original=new HashMap<>();
        final JsonObject header=new JsonObject();
        final String ciphertext;
        final AtomicInteger reads=new AtomicInteger();
        java.util.function.Consumer<JsonObject> mutateChunk=part->{};
        Runnable beforeReply=()->{};
        Fixture() throws Exception {
            original.putAll(Map.of("net.interfaces","eth0","net.interface.eth0.type","ETHERNET",
                "net.interface.eth0.config.ip4.status","netIPv4StatusEnabledWAN","net.interface.eth0.config.nat.enabled",false,
                "net.interface.eth0.secret",new Password("encrypted:logical-secret-中"),"net.ordinary.long",9007199254740993L));
            original.put("net.ordinary.array",new int[]{1,2});original.put("net.ordinary.vector",new Vector<>(List.of(new Password("vector-secret"),"text")));
            var source=mock(ComponentConfiguration.class);when(source.getPid()).thenReturn(NetworkRolesCommand.PID);
            when(source.getConfigurationProperties()).thenReturn(original);
            var sealed=NmTemplateCodec.seal(OP,REV,new ConfigurationRevisionService.Read(source,REV),crypto);ciphertext=sealed.ciphertext();
            header.addProperty("schemaVersion",1);header.addProperty("pid",NetworkRolesCommand.PID);header.addProperty("operationId",OP);
            header.addProperty("planSha256",PLAN);header.addProperty("templateSha256",sealed.sha256());header.addProperty("sourceRevision",REV);
            header.addProperty("confirmedRevision",REV);header.add("roles",NetworkRolesCommand.project(source,REV));header.addProperty("chunkCount",1);
            when(local.connectionIdentity()).thenReturn("actual-session");
            when(local.requestOnConnection(anyString(),anyString(),anyString(),any(JsonObject.class),any(Duration.class))).thenAnswer(call->{
                assertEquals("actual-session",call.getArgument(0));Duration budget=call.getArgument(4);assertTrue(!budget.isNegative() && !budget.isZero() && budget.compareTo(Duration.ofSeconds(20))<=0);
                reads.incrementAndGet();beforeReply.run();String method=call.getArgument(2);
                if(method.equals("network.nm.template.confirmed"))return header.deepCopy();
                assertEquals("network.nm.template.chunk",method);JsonObject params=call.getArgument(3);
                assertEquals(Set.of("operationId","planSha256","templateSha256","chunkIndex"),params.keySet());
                var chunk=new JsonObject();chunk.addProperty("schemaVersion",1);chunk.addProperty("operationId",OP);chunk.addProperty("planSha256",PLAN);
                chunk.add("templateSha256",header.get("templateSha256"));chunk.addProperty("chunkIndex",0);chunk.addProperty("chunkCount",1);chunk.addProperty("ciphertextChunk",ciphertext);
                mutateChunk.accept(chunk);return chunk;
            });
            when(metadata.describeConfirmedConfiguration(anyMap())).thenAnswer(call->{
                var described=mock(ComponentConfiguration.class);when(described.getPid()).thenReturn(NetworkRolesCommand.PID);
                var definition=mock(OCD.class);when(described.getDefinition()).thenReturn(definition);when(described.getLocalizedDefinition("zh")).thenReturn(definition);
                // Mutation of descriptor input arrays must not change the actual mirror.
                ((int[])((Map<?,?>)call.getArgument(0)).get("net.ordinary.array"))[0]=99;return described;
            });
            owner.setLocalAgentService(local);owner.setCryptoService(crypto);owner.setNetworkConfigurationMetadataService(metadata);owner.activate(mock(BundleContext.class));
        }
    }
    @Test void full_typed_confirmed_mirror_decrypts_only_here_and_keeps_metadata_and_original_password_meaning() throws Exception {
        var f=new Fixture();var result=f.owner.getConfirmedConfiguration();var props=result.getConfigurationProperties();
        assertEquals(f.original.size()+4,props.size());assertEquals(OP,props.get("nm.delegation.operationId"));
        assertEquals(9007199254740993L,props.get("net.ordinary.long"));assertArrayEquals(new int[]{1,2},(int[])props.get("net.ordinary.array"));
        assertArrayEquals(((Password)f.original.get("net.interface.eth0.secret")).getPassword(),((Password)props.get("net.interface.eth0.secret")).getPassword());
        assertInstanceOf(Vector.class,props.get("net.ordinary.vector"));assertNotNull(result.getDefinition());assertNotNull(result.getLocalizedDefinition("zh"));
        assertEquals("NmConfirmedConfiguration[redacted]",result.toString());assertEquals(3,f.reads.get());
        verify(f.local,never()).request(anyString(),anyString(),any());
    }
    @Test void absent_reservation_or_dependencies_does_not_claim_a_pid_or_fall_back_to_a_snapshot() throws Exception {
        System.clearProperty("kura.configuration.external.pids");var owner=new NmConfirmedConfiguration();var context=mock(BundleContext.class);
        owner.activate(context);verifyNoInteractions(context);assertThrows(KuraException.class,owner::getConfirmedConfiguration);owner.deactivate();
        System.setProperty("kura.configuration.external.pids",NetworkRolesCommand.PID);var f=new Fixture();
        f.owner.unsetNetworkConfigurationMetadataService(f.metadata);assertThrows(KuraException.class,f.owner::getConfirmedConfiguration);assertEquals(0,f.reads.get());
    }
    @Test void legacy_external_pid_reservation_alone_never_registers_the_new_nm_handler() throws Exception {
        System.clearProperty("kura.network.confirmed.provider");var owner=new NmConfirmedConfiguration();var context=mock(BundleContext.class);
        owner.activate(context);verifyNoInteractions(context);assertThrows(KuraException.class,owner::getConfirmedConfiguration);owner.deactivate();
    }
    @Test void changed_connection_provider_or_final_confirmed_header_never_returns_a_stale_mirror() throws Exception {
        var f=new Fixture();when(f.local.connectionIdentity()).thenReturn("actual-session","replacement");
        assertThrows(KuraException.class,f.owner::getConfirmedConfiguration);
        var g=new Fixture();g.beforeReply=()->{if(g.reads.get()==2)g.owner.unsetCryptoService(g.crypto);};
        assertThrows(KuraException.class,g.owner::getConfirmedConfiguration);
        var h=new Fixture();h.beforeReply=()->{if(h.reads.get()==3)h.header.addProperty("planSha256","c".repeat(64));};
        assertThrows(KuraException.class,h.owner::getConfirmedConfiguration);
    }
    @Test void hash_gcm_typed_header_and_confirmed_roles_are_all_required() throws Exception {
        var badHash=new Fixture();badHash.mutateChunk=p->p.addProperty("ciphertextChunk",badHash.ciphertext.substring(1));
        assertThrows(KuraException.class,badHash.owner::getConfirmedConfiguration);
        var wrongKey=new Fixture();wrongKey.owner.setCryptoService(NmTemplateCodecTest.crypto(8));assertThrows(KuraException.class,wrongKey.owner::getConfirmedConfiguration);
        var schema=new Fixture();schema.header.addProperty("schemaVersion","1");assertThrows(KuraException.class,schema.owner::getConfirmedConfiguration);
        var roles=new Fixture();roles.header.getAsJsonObject("roles").getAsJsonArray("interfaces").get(0).getAsJsonObject().addProperty("natEnabled",true);
        assertThrows(KuraException.class,roles.owner::getConfirmedConfiguration);verifyNoInteractions(roles.metadata);
    }
    @Test void identical_network_snapshot_is_a_noop_and_changed_or_incomplete_values_require_a_joint_plan() throws Exception {
        var f=new Fixture();var current=f.owner.getConfirmedConfiguration().getConfigurationProperties();
        f.owner.validateConfiguration(Map.of("net.ordinary.long",9007199254740993L),ExternalConfigurationHandler.ChangeSource.CONFIGURATION_UPDATE);
        f.owner.applyConfiguration(current,ExternalConfigurationHandler.ChangeSource.SNAPSHOT_ROLLBACK);
        assertThrows(KuraException.class,()->f.owner.validateConfiguration(f.original,ExternalConfigurationHandler.ChangeSource.SNAPSHOT_ROLLBACK));
        assertThrows(KuraException.class,()->f.owner.applyConfiguration(Map.of("net.interface.eth0.secret",new Password("changed")),ExternalConfigurationHandler.ChangeSource.CONFIGURATION_UPDATE));
        assertThrows(KuraException.class,()->f.owner.validateConfiguration(Map.of("net.ordinary.array",new long[]{1,2}),ExternalConfigurationHandler.ChangeSource.CONFIGURATION_UPDATE));
        assertThrows(KuraException.class,()->f.owner.validateConfiguration(Map.of("net.ordinary.vector",new ArrayList<>(List.of(new Password("vector-secret"),"text"))),ExternalConfigurationHandler.ChangeSource.CONFIGURATION_UPDATE));
    }
}
