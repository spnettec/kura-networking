package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.gson.JsonObject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.net.transaction.NetworkWriterStateService;
import org.eclipse.kura.net.transaction.NetworkWriterStateService.LegacyFirewallFamily;
import org.junit.jupiter.api.Test;

class LegacyFirewallOriginTest {
    static final String REV=NmTemplateExportTest.REV;
    static String render(boolean v6) {
        return "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n*nat\nCOMMIT\n*mangle\nCOMMIT\n";
    }
    static Map<String,String> properties(boolean v6) {
        String prefix=v6?"firewall.ipv6.":"firewall.";
        return Map.of(prefix+"open.ports",v6?"":"5400,tcp,0.0.0.0/0,eth0,,,,#",prefix+"port.forwarding","",prefix+"nat","");
    }
    static LegacyFirewallFamily family(boolean v6) {
        return new LegacyFirewallFamily(v6?"ipv6":"ipv4",v6?"12345678-1234-4123-8123-123456789ab2":"12345678-1234-4123-8123-123456789ab1",
            false,render(v6),render(v6),properties(v6),v6?List.of():List.of(new NetworkWriterStateService.AutomaticNat("lan0","wan0",false)),
            Map.of("filter",List.of(),"nat",List.of(),"mangle",List.of()));
    }
    static List<LegacyFirewallFamily> models(){return List.of(family(false),family(true));}
    static ConfigurationRevisionService revisions() throws Exception {
        var service=NmTemplateExportTest.revisions();var component=mock(ComponentConfiguration.class);
        when(component.getPid()).thenReturn(NetworkRolesCommand.PID);
        var properties=new HashMap<String,Object>();properties.put("net.interfaces","eth0,lan0,wan0");
        for(String name:List.of("eth0","lan0","wan0")) {
            properties.put("net.interface."+name+".type","ETHERNET");
            properties.put("net.interface."+name+".config.ip4.status",name.equals("lan0")?"netIPv4StatusEnabledLAN":"netIPv4StatusEnabledWAN");
            properties.put("net.interface."+name+".config.nat.enabled",name.equals("lan0"));
        }
        when(component.getConfigurationProperties()).thenReturn(properties);
        when(service.readRevision(NetworkRolesCommand.PID)).thenReturn(new ConfigurationRevisionService.Read(component,REV));return service;
    }
    static JsonObject frame() {
        var frame=new JsonObject();frame.addProperty("version",1);frame.addProperty("kind","request");
        frame.addProperty("requestId","origin-read-1");frame.addProperty("method","kura.firewall.origin");
        var params=new JsonObject();params.addProperty("networkRevision",REV);frame.add("params",params);return frame;
    }
    static ManagementBridge bridge(ConfigurationRevisionService revisions,NetworkWriterStateService writer) {
        var bridge=new ManagementBridge();bridge.setConfigurationRevisionService(revisions);bridge.setNetworkWriterStateService(writer);return bridge;
    }
    @Test void registered_model_and_stored_configuration_are_separate_read_only_inputs() throws Exception {
        var revisions=revisions();var writer=mock(NetworkWriterStateService.class);when(writer.observeLegacyFirewall()).thenReturn(models());
        var reply=bridge(revisions,writer).handle(frame());assertFalse(reply.has("error"),reply.toString());var result=reply.getAsJsonObject("result");
        assertEquals("legacy.writer.model.v1",result.get("sourceKind").getAsString());assertFalse(result.get("kernelObserved").getAsBoolean());
        assertEquals(0,result.getAsJsonObject("storedFirewall").getAsJsonObject("rules").getAsJsonArray("input").size());
        assertEquals(5400,result.getAsJsonObject("modelRules").getAsJsonArray("input").get(0).getAsJsonObject().getAsJsonObject("ports").get("first").getAsInt());
        var auto=result.getAsJsonArray("families").get(0).getAsJsonObject().getAsJsonArray("automaticNat").get(0).getAsJsonObject();
        assertEquals("lan0",auto.get("sourceInterface").getAsString());assertFalse(auto.get("masquerade").getAsBoolean());
        assertFalse(result.toString().contains("logical-secret"));verify(writer,times(2)).observeLegacyFirewall();verifyNoMoreInteractions(writer);
        verify(revisions,never()).readLogicalRevisionView(anyString());
    }
    @Test void caller_cannot_supply_a_pid_model_or_claimed_kernel_before_reading_providers() throws Exception {
        for(String key:List.of("pid","families","modelRules","kernelObserved","operationId")) {
            var revisions=mock(ConfigurationRevisionService.class);var writer=mock(NetworkWriterStateService.class);var frame=frame();frame.getAsJsonObject("params").addProperty(key,"untrusted");
            assertEquals("INVALID_ARGUMENT",bridge(revisions,writer).handle(frame).get("error").getAsString());verifyNoInteractions(revisions,writer);
        }
    }
    @Test void old_writer_and_absent_provider_do_not_initialize_or_fall_back_to_cm() throws Exception {
        var revisions=revisions();var writer=mock(NetworkWriterStateService.class,org.mockito.Answers.CALLS_REAL_METHODS);
        assertEquals("UNSUPPORTED",bridge(revisions,writer).handle(frame()).get("error").getAsString());
        verify(writer,never()).requireAgentQuiescent();verify(revisions,never()).readStoredRevisionViews(anySet());
        assertEquals("UNSUPPORTED",bridge(revisions,null).handle(frame()).get("error").getAsString());
    }
    @Test void changed_original_model_or_registered_provider_cannot_supply_a_source() throws Exception {
        var revisions=revisions();var writer=mock(NetworkWriterStateService.class);var changed=new ArrayList<>(models());var old=changed.get(0);
        changed.set(0,new LegacyFirewallFamily(old.family(),old.instanceId(),true,old.expectedRuleset(),old.managedRuleset(),old.modelProperties(),old.automaticNat(),old.additionalRules()));
        when(writer.observeLegacyFirewall()).thenReturn(models(),changed);
        assertEquals("CONFLICT",bridge(revisions,writer).handle(frame()).get("error").getAsString());
        var bridge=bridge(revisions,writer);var count=new AtomicInteger();when(writer.observeLegacyFirewall()).thenAnswer(call->{if(count.incrementAndGet()==2)bridge.unsetNetworkWriterStateService(writer);return models();});
        assertEquals("CONFLICT",bridge.handle(frame()).get("error").getAsString());verify(writer,never()).requireAgentQuiescent();
    }
    @Test void network_revision_and_stored_family_changes_are_detected_without_any_write() throws Exception {
        var revisions=revisions();var writer=mock(NetworkWriterStateService.class);when(writer.observeLegacyFirewall()).thenReturn(models());
        var request=frame();request.getAsJsonObject("params").addProperty("networkRevision","another-revision");
        assertEquals("CONFLICT",bridge(revisions,writer).handle(request).get("error").getAsString());verifyNoInteractions(writer);
        var before=NmTemplateExportTest.stored();var after=new HashMap<>(before);var old=before.get(NetworkRolesCommand.V4);
        after.put(NetworkRolesCommand.V4,new ConfigurationRevisionService.StoredRead(old.configuration(),"stored:"+"c".repeat(64),true));
        when(revisions.readStoredRevisionViews(LegacyFirewallSource.PIDS)).thenReturn(before,after);
        assertEquals("CONFLICT",bridge(revisions,writer).handle(frame()).get("error").getAsString());
    }
    @Test void actual_writer_render_fixture_crosses_the_registered_bridge_without_becoming_kernel_authority() throws Exception {
        String output=System.getProperty("yofc.origin.fixture.root");if(output==null)return;Path directory=Path.of(output);
        var models=new ArrayList<LegacyFirewallFamily>();
        for(boolean v6:List.of(false,true)) {
            String stem=v6?"v6":"v4";var props=new Properties();try(var input=Files.newInputStream(directory.resolve("actual-"+stem+"-model.xml"))){props.loadFromXML(input);}
            var values=new HashMap<String,String>();for(String key:properties(v6).keySet())values.put(key,props.getProperty(key));var base=family(v6);
            String managed=Files.readString(directory.resolve("actual-"+stem+"-managed.save"));
            String full=v6?managed:Files.readString(directory.resolve("actual-v4-full.save"));
            models.add(new LegacyFirewallFamily(base.family(),props.getProperty("instanceId"),Boolean.parseBoolean(props.getProperty("allowIcmp")),full,managed,values,base.automaticNat(),
                v6?base.additionalRules():Map.of("filter",List.of("-A input-kura -m comment --comment \"opaque #; foreign\" -j RETURN"),"nat",List.of("-A postrouting-kura -o outside0 -j MASQUERADE"),"mangle",List.of("-A prerouting-kura -j MARK --set-mark 9"))));
        }
        var revisions=revisions();var writer=mock(NetworkWriterStateService.class);when(writer.observeLegacyFirewall()).thenReturn(models);
        var reply=bridge(revisions,writer).handle(frame());assertFalse(reply.has("error"),reply.toString());
        var artifact=new JsonObject();artifact.add("roles",NetworkRolesCommand.read(revisions));artifact.add("origin",reply.get("result"));
        Files.writeString(directory.resolve("java-origin-bridge.json"),artifact.toString()+"\n",StandardOpenOption.CREATE_NEW);
    }
    @Test void rich_actual_renderer_fixture_crosses_read_only_bridge_for_native_raw_review() throws Exception {
        String output=System.getProperty("yofc.raw.fixture.root");if(output==null)return;Path directory=Path.of(output);var models=new ArrayList<LegacyFirewallFamily>();
        for(boolean v6:List.of(false,true)) {
            String stem=v6?"v6":"v4";var props=new Properties();try(var input=Files.newInputStream(directory.resolve("actual-"+stem+"-model.xml"))){props.loadFromXML(input);}
            var values=new HashMap<String,String>();for(String key:properties(v6).keySet())values.put(key,props.getProperty(key));
            String managed=Files.readString(directory.resolve("actual-"+stem+"-managed.save"));
            models.add(new LegacyFirewallFamily(v6?"ipv6":"ipv4",props.getProperty("instanceId"),true,managed,managed,values,
                List.of(new NetworkWriterStateService.AutomaticNat("lan0","wan0",true),new NetworkWriterStateService.AutomaticNat("eth0","wan0",false)),Map.of("filter",List.of(),"nat",List.of(),"mangle",List.of())));
        }
        var revisions=revisions();var writer=mock(NetworkWriterStateService.class);when(writer.observeLegacyFirewall()).thenReturn(models);var reply=bridge(revisions,writer).handle(frame());assertFalse(reply.has("error"),reply.toString());
        var artifact=new JsonObject();artifact.add("roles",NetworkRolesCommand.read(revisions));artifact.add("origin",reply.get("result"));
        Files.writeString(directory.resolve("java-origin-bridge.json"),artifact.toString()+"\n",StandardOpenOption.CREATE_NEW);verify(writer,never()).requireAgentQuiescent();
    }

      @Test void runtime_nat_types_override_only_runtime_projection_and_keep_stored_source_separate() throws Exception {
          var original=family(false);var props=new HashMap<>(original.modelProperties());
          props.put("firewall.nat","lan0,wan0,tcp,192.0.2.0/24,198.51.100.0/24,true,#;eth0,lan0,udp,198.51.100.0/24,192.0.2.0/24,false,#");
          var runtime=new LegacyFirewallFamily(original.family(),original.instanceId(),original.allowIcmp(),original.expectedRuleset(),original.managedRuleset(),props,original.automaticNat(),original.additionalRules(),List.of("PORT_FORWARDING","GENERIC"));
          var writer=mock(NetworkWriterStateService.class);when(writer.observeLegacyFirewall()).thenReturn(List.of(runtime,family(true)));
          var response=bridge(revisions(),writer).handle(frame());assertFalse(response.has("error"),response.toString());var result=response.getAsJsonObject("result");
          assertEquals("PORT_FORWARDING",result.getAsJsonObject("modelRules").getAsJsonArray("nat").get(0).getAsJsonObject().get("ruleType").getAsString());
          assertEquals("GENERIC",result.getAsJsonObject("modelRules").getAsJsonArray("nat").get(1).getAsJsonObject().get("ruleType").getAsString());
          assertEquals(0,result.getAsJsonObject("storedFirewall").getAsJsonObject("rules").getAsJsonArray("nat").size());
          assertEquals(2,result.getAsJsonArray("families").get(0).getAsJsonObject().getAsJsonArray("runtimeNatRuleTypes").size());verify(writer,never()).requireAgentQuiescent();
          var broken=new LegacyFirewallFamily(original.family(),original.instanceId(),false,original.expectedRuleset(),original.managedRuleset(),props,original.automaticNat(),original.additionalRules(),List.of("IP_FORWARDING"));
          when(writer.observeLegacyFirewall()).thenReturn(List.of(broken,family(true)));assertEquals("CONFLICT",bridge(revisions(),writer).handle(frame()).get("error").getAsString());
          var wrongPrefix=new LegacyFirewallFamily(original.family(),original.instanceId(),false,original.expectedRuleset(),original.managedRuleset(),props,original.automaticNat(),original.additionalRules(),List.of("PORT_FORWARDING","GENERIC"),List.of(24));
          when(writer.observeLegacyFirewall()).thenReturn(List.of(wrongPrefix,family(true)));assertEquals("CONFLICT",bridge(revisions(),writer).handle(frame()).get("error").getAsString());
          assertThrows(IllegalArgumentException.class,()->new LegacyFirewallFamily(original.family(),original.instanceId(),false,original.expectedRuleset(),original.managedRuleset(),props,original.automaticNat(),original.additionalRules(),List.of("PORT_FORWARDING","GENERIC"),List.of(33)));
      }
}
