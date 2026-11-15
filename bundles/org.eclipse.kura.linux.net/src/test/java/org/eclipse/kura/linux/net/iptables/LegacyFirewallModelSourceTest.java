package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.net.*;
import org.eclipse.kura.net.firewall.RuleType;
import org.junit.jupiter.api.Test;

class LegacyFirewallModelSourceTest {
    static final class Model extends AbstractLinuxFirewall {
        Model(IptablesConfig config){this.iptables=config;}
        @Override protected IPAddress getDefaultAddress(){return null;}
        @Override protected String getIpForwardFileName(){throw new AssertionError("observer must never write sysctl");}
    }
    @Test void initialized_original_model_is_copied_with_explicit_policy_auto_nat_and_all_additional_scopes_without_commands() throws Exception {
        var executor=mock(CommandExecutorService.class);var backend=mock(IptablesConfig.class);
        var model=new Model(backend);model.executorService=executor;
        assertThrows(UnsupportedOperationException.class,()->model.observeModel("ipv4"));verifyNoInteractions(executor,backend);
        when(backend.getLocalRules()).thenReturn(new LinkedHashSet<>());when(backend.getPortForwardRules()).thenReturn(new LinkedHashSet<>());
        when(backend.getAutoNatRules()).thenReturn(new LinkedHashSet<>());when(backend.getNatRules()).thenReturn(new LinkedHashSet<>());model.initialize();clearInvocations(backend);
        model.allowIcmp=false;model.localRules.add(new LocalRule(5400,"tcp",new NetworkPair<>(IP4Address.getDefaultAddress(),(short)0),"eth0",null,null,null));
        model.autoNatRules.add(new NATRule("lan0","wan0",false,RuleType.GENERIC));
        model.additionalFilterRules.add("-A input-kura -m comment --comment \"opaque #; foreign\" -j RETURN");
        model.additionalNatRules.add("-A postrouting-kura -o outside0 -j MASQUERADE");
        model.additionalMangleRules.add("-A prerouting-kura -j MARK --set-mark 9");
        var source=FirewallOwnership.observeLegacyState(()->model.observeModel("ipv4"));
        assertFalse(source.allowIcmp());assertEquals(1,source.automaticNat().size());assertFalse(source.automaticNat().get(0).masquerade());
        assertEquals("5400,tcp,0.0.0.0/0,eth0,,,,#",source.modelProperties().get("firewall.open.ports"));
        assertTrue(source.expectedRuleset().contains("-A input-kura -p tcp -s 0.0.0.0/0 -i eth0 --dport 5400 -j ACCEPT"));
        assertTrue(source.expectedRuleset().contains("--set-mark 9"));assertFalse(source.managedRuleset().contains("--set-mark 9"));
        assertEquals(Set.of("filter","nat","mangle"),source.additionalRules().keySet());assertTrue(source.expectedRuleset().contains(":INPUT DROP [0:0]"));
        var again=FirewallOwnership.observeLegacyState(()->model.observeModel("ipv4"));assertEquals(source,again);
        model.additionalMangleRules.clear();assertEquals(1,source.additionalRules().get("mangle").size());
        assertThrows(UnsupportedOperationException.class,()->source.modelProperties().put("secret","bad"));
        assertThrows(UnsupportedOperationException.class,()->source.additionalRules().get("mangle").clear());verifyNoInteractions(executor,backend);
        String output=System.getProperty("yofc.origin.fixture.root");
        if(output!=null){Path dir=Path.of(output);Files.createDirectories(dir);Files.writeString(dir.resolve("actual-v4-full.save"),source.expectedRuleset(),StandardOpenOption.CREATE_NEW);Files.writeString(dir.resolve("actual-v4-managed.save"),source.managedRuleset(),StandardOpenOption.CREATE_NEW);exportProperties(dir,"v4",source.modelProperties(),source.instanceId(),source.allowIcmp());}
    }
    @Test void an_existing_writer_lease_blocks_model_observation_before_its_callback() throws Exception {
        var entered=new CountDownLatch(1);var release=new CountDownLatch(1);var pool=Executors.newSingleThreadExecutor();
        try {
            var writer=pool.submit(()->{try(var ignored=FirewallOwnership.enterLegacy()){entered.countDown();assertTrue(release.await(5,TimeUnit.SECONDS));}return null;});
            assertTrue(entered.await(2,TimeUnit.SECONDS));assertThrows(FirewallOwnership.Refused.class,()->FirewallOwnership.observeLegacyState(()->{fail("in-flight writer is not a source");return null;}));
            release.countDown();writer.get(2,TimeUnit.SECONDS);
        }finally{release.countDown();pool.shutdownNow();}
    }
    @Test void ipv6_render_and_runtime_property_formatter_keep_the_correct_family() throws Exception {
        var locals=new LinkedHashSet<LocalRule>();locals.add(new LocalRule(8443,"tcp",new NetworkPair<>(IP6Address.getDefaultAddress(),(short)0),null,null,null,null));
        var config=new IptablesConfigIPv6(locals,Set.of(),Set.of(),Set.of(),true,null);String text=config.renderKuraChains();
        assertTrue(text.contains("-p ipv6-icmp"));assertFalse(text.contains("-p icmp "));assertTrue(text.contains("--dport 8443"));
        assertFalse(new IptablesConfigIPv6(locals,Set.of(),Set.of(),Set.of(),false,null).renderKuraChains().contains("-p ipv6-icmp"));
        var properties=LegacyFirewallModel.properties(true,locals,Set.of(),Set.of());assertEquals(Set.of("firewall.ipv6.open.ports","firewall.ipv6.port.forwarding","firewall.ipv6.nat"),properties.keySet());
        assertTrue(properties.get("firewall.ipv6.open.ports").startsWith("8443,tcp,"));
        String output=System.getProperty("yofc.origin.fixture.root");if(output!=null){Path dir=Path.of(output);Files.createDirectories(dir);Files.writeString(dir.resolve("actual-v6-managed.save"),text,StandardOpenOption.CREATE_NEW);exportProperties(dir,"v6",properties,"12345678-1234-4123-8123-123456789ab2",true);}
    }
    private static void exportProperties(Path directory,String family,Map<String,String> values,String instance,boolean icmp) throws Exception {
        var properties=new Properties();properties.putAll(values);properties.setProperty("instanceId",instance);properties.setProperty("allowIcmp",Boolean.toString(icmp));
        try(var output=Files.newOutputStream(directory.resolve("actual-"+family+"-model.xml"),StandardOpenOption.CREATE_NEW)){properties.storeToXML(output,"Test-only original model exchange");}
    }
    @Test void rich_native_raw_fixture_keeps_actual_mac_ranges_dnat_and_both_type_scopes() throws Exception {
        String output=System.getProperty("yofc.raw.fixture.root");
        for(boolean v6:List.of(false,true)) {
            String source=v6?"2001:db8:1::":"192.0.2.0",destination=v6?"2001:db8:2::":"198.51.100.0",target=v6?"2001:db8:2::8":"198.51.100.8";
            short prefix=(short)(v6?64:24);var address=IPAddress.parseHostAddress(source);
            var locals=new LinkedHashSet<LocalRule>();
            locals.add(new LocalRule("5480:5483","udp",new NetworkPair<>(address,prefix),"eth+",null,"02:11:22:33:44:55","1000:1003"));
            locals.add(new LocalRule(5500,"tcp",new NetworkPair<>(address,prefix),null,"ghost+",null,"2000:2003"));
            var forwards=new LinkedHashSet<PortForwardRule>();forwards.add(new PortForwardRule().inboundIface("eth0").outboundIface("lan0").protocol("tcp").inPort(15400).outPort(2450)
                .address(target).addressMask(prefix).masquerade(true).permittedNetwork(source).permittedNetworkMask(prefix).permittedMAC("02:aa:bb:cc:dd:ee").sourcePortRange("3000:3003"));
            var automatic=new LinkedHashSet<NATRule>();automatic.add(new NATRule("lan0","wan0",true,RuleType.GENERIC));automatic.add(new NATRule("eth0","wan0",false,RuleType.GENERIC));
            var manual=new LinkedHashSet<NATRule>();manual.add(new NATRule("lan0","wan0","tcp",source+"/"+prefix,destination+"/"+prefix,true,RuleType.IP_FORWARDING));
            manual.add(new NATRule("eth0","lan0","udp",destination+"/"+prefix,source+"/"+prefix,false,RuleType.PORT_FORWARDING));
            var executor=mock(CommandExecutorService.class);IptablesConfig config=v6?new IptablesConfigIPv6(locals,forwards,automatic,manual,true,executor):new IptablesConfig(locals,forwards,automatic,manual,true,executor);
            String rendered=config.renderKuraChains();var values=LegacyFirewallModel.properties(v6,locals,forwards,manual);
            assertTrue(rendered.contains("--mac-source 02:11:22:33:44:55"));assertTrue(rendered.contains("--dport 5480:5483"));
            assertTrue(rendered.contains("-A forward-kura-ipf -s "));assertTrue(rendered.contains("-A forward-kura-pf -s "));assertTrue(rendered.contains("--to-destination "+(v6?"["+target+"]":target)+":2450"));verifyNoInteractions(executor);
            if(output!=null) {Path dir=Path.of(output);Files.createDirectories(dir);String stem=v6?"v6":"v4";
                Files.writeString(dir.resolve("actual-"+stem+"-managed.save"),rendered,StandardOpenOption.CREATE_NEW);
                Files.writeString(dir.resolve("actual-"+stem+"-full.save"),rendered,StandardOpenOption.CREATE_NEW);
                exportProperties(dir,stem,values,v6?"12345678-1234-4123-8123-123456789cb2":"12345678-1234-4123-8123-123456789cb1",true);
            }
        }
    }
    @Test void compressed_ipv6_dnat_targets_are_not_discarded_by_literal_normalization() {
        var rule=new NatPreroutingChainRule();
        for(String literal:List.of("2001:db8::8","::1","2001:db8:0:0:0:0:0:8"))assertEquals("["+literal+"]",rule.getIPAddress(literal));
        assertEquals("[2001:db8::8]",rule.getIPAddress("[2001:db8::8]"));
        assertEquals("192.0.2.8",rule.getIPAddress("192.0.2.8"));
    }

      @Test void runtime_nat_chain_types_are_not_deduplicated_or_inferred_from_stored_properties() throws Exception {
          var ipf=new NATRule("lan0","wan0","tcp","192.0.2.0/24","198.51.100.0/24",true,RuleType.IP_FORWARDING);
          var pf=new NATRule("lan0","wan0","tcp","192.0.2.0/24","198.51.100.0/24",true,RuleType.PORT_FORWARDING);
          var generic=new NATRule("lan0","wan0","tcp","192.0.2.0/24","198.51.100.0/24",true,RuleType.GENERIC);
          var rules=new LinkedHashSet<NATRule>(List.of(ipf,pf,generic));assertEquals(3,rules.size());
          assertNotEquals(ipf,pf);assertEquals(ipf,new NATRule("lan0","wan0","tcp","192.0.2.0/24","198.51.100.0/24",true,RuleType.IP_FORWARDING));
          var unspecified=new NATRule("lan0","wan0","tcp","192.0.2.0/24","198.51.100.0/24",true,null);
          assertEquals(generic,unspecified);assertEquals(generic.hashCode(),unspecified.hashCode());
          var backend=mock(IptablesConfig.class);when(backend.getLocalRules()).thenReturn(new LinkedHashSet<>());
          when(backend.getPortForwardRules()).thenReturn(new LinkedHashSet<>());when(backend.getAutoNatRules()).thenReturn(new LinkedHashSet<>());when(backend.getNatRules()).thenReturn(rules);
          var model=new Model(backend);model.initialize();clearInvocations(backend);
          var source=FirewallOwnership.observeLegacyState(()->model.observeModel("ipv4"));
          assertEquals(List.of("IP_FORWARDING","PORT_FORWARDING","GENERIC"),source.runtimeNatRuleTypes());
          assertThrows(UnsupportedOperationException.class,()->source.runtimeNatRuleTypes().add("GENERIC"));
          assertTrue(source.managedRuleset().contains("-A forward-kura-ipf -s 192.0.2.0/24"));
          assertTrue(source.managedRuleset().contains("-A forward-kura-pf -s 192.0.2.0/24"));
          assertTrue(source.managedRuleset().contains("-A forward-kura -s 192.0.2.0/24"));
          verifyNoInteractions(backend);
      }

      @Test void absent_protocol_never_discards_nat_predicates_or_emits_a_null_module() throws Exception {
          for(boolean six:List.of(false,true))for(RuleType type:RuleType.values()) {
              String source=six?"2001:db8:1::/64":"192.0.2.0/24",destination=six?"2001:db8:2::/64":"198.51.100.0/24";
              var post=new NATRule("lan0","wan0",null,source,destination,true,type).getNatPostroutingChainRule();
              assertTrue(post.toString().contains(" -s "+source),post.toString());assertTrue(post.toString().contains(" -d "+destination),post.toString());
              assertFalse(post.toString().contains(" -p "));assertFalse(post.toString().contains("null"));
              String zero=six?"::/64":"0.0.0.0/24";
              assertTrue(new NATRule("lan0","wan0","tcp",zero,destination,true,type).getNatPostroutingChainRule().toString().contains(" -s "+zero));
              assertEquals("",new NATRule("lan0","wan0",null,source,destination,false,type).getNatPostroutingChainRule().toString());
          }
          for(String protocol:List.of("all","0","50","icmp","ipv6-icmp")) {
              String text=new NATRule("lan0","wan0",protocol,null,null,true,RuleType.GENERIC).getFilterForwardChainRule().toStrings().get(0);
              assertFalse(text.contains(" -m "+protocol),text);
          }
          for(String protocol:List.of("tcp","udp"))assertTrue(new NATRule("lan0","wan0",protocol,null,null,true,RuleType.GENERIC).getFilterForwardChainRule().toStrings().get(0).contains(" -m "+protocol));
          for(boolean six:List.of(false,true)) {
              String source=six?"::":"0.0.0.0";int prefix=six?64:24;
              String text=new NatPreroutingChainRule().inputInterface("wan0").protocol("tcp").externalPort(443).internalPort(8443)
                  .dstIpAddress(six?"2001:db8::8":"192.0.2.8").permittedNetwork(source).permittedNetworkMask(prefix).type(RuleType.PORT_FORWARDING).toString();
              assertTrue(text.contains(" -s "+source+"/"+prefix),text);
          }
      }
}
