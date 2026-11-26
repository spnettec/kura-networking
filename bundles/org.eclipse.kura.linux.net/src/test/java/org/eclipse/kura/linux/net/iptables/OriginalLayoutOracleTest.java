package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.nio.file.*;
import java.util.*;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.firewall.RuleType;
import org.junit.jupiter.api.Test;

/** Actual pure Java renderer cases, not host firewall operations. */
class OriginalLayoutOracleTest {
 @Test void generatedCasesKeepRuntimePrefixesAndAllNatTypesWithoutAnExecutor() throws Exception {
  String output=System.getProperty("yofc.original.layout.oracle");
  for(int variant=0;variant<3;variant++)for(boolean six:List.of(false,true)) {
   String source=six?"2001:db8:1::":"192.0.2.0",destination=six?"2001:db8:2::":"198.51.100.0",target=six?"2001:db8:2::8":"198.51.100.8";
   int prefix=six?64:24,maximum=six?128:32;
   var local=new LinkedHashSet<LocalRule>();var forward=new LinkedHashSet<PortForwardRule>();var automatic=new LinkedHashSet<NATRule>();var manual=new LinkedHashSet<NATRule>();
   if(variant!=1) {
    local.add(new LocalRule("5480:5483","udp",new NetworkPair<>(IPAddress.parseHostAddress(source),(short)prefix),"eth+",null,"02:11:22:33:44:55","1000:1003"));
    local.add(new LocalRule(5500+variant,"tcp",new NetworkPair<>(IPAddress.parseHostAddress(source),(short)prefix),null,"ghost+",null,"2000:2003"));
    forward.add(new PortForwardRule().inboundIface("eth0").outboundIface("lan0").protocol("tcp").inPort(15400).outPort(2450).address(target).addressMask(prefix).masquerade(true)
      .permittedNetwork(source).permittedNetworkMask(prefix).permittedMAC("02:aa:bb:cc:dd:ee").sourcePortRange("3000:3003"));
    if(variant==2)forward.add(new PortForwardRule().inboundIface("wan0").outboundIface("lan0").protocol("udp").inPort(15401).outPort(2451).address(target).addressMask(maximum).masquerade(false)
      .permittedNetwork(six?"::":"0.0.0.0").permittedNetworkMask(prefix));
    automatic.add(new NATRule("lan0","wan0",true,RuleType.GENERIC));automatic.add(new NATRule("eth0","wan0",false,RuleType.GENERIC));
    for(RuleType type:RuleType.values())manual.add(new NATRule("lan0","wan0",null,source+"/"+prefix,destination+"/"+prefix,true,type));
    manual.add(new NATRule("eth0","lan0","50",destination+"/"+prefix,source+"/"+prefix,false,RuleType.IP_FORWARDING));
    manual.add(new NATRule("eth0","wan0","all",(six?"::":"0.0.0.0")+"/"+prefix,destination+"/"+prefix,true,RuleType.GENERIC));
    manual.add(new NATRule("lan0","eth0",six?"ipv6-icmp":"icmp",source+"/"+prefix,null,true,RuleType.PORT_FORWARDING));
   }
   var executor=mock(CommandExecutorService.class);boolean icmp=variant!=1;
   IptablesConfig model=six?new IptablesConfigIPv6(local,forward,automatic,manual,icmp,executor):new IptablesConfig(local,forward,automatic,manual,icmp,executor);
   String rendered=model.renderKuraChains();assertFalse(rendered.contains(" -m all"));assertFalse(rendered.contains(" -m 50"));assertFalse(rendered.contains("-p null"));
   if(variant!=1) {assertTrue(rendered.contains(" -d "+target+"/"+prefix));assertTrue(rendered.contains(" -s "+source+"/"+prefix));}
   verifyNoInteractions(executor);
   var backend=mock(IptablesConfig.class);when(backend.getLocalRules()).thenReturn(local);when(backend.getPortForwardRules()).thenReturn(forward);when(backend.getAutoNatRules()).thenReturn(automatic);when(backend.getNatRules()).thenReturn(manual);
   var observer=new LegacyFirewallModelSourceTest.Model(backend);observer.initialize();observer.allowIcmp=icmp;clearInvocations(backend);
   var observed=FirewallOwnership.observeLegacyState(()->observer.observeModel(six?"ipv6":"ipv4"));
   assertEquals(rendered,observed.managedRuleset());assertEquals(forward.stream().map(PortForwardRule::originalDestinationPrefix).toList(),observed.runtimePortForwardDestinationPrefixes());
   assertEquals(manual.stream().map(row->row.getRuleType().name()).toList(),observed.runtimeNatRuleTypes());verifyNoInteractions(backend);
   if(output!=null) {
    Path dir=Path.of(output);Files.createDirectories(dir);String stem="case"+variant+"-"+(six?"ip6":"ip");
    Files.writeString(dir.resolve(stem+".save"),rendered,StandardOpenOption.CREATE_NEW);
    var props=new Properties();props.putAll(observed.modelProperties());
    props.setProperty("instanceId",observed.instanceId());props.setProperty("allowIcmp",Boolean.toString(icmp));
    props.setProperty("runtimeNatRuleTypes",String.join(",",observed.runtimeNatRuleTypes()));
    props.setProperty("runtimePortForwardDestinationPrefixes",String.join(",",observed.runtimePortForwardDestinationPrefixes().stream().map(Object::toString).toList()));
    try(var stream=Files.newOutputStream(dir.resolve(stem+".xml"),StandardOpenOption.CREATE_NEW)){props.storeToXML(stream,"Pure original layout oracle");}
   }
  }
 }
}
