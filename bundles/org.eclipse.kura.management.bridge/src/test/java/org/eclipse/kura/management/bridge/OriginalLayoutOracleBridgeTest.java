package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.nio.file.*;
import java.util.*;
import com.google.gson.*;
import org.eclipse.kura.net.transaction.NetworkWriterStateService;
import org.eclipse.kura.net.transaction.NetworkWriterStateService.LegacyFirewallFamily;
import org.junit.jupiter.api.Test;

class OriginalLayoutOracleBridgeTest {
 @Test void actualPrimaryRendererCasesCrossTheModelCodecWithIndependentRuntimeMetadata() throws Exception {
  String output=System.getProperty("yofc.original.layout.oracle");if(output==null)return;Path dir=Path.of(output);JsonArray cases=new JsonArray();
  for(int variant=0;variant<3;variant++) {
   var families=new ArrayList<LegacyFirewallFamily>();
   for(boolean six:List.of(false,true)) {
    String stem="case"+variant+"-"+(six?"ip6":"ip"),prefix=six?"firewall.ipv6.":"firewall.";var properties=new Properties();
    try(var input=Files.newInputStream(dir.resolve(stem+".xml"))){properties.loadFromXML(input);}
    var values=new HashMap<String,String>();for(String suffix:List.of("open.ports","port.forwarding","nat"))values.put(prefix+suffix,properties.getProperty(prefix+suffix));
    String raw=Files.readString(dir.resolve(stem+".save"));String types=properties.getProperty("runtimeNatRuleTypes"),masks=properties.getProperty("runtimePortForwardDestinationPrefixes");
    var automatic=variant==1?List.<NetworkWriterStateService.AutomaticNat>of():List.of(new NetworkWriterStateService.AutomaticNat("lan0","wan0",true),new NetworkWriterStateService.AutomaticNat("eth0","wan0",false));
    families.add(new LegacyFirewallFamily(six?"ipv6":"ipv4",properties.getProperty("instanceId"),Boolean.parseBoolean(properties.getProperty("allowIcmp")),raw,raw,values,automatic,
      Map.of("filter",List.of(),"nat",List.of(),"mangle",List.of()),types.isEmpty()?List.of():List.of(types.split(",")),masks.isEmpty()?List.of():Arrays.stream(masks.split(",")).map(Integer::valueOf).toList()));
   }
   var revisions=LegacyFirewallOriginTest.revisions();var writer=mock(NetworkWriterStateService.class);when(writer.observeLegacyFirewall()).thenReturn(families);
   var reply=LegacyFirewallOriginTest.bridge(revisions,writer).handle(LegacyFirewallOriginTest.frame());assertFalse(reply.has("error"),reply.toString());
   var value=new JsonObject();value.addProperty("case",variant);value.add("roles",NetworkRolesCommand.read(revisions));value.add("origin",reply.get("result"));cases.add(value);
   verify(writer,never()).requireAgentQuiescent();
  }
  var result=new JsonObject();result.addProperty("schemaVersion",1);result.addProperty("scope","pure actual Java renderer and model codec;synthetic provider;not kernel authority");result.add("cases",cases);
  Files.writeString(dir.resolve("oracle-models.json"),result.toString()+"\n",StandardOpenOption.CREATE_NEW);
 }
}
