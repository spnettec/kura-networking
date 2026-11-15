/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ConfigurationRevisionService;

/** Original stored CM rules only. This is neither backend policy nor rule ownership. */
final class LegacyFirewallSource {
    static final Set<String> PIDS=Set.of(NetworkRolesCommand.V4,NetworkRolesCommand.V6);
    private static final String SAFETY_V4="22,tcp,,,,,,#;443,tcp,,,,,,#;";
    private LegacyFirewallSource() { }

    static JsonObject read(ConfigurationRevisionService revisions,String networkRevision) throws KuraException {
        text(networkRevision,512);checkNetwork(revisions,networkRevision);
        var before=revisions.readStoredRevisionViews(PIDS);
        var result=project(networkRevision,before);
        var after=revisions.readStoredRevisionViews(PIDS);
        require(after!=null && after.keySet().equals(PIDS),"CONFLICT: stored firewall cohort missing");
        for(String pid:PIDS) {
            require(after.get(pid)!=null && before.get(pid).present()==after.get(pid).present()
                && before.get(pid).revision().equals(after.get(pid).revision()),"CONFLICT: stored firewall source changed");
        }
        require(result.equals(project(networkRevision,after)),"CONFLICT: stored firewall values changed");
        checkNetwork(revisions,networkRevision);return result;
    }
    private static void checkNetwork(ConfigurationRevisionService revisions,String expected) throws KuraException {
        require(revisions!=null,"UNSUPPORTED: stored configuration source unavailable");
        var read=revisions.readRevision(NetworkRolesCommand.PID);
        require(read!=null && read.configuration()!=null && NetworkRolesCommand.PID.equals(read.configuration().getPid())
            && expected.equals(read.revision()),"CONFLICT: original network source changed");
    }
    static JsonObject project(String networkRevision,Map<String,ConfigurationRevisionService.StoredReadView> views) {
        text(networkRevision,512);
        require(views!=null && views.keySet().equals(PIDS),"CONFLICT: complete stored firewall cohort required");
        JsonArray input=new JsonArray(),forward=new JsonArray(),nat=new JsonArray(),families=new JsonArray();
        family(views.get(NetworkRolesCommand.V4),false,input,forward,nat,families);
        family(views.get(NetworkRolesCommand.V6),true,input,forward,nat,families);
        JsonObject rules=rules(input,forward,nat);
        JsonObject result=new JsonObject();result.addProperty("schemaVersion",1);result.addProperty("sourceKind","stored.cm.rules.v1");
        result.addProperty("networkRevision",networkRevision);result.add("families",families);result.add("rules",rules);
        result.addProperty("backendPolicyObserved",false);
        require(result.toString().getBytes(StandardCharsets.UTF_8).length<=512*1024,"RESOURCE_EXHAUSTED: stored firewall source size");
        return result;
    }
    private static void family(ConfigurationRevisionService.StoredReadView view,boolean v6,JsonArray input,
            JsonArray forward,JsonArray nat,JsonArray families) {
        String pid=v6?NetworkRolesCommand.V6:NetworkRolesCommand.V4;
        require(view!=null && view.configuration()!=null && pid.equals(view.configuration().getPid())
            && view.revision()!=null && view.revision().matches("stored:[0-9a-f]{64}"),"CONFLICT: original stored firewall identity");
        Map<String,Object> values=view.configuration().getConfigurationProperties();
        require(values!=null && (view.present() || values.isEmpty()),"CONFLICT: original CM presence");
        String prefix=v6?"firewall.ipv6.":"firewall.";
        Set<String> allowed=Set.of(prefix+"open.ports",prefix+"port.forwarding",prefix+"nat");
        JsonObject raw=new JsonObject();
        for(var entry:values.entrySet()) {
            String key=entry.getKey();
            require(key!=null,"UNSUPPORTED: stored firewall property name");
            if(Set.of("service.pid","kura.service.pid").contains(key)) {
                require(pid.equals(entry.getValue()),"CONFLICT: stored singleton PID alias");continue;
            }
            require(allowed.contains(key) && entry.getValue() instanceof String,"UNSUPPORTED: stored firewall property");
            String value=(String)entry.getValue();
            require(value.length()<=65536 && value.chars().allMatch(c->c>=0x21 && c<=0x7e),
                "UNSUPPORTED: stored firewall rule text");raw.addProperty(key,value);
        }
        JsonArray defaults=new JsonArray();
        for(String key:List.of("open.ports","port.forwarding","nat"))if(!values.containsKey(prefix+key))defaults.add(prefix+key);
        JsonObject row=new JsonObject();row.addProperty("pid",pid);row.addProperty("revision",view.revision());
        row.addProperty("present",view.present());row.add("properties",raw);row.add("defaultedProperties",defaults);families.add(row);
        parseProperties(values,v6,input,forward,nat);
    }
    static JsonObject modelRules(Map<String,String> v4,Map<String,String> v6) {
        JsonArray input=new JsonArray(),forward=new JsonArray(),nat=new JsonArray();
        for(boolean ipv6:List.of(false,true)) {
            var values=ipv6?v6:v4;String prefix=ipv6?"firewall.ipv6.":"firewall.";
            require(values!=null&&values.keySet().equals(Set.of(prefix+"open.ports",prefix+"port.forwarding",prefix+"nat")),"CONFLICT: complete original model properties");
            for(String text:values.values())require(text!=null&&text.length()<=65536&&text.chars().allMatch(c->c>=0x21&&c<=0x7e),"UNSUPPORTED: model rule properties");
            parseProperties(values,ipv6,input,forward,nat);
        }
        return rules(input,forward,nat);
    }
    /** Stored-property syntax omits runtime chain type. Only the actual writer
     * observer's ordered evidence may supply it; CM remains a separate input. */
    static JsonObject modelRules(java.util.List<org.eclipse.kura.net.transaction.NetworkWriterStateService.LegacyFirewallFamily> families) {
        require(families.size()==2,"CONFLICT: complete model families");
        var result=modelRules(families.get(0).modelProperties(),families.get(1).modelProperties());
        for(var family:families) {
            var prefixes=family.runtimePortForwardDestinationPrefixes();
            if(prefixes!=null)require(prefixes.size()==result.getAsJsonArray("portForward").asList().stream()
                    .map(JsonElement::getAsJsonObject).filter(row->family.family().equals(row.get("family").getAsString())).count(),
                    "CONFLICT: runtime destination prefix count differs from model properties");
            var types=family.runtimeNatRuleTypes();if(types==null)continue;
            var rows=result.getAsJsonArray("nat").asList().stream().map(JsonElement::getAsJsonObject)
                    .filter(row->family.family().equals(row.get("family").getAsString())).toList();
            require(rows.size()==types.size(),"CONFLICT: runtime NAT type count differs from model properties");
            for(int index=0;index<types.size();index++) {
                require(Set.of("GENERIC","IP_FORWARDING","PORT_FORWARDING").contains(types.get(index)),"CONFLICT: runtime NAT type");
                rows.get(index).addProperty("ruleType",types.get(index));
            }
        }
        return result;
    }
    private static JsonObject rules(JsonArray input,JsonArray forward,JsonArray nat) {
        // Validate target representation using the existing structured codec.
        // These validation-only policies are removed;CM does not attest ICMP,
        // current backend policies,automatic NAT or arbitrary kernel rules.
        JsonObject validation=new JsonObject();validation.addProperty("schemaVersion",3);
        for(String family:List.of("ipv4","ipv6")) {
            JsonObject policy=new JsonObject();policy.addProperty("inputPolicy","drop");policy.addProperty("forwardPolicy","drop");
            policy.addProperty("allowIcmp",false);validation.add(family,policy);
        }
        validation.add("input",input);validation.add("portForward",forward);validation.add("nat",nat);
        JsonObject rules;
        try { rules=KuraFirewallCandidate.decode(validation).toJson(); }
        catch(RuntimeException e) { throw new IllegalArgumentException("UNSUPPORTED: stored firewall rule representation",e); }
        rules.remove("schemaVersion");rules.remove("ipv4");rules.remove("ipv6");
        return rules;
    }
    private static void parseProperties(Map<String,? extends Object> values,boolean v6,JsonArray input,JsonArray forward,JsonArray nat) {
        String prefix=v6?"firewall.ipv6.":"firewall.";
        String opens=(String)(values.containsKey(prefix+"open.ports")?values.get(prefix+"open.ports"):v6?"":SAFETY_V4);
        for(String[] clause:clauses(opens,8)) {
            JsonObject rule=base(v6);rule.addProperty("protocol",transport(clause[1]));rule.add("ports",ports(clause[0]));
            legacyNetwork(rule,clause[2],v6);optional(rule,"inputInterface",clause[3]);
            optional(rule,"excludedInterface",clause[4]);optional(rule,"sourceMac",clause[5]);
            optionalPorts(rule,clause[6]);input.add(rule);
        }
        for(String[] clause:clauses((String)(values.containsKey(prefix+"port.forwarding")?values.get(prefix+"port.forwarding"):""),11)) {
            JsonObject rule=base(v6);rule.addProperty("inputInterface",iface(clause[0]));rule.addProperty("outputInterface",iface(clause[1]));
            literal(clause[2],v6);rule.addProperty("address",clause[2]);rule.addProperty("protocol",transport(clause[3]));
            rule.addProperty("inPort",port(clause[4]));rule.addProperty("outPort",port(clause[5]));
            rule.addProperty("masquerade",bool(clause[6]));legacyNetwork(rule,clause[7],v6);
            optional(rule,"sourceMac",clause[8]);optionalPorts(rule,clause[9]);forward.add(rule);
        }
        for(String[] clause:clauses((String)(values.containsKey(prefix+"nat")?values.get(prefix+"nat"):""),7)) {
            JsonObject rule=base(v6);rule.addProperty("inputInterface",iface(clause[0]));rule.addProperty("outputInterface",iface(clause[1]));
            if(clause[2].isEmpty())rule.add("protocol",JsonNull.INSTANCE);
            else if(clause[2].matches("[0-9]{1,3}")) {
                int number=Integer.parseInt(clause[2]);require(number<=255,"UNSUPPORTED: NAT protocol number");
                // iptables -p 0 means all,not the IP protocol-number-zero match.
                // https://ipset.netfilter.org/iptables.man.html (PARAMETERS).
                if(number==0)rule.addProperty("protocol","all");else rule.addProperty("protocol",number);
            }else rule.addProperty("protocol","ipv6-icmp".equals(clause[2])?"icmpv6":clause[2]);
            optionalPrefix(rule,"source",clause[3],v6);optionalPrefix(rule,"destination",clause[4],v6);
            rule.addProperty("masquerade",bool(clause[5]));rule.addProperty("automatic",false);rule.addProperty("ruleType","IP_FORWARDING");nat.add(rule);
        }
        require(input.size()+forward.size()+nat.size()<=256,"RESOURCE_EXHAUSTED: stored firewall rule count");
    }
    private static List<String[]> clauses(String value,int fields) {
        if(value.isEmpty())return List.of();
        String[] parts=value.split(";",-1);int count=parts.length;
        if(parts[count-1].isEmpty())count--;
        require(count<=256,"RESOURCE_EXHAUSTED: stored firewall clauses");List<String[]> result=new ArrayList<>();
        for(int i=0;i<count;i++) {
            String[] tokens=parts[i].split(",",-1);
            require(tokens.length==fields && "#".equals(tokens[fields-1]),"UNSUPPORTED: malformed stored firewall clause");result.add(tokens);
        }
        return result;
    }
    private static JsonObject base(boolean v6) {var row=new JsonObject();row.addProperty("family",v6?"ipv6":"ipv4");return row;}
    private static String transport(String value) {require(Set.of("tcp","udp").contains(value),"UNSUPPORTED: stored transport");return value;}
    private static boolean bool(String value) {
        require("true".equalsIgnoreCase(value) || "false".equalsIgnoreCase(value),"UNSUPPORTED: stored Boolean");
        return Boolean.parseBoolean(value);
    }
    private static int port(String value) {
        require(value.matches("[0-9]{1,5}"),"UNSUPPORTED: stored port");int number=Integer.parseInt(value);
        require(number>0 && number<=65535,"UNSUPPORTED: stored port bounds");return number;
    }
    private static JsonObject ports(String value) {
        String[] parts=value.split(":",-1);require(parts.length==1 || parts.length==2,"UNSUPPORTED: stored port range");
        int first=port(parts[0]),last=port(parts[parts.length-1]);require(first<=last,"UNSUPPORTED: stored port range order");
        JsonObject result=new JsonObject();result.addProperty("first",first);result.addProperty("last",last);return result;
    }
    private static void optionalPorts(JsonObject row,String value) {if(!value.isEmpty())row.add("sourcePorts",ports(value));}
    private static String iface(String value) {return value.isEmpty()?"+":value;}
    private static void optional(JsonObject row,String key,String value) {if(!value.isEmpty())row.addProperty(key,value);}
    private static void optionalPrefix(JsonObject row,String key,String value,boolean v6) {
        if(value.isEmpty())return;String[] parts=value.split("/",-1);require(parts.length<=2,"UNSUPPORTED: stored prefix");
        literal(parts[0],v6);
        if(parts.length==2) {require(parts[1].matches("[0-9]{1,3}") && Integer.parseInt(parts[1])<=(v6?128:32),"UNSUPPORTED: stored prefix length");}
        row.addProperty(key,value);
    }
    private static void legacyNetwork(JsonObject row,String value,boolean v6) {
        require(value.isEmpty() || value.split("/",-1).length==2,"UNSUPPORTED: stored network mask required");
        optionalPrefix(row,"source",value,v6);
    }
    private static void literal(String value,boolean v6) {
        require(v6?value.contains(":") && value.matches("[0-9a-fA-F:.]+")
            :value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"),"UNSUPPORTED: literal stored IP address required");
    }
    private static void text(String value,int limit) {require(value!=null && !value.isEmpty() && value.length()<=limit
        && value.chars().allMatch(c->c>=0x21 && c<=0x7e),"CONFLICT: original source revision");}
    private static void require(boolean condition,String reason) {if(!condition)throw new IllegalArgumentException(reason);}
}
