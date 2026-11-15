/* Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.*;
import java.util.*;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.net.NetInterfaceType;
import org.eclipse.kura.net.NetInterfaceStatus;
import org.eclipse.kura.net.firewall.FirewallConfigurationService;
import org.eclipse.kura.net.firewall.FirewallConfigurationServiceIPv6;

/** Fixed-PID paired CM intent. This is not backend health or a writer lease. */
final class NetworkRolesCommand {
    static final String PID="org.eclipse.kura.net.admin.NetworkConfigurationService";
    static final String V4=FirewallConfigurationService.PID;
    static final String V6=FirewallConfigurationServiceIPv6.PID;
    static final Set<String> OWNER_PIDS=Set.of(PID,V4,V6);
    private NetworkRolesCommand() { }
    static JsonObject read(ConfigurationRevisionService revisions) throws org.eclipse.kura.KuraException {
        try {
            var read=revisions.readRevision(PID);
            require(read!=null,"paired role read missing");
            return project(read.configuration(),read.revision());
        } catch(ConfigurationRevisionService.Rejected rejected) {
            if(rejected.getReason()!=ConfigurationRevisionService.Reason.UNSUPPORTED)throw rejected;
            // Reserved confirmed profiles forbid generic revisions. Read the
            // actual complete Core cohort instead;never invent a CM fallback.
            return owner(revisions).getAsJsonObject("roles").deepCopy();
        }
    }
    /** Only the Core's actual reserved external-owner reader may supply this. */
    static JsonObject owner(ConfigurationRevisionService revisions) throws org.eclipse.kura.KuraException {
        Map<String,ComponentConfiguration> cohort=revisions.readExternalConfirmedConfigurations(OWNER_PIDS);
        require(cohort!=null && cohort.keySet().equals(OWNER_PIDS),"complete external owner cohort");
        ComponentConfiguration confirmed=cohort.get(PID);
        require(confirmed!=null && PID.equals(confirmed.getPid()),"external owner identity");
        var properties=confirmed.getConfigurationProperties();require(properties!=null,"external owner properties");
        String operation=metadata(properties,"nm.delegation.operationId",36);
        var id=UUID.fromString(operation);require(!id.equals(new UUID(0,0)) && id.toString().equals(operation),"external owner operation");
        String plan=metadata(properties,"nm.delegation.planSha256",64);
        String mirror=metadata(properties,"nm.delegation.mirrorSha256",64);
        require(plan.matches("[0-9a-f]{64}") && mirror.matches("[0-9a-f]{64}"),"external owner digests");
        String revision=metadata(properties,"nm.delegation.confirmedRevision",512);
        JsonObject firewall=firewall(cohort.get(V4),cohort.get(V6));
        var result=new JsonObject();result.addProperty("schemaVersion",2);result.addProperty("pid",PID);
        result.addProperty("operationId",operation);result.addProperty("planSha256",plan);result.addProperty("mirrorSha256",mirror);
        result.add("roles",project(confirmed,revision));result.add("firewall",firewall);return result;
    }
    private static JsonObject firewall(ComponentConfiguration v4,ComponentConfiguration v6) {
        require(v4!=null && v6!=null && V4.equals(v4.getPid()) && V6.equals(v6.getPid()),"firewall owner identity");
        String revision=null,digest=null;
        for(var component:List.of(v4,v6)) {
            Map<String,Object> properties=component.getConfigurationProperties();require(properties!=null,"firewall owner properties");
            String nextRevision=metadata(properties,"firewall.agent.revision",20);
            require(nextRevision.matches("[1-9][0-9]{0,19}")
                && new java.math.BigInteger(nextRevision).bitLength()<=64,"firewall owner revision");
            String nextDigest=metadata(properties,"firewall.agent.sourceDigest",64);
            require(nextDigest.matches("[0-9a-f]{64}"),"firewall owner digest");
            require(revision==null || revision.equals(nextRevision) && digest.equals(nextDigest),"firewall families use different confirmed state");
            String prefix=component==v4?"firewall.":"firewall.ipv6.";
            for(String property:List.of("open.ports","port.forwarding","nat"))
                require(properties.get(prefix+property) instanceof String,"firewall rule property type");
            for(String property:List.of("input.policy","forward.policy"))
                require(properties.get(prefix+property) instanceof String
                    && Set.of("accept","drop").contains(properties.get(prefix+property)),"firewall policy property type");
            require(properties.get(prefix+"allow.icmp") instanceof Boolean,"firewall ICMP property type");
            revision=nextRevision;digest=nextDigest;
        }
        var result=new JsonObject();result.addProperty("schemaVersion",1);
        var pids=new JsonArray();pids.add(V4);pids.add(V6);result.add("pids",pids);
        result.addProperty("revision",revision);result.addProperty("sourceDigest",digest);return result;
    }
    private static String metadata(Map<String,Object> properties,String name,int limit) {
        Object value=properties.get(name);require(value instanceof String && text((String)value,limit),"external owner metadata");
        return (String)value;
    }
    static JsonObject project(ComponentConfiguration configuration,String revision) {
        require(configuration!=null && PID.equals(configuration.getPid()),"role component identity");
        require(text(revision,512),"role revision");
        var properties=configuration.getConfigurationProperties();require(properties!=null,"role properties");
        return project(properties,revision);
    }
    static JsonObject project(Map<String,Object> properties,String revision) {
        require(properties!=null && text(revision,512),"role properties/revision");
        properties=new HashMap<>(properties);
        Object configured=properties.get("net.interfaces");
        require(configured==null || configured instanceof String,"role interface list type");
        var names=new TreeSet<String>();
        if(configured!=null && !((String)configured).isEmpty()) {
            for(String name:((String)configured).split(",",-1)) {
                require(text(name,128) && names.add(name),"role interface identity");
            }
        }
        require(names.size()<=128,"role interface bounds");var rows=new JsonArray();
        for(String name:names) {
            String prefix="net.interface."+name;
            Object kind=properties.get(prefix+".type");require(kind instanceof String,"role interface type missing");
            NetInterfaceType.valueOf((String)kind);
            Object status=properties.get(prefix+".config.ip4.status");
            require(status==null || status instanceof String,"IPv4 role type");
            if(status!=null) {var parsed=NetInterfaceStatus.valueOf((String)status);require(parsed.name().startsWith("netIPv4"),"IPv4 role family");}
            Object nat=properties.get(prefix+".config.nat.enabled");require(nat==null || nat instanceof Boolean,"NAT role type");
            var row=new JsonObject();row.addProperty("id",name);row.addProperty("type",(String)kind);
            row.add("ipv4Status",status==null?JsonNull.INSTANCE:new JsonPrimitive((String)status));
            row.add("natEnabled",nat==null?JsonNull.INSTANCE:new JsonPrimitive((Boolean)nat));rows.add(row);
        }
        var result=new JsonObject();result.addProperty("schemaVersion",1);result.addProperty("pid",PID);
        result.addProperty("revision",revision);result.add("interfaces",rows);return result;
    }
    private static boolean text(String value,int limit) {
        return value!=null && !value.isEmpty() && value.length()<=limit && value.chars().allMatch(c->c>=0x21 && c<=0x7e);
    }
    private static void require(boolean condition,String reason) {
        if(!condition)throw new IllegalArgumentException("CONFLICT: "+reason);
    }
}
