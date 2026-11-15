package org.eclipse.kura.management.bridge;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.eclipse.kura.configuration.ConfigurationRevisionService;
import org.eclipse.kura.net.transaction.NetworkWriterStateService;

/** Registered original writer model. Text is source data,never a restore command. */
final class LegacyFirewallOrigin {
    private LegacyFirewallOrigin() { }
    static JsonObject read(ConfigurationRevisionService revisions,NetworkWriterStateService writer,
            String revision,BooleanSupplier stillRegistered) throws org.eclipse.kura.KuraException {
        if(revisions==null||writer==null)throw new UnsupportedOperationException("UNSUPPORTED: original writer source");
        var roles=NetworkRolesCommand.read(revisions);
        require(roles.get("revision").getAsString().equals(revision),"network source revision changed");
        var before=writer.observeLegacyFirewall();validate(before);
        var stored=LegacyFirewallSource.read(revisions,revision);
        var after=writer.observeLegacyFirewall();validate(after);
        require(before.equals(after)&&roles.equals(NetworkRolesCommand.read(revisions))&&stillRegistered.getAsBoolean(),
                "registered writer model/CM source changed during observation");
        var result=new JsonObject();result.addProperty("schemaVersion",1);
        result.addProperty("sourceKind","legacy.writer.model.v1");result.addProperty("networkRevision",revision);
        result.addProperty("kernelObserved",false);result.add("storedFirewall",stored);
        result.add("families",new Gson().toJsonTree(before));
        result.add("modelRules",LegacyFirewallSource.modelRules(before));
        if(result.toString().getBytes(StandardCharsets.UTF_8).length>1024*1024-4096)
            throw new IllegalStateException("RESOURCE_EXHAUSTED: original writer source");
        return result;
    }
    private static void validate(List<NetworkWriterStateService.LegacyFirewallFamily> families) {
        require(families!=null&&families.size()==2,"complete original writer families");
        for(int i=0;i<2;i++) {
            var family=families.get(i);require(family!=null&&family.family().equals(i==0?"ipv4":"ipv6"),"fixed writer family order");
            var id=UUID.fromString(family.instanceId());require(!id.equals(new UUID(0,0))&&id.toString().equals(family.instanceId()),"original model instance");
            for(String text:List.of(family.expectedRuleset(),family.managedRuleset()))
                require(text.startsWith("*filter\n")&&text.endsWith("COMMIT\n")&&text.getBytes(StandardCharsets.UTF_8).length<=256*1024,
                        "complete bounded rendered model");
            require(family.additionalRules().keySet().equals(Set.of("filter","nat","mangle")),"fixed additional-rule scopes");
            for(var rows:family.additionalRules().values()) {
                require(rows.size()<=4096,"bounded additional rows");
                for(String row:rows)require(row!=null&&!row.isEmpty()&&row.length()<=16384&&row.chars().noneMatch(Character::isISOControl),"single-line additional source");
            }
            require(family.automaticNat().size()<=4096,"bounded automatic NAT source");
        }
    }
    private static void require(boolean condition,String reason) {
        if(!condition)throw new IllegalStateException("CONFLICT: "+reason);
    }
}
