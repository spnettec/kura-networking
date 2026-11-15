package org.eclipse.kura.management.bridge;

import static org.junit.jupiter.api.Assertions.*;

import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetProtocol;
import org.eclipse.kura.net.NetworkPair;
import org.eclipse.kura.net.firewall.*;
import org.eclipse.kura.management.bridge.KuraFirewallCandidate.FamilyPolicy;
import org.eclipse.kura.management.bridge.KuraFirewallCandidate.Policy;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

class KuraFirewallCandidateTest {
    private static final FamilyPolicy CLOSED = new FamilyPolicy(Policy.drop, Policy.drop, false);
    private static IP4Address v4(String s) throws Exception { return (IP4Address) IPAddress.parseHostAddress(s); }
    private static IP6Address v6(String s) throws Exception { return (IP6Address) IPAddress.parseHostAddress(s); }

    static JsonObject completeCandidate() throws Exception {
        FirewallConfiguration four = new FirewallConfiguration();
        four.addConfig(new FirewallOpenPortConfigIP4.FirewallOpenPortConfigIP4Builder()
                .withPortRange("18080:18082").withProtocol(NetProtocol.tcp)
                .withPermittedNetwork(new NetworkPair<>(v4("192.0.2.0"), (short) 24))
                .withUnpermittedInterfaceName("wan+").withPermittedMac("02:AB:00:00:00:01")
                .withSourcePortRange("20000:20002").build());
        four.addConfig(new FirewallNatConfig("lan0", "wan0", "all", "198.51.100.0/24", "192.0.2.0/24",
                true, RuleType.IP_FORWARDING));
        four.addConfig(new FirewallNatConfig("lan1", "wan1", null, "198.51.101.0/24", null, false, null));
        four.addConfig(new FirewallAutoNatConfig("auto0", "wan0", true));
        FirewallConfiguration six = new FirewallConfiguration();
        six.addConfig(new FirewallOpenPortConfigIP6.FirewallOpenPortConfigIP6Builder().withPort(18085)
                .withProtocol(NetProtocol.udp).withPermittedInterfaceName("lan0").build());
        six.addConfig(new FirewallPortForwardConfigIP6.FirewallPortForwardConfigIP6Builder()
                .withInboundIface("wan0").withOutboundIface("lan0").withAddress(v6("2001:db8:2::2"))
                .withProtocol(NetProtocol.udp).withInPort(18084).withOutPort(18083).withMasquerade(true)
                .withPermittedNetwork(new NetworkPair<>(v6("2001:db8:1::"), (short) 64))
                .withPermittedMac("02:00:00:00:00:02").withSourcePortRange("20003").build());
        six.addConfig(new FirewallNatConfig("lan0", "wan0", "ipv6-icmp", null, null, false, RuleType.GENERIC));
        return KuraFirewallCandidate.encode(four, new FamilyPolicy(Policy.drop, Policy.drop, true),
                six, new FamilyPolicy(Policy.accept, Policy.drop, false));
    }

    @Test
    void bothFamiliesAndAllOriginalStructuredFieldsSurviveTheConfirmedView() throws Exception {
        JsonObject candidate = completeCandidate();
        assertEquals(candidate, KuraFirewallCandidate.decode(candidate).toJson());
        assertEquals(3, candidate.get("schemaVersion").getAsInt());
        assertEquals(2, candidate.getAsJsonArray("input").size());
        JsonObject open = candidate.getAsJsonArray("input").get(0).getAsJsonObject();
        assertEquals("wan+", open.get("excludedInterface").getAsString());
        assertEquals("02:ab:00:00:00:01", open.get("sourceMac").getAsString());
        assertEquals(20002, open.getAsJsonObject("sourcePorts").get("last").getAsInt());
        var restored = KuraFirewallCandidate.decode(candidate);
        assertEquals(1, restored.ipv4.getAutoNatConfigs().size());
        assertEquals(2, restored.ipv4.getNatConfigs().size());
        assertEquals(RuleType.IP_FORWARDING, restored.ipv4.getNatConfigs().get(0).getRuleType());
        assertNull(restored.ipv4.getNatConfigs().get(1).getProtocol());
        assertNull(restored.ipv4.getNatConfigs().get(1).getRuleType());
        assertFalse(restored.ipv4.getNatConfigs().get(1).isMasquerade());
        assertEquals("ipv6-icmp", restored.ipv6.getNatConfigs().get(0).getProtocol());
    }

    @Test
    void explicitEmptyConfigurationsRemainEmptyWithoutDefaultManagementPorts() {
        JsonObject candidate = KuraFirewallCandidate.encode(new FirewallConfiguration(), CLOSED,
                new FirewallConfiguration(), CLOSED);
        assertTrue(candidate.getAsJsonArray("input").isEmpty());
        assertTrue(candidate.getAsJsonArray("portForward").isEmpty());
        assertTrue(candidate.getAsJsonArray("nat").isEmpty());
        assertEquals(candidate, KuraFirewallCandidate.decode(candidate).toJson());
    }

    @Test
    void invalidSingleRuleFailsTheWholeCandidateInsteadOfBeingSkipped() throws Exception {
        FirewallConfiguration four = new FirewallConfiguration();
        four.addConfig(new FirewallOpenPortConfigIP4.FirewallOpenPortConfigIP4Builder().withPort(443)
                .withProtocol(NetProtocol.tcp).build());
        four.addConfig(new FirewallOpenPortConfigIP4.FirewallOpenPortConfigIP4Builder().withPortRange("9000:8000")
                .withProtocol(NetProtocol.tcp).build());
        assertThrows(IllegalArgumentException.class,
                () -> KuraFirewallCandidate.encode(four, CLOSED, new FirewallConfiguration(), CLOSED));
    }

    @Test
    void conflictingInterfacesAndAddressFamilyCannotBeSilentlyWeakened() throws Exception {
        FirewallConfiguration four = new FirewallConfiguration();
        four.addConfig(new FirewallOpenPortConfigIP4.FirewallOpenPortConfigIP4Builder().withPort(443)
                .withProtocol(NetProtocol.tcp).withPermittedInterfaceName("wan0").withUnpermittedInterfaceName("lan0").build());
        assertThrows(IllegalArgumentException.class,
                () -> KuraFirewallCandidate.encode(four, CLOSED, new FirewallConfiguration(), CLOSED));
        FirewallConfiguration wrong = new FirewallConfiguration();
        wrong.addConfig(new FirewallOpenPortConfigIP6.FirewallOpenPortConfigIP6Builder().withPort(443).withProtocol(NetProtocol.tcp).build());
        assertThrows(IllegalArgumentException.class,
                () -> KuraFirewallCandidate.encode(wrong, CLOSED, new FirewallConfiguration(), CLOSED));
    }

    @Test
    void wireTypesUnknownFieldsAndAutomaticNatConditionsAreStrict() throws Exception {
        JsonObject base = completeCandidate();
        for (String bad : new String[] { "family", "unknownPorts", "shell" }) {
            JsonObject value = base.deepCopy(); value.addProperty(bad, "flush ruleset");
            assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(value));
        }
        JsonObject value = base.deepCopy(); value.getAsJsonObject("ipv4").addProperty("allowIcmp", "false");
        assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(value));
        JsonObject typed = base.deepCopy(); typed.getAsJsonArray("portForward").get(0).getAsJsonObject().addProperty("inPort", "18084");
        assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(typed));
        JsonObject unknown = base.deepCopy(); unknown.getAsJsonArray("input").get(0).getAsJsonObject()
                .getAsJsonObject("ports").addProperty("offset", 1);
        assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(unknown));
        JsonObject auto = base.deepCopy(); auto.getAsJsonArray("nat").get(2).getAsJsonObject().addProperty("source", "192.0.2.1");
        assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(auto));
    }

    @Test
    void invalidLiteralNetworkInterfaceMacAndSourceRangeAreRejected() throws Exception {
        for (String[] mutation : new String[][] {{"source", "example.invalid/24"}, {"source", "2001:db8::/64"},
                {"excludedInterface", "wan0;accept"}, {"sourceMac", "02:00:00:00:00:zz"}}) {
            JsonObject candidate = completeCandidate();
            candidate.getAsJsonArray("input").get(0).getAsJsonObject().addProperty(mutation[0], mutation[1]);
            assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(candidate));
        }
        JsonObject candidate = completeCandidate(); candidate.getAsJsonArray("input").get(0).getAsJsonObject()
                .getAsJsonObject("sourcePorts").addProperty("last", 1);
        assertThrows(IllegalArgumentException.class, () -> KuraFirewallCandidate.decode(candidate));
    }

    @Test
    void totalRuleBoundCoversBothFamiliesAndAllCategories() {
        FirewallConfiguration four = new FirewallConfiguration();
        for (int i = 0; i < 257; i++) { four.addConfig(new FirewallAutoNatConfig("lan0", "wan0", true)); }
        assertThrows(IllegalArgumentException.class,
                () -> KuraFirewallCandidate.encode(four, CLOSED, new FirewallConfiguration(), CLOSED));
    }

    @Test
    void numericProtocolsAndWildcardInterfaceDoNotLoseTheirApiMeaning() {
        for (String protocol : new String[] {"0", "6", "47", "255", "gre", "sctp", "esp", "ah"}) {
            FirewallConfiguration config = new FirewallConfiguration();
            config.addConfig(new FirewallNatConfig("+", "wan+", protocol, null, null, true, RuleType.GENERIC));
            JsonObject value = KuraFirewallCandidate.encode(config, CLOSED, new FirewallConfiguration(), CLOSED);
            var restored = KuraFirewallCandidate.decode(value);
            assertEquals(value, restored.toJson());
            assertEquals(protocol, restored.ipv4.getNatConfigs().get(0).getProtocol());
        }
        for (String protocol : new String[] {"256", "-1", "6.5", "tcp;accept"}) {
            FirewallConfiguration config = new FirewallConfiguration();
            config.addConfig(new FirewallNatConfig("lan0", "wan0", protocol, null, null, true, RuleType.GENERIC));
            assertThrows(IllegalArgumentException.class,
                    () -> KuraFirewallCandidate.encode(config, CLOSED, new FirewallConfiguration(), CLOSED));
        }
    }
    @Test void exactV4OutputPoliciesRoundTripWithoutChangingHistoricalV3() throws Exception {
        JsonObject old=completeCandidate();JsonObject exact=old.deepCopy();exact.addProperty("schemaVersion",4);
        exact.getAsJsonObject("ipv4").addProperty("outputPolicy","drop");exact.getAsJsonObject("ipv6").addProperty("outputPolicy","accept");
        assertEquals(exact,KuraFirewallCandidate.decode(exact).toJson());
        assertEquals(old,KuraFirewallCandidate.decode(old).toJson());assertFalse(old.getAsJsonObject("ipv4").has("outputPolicy"));
        for(String defect:java.util.List.of("missing4","missing6","legacy","null","expression")) {
            JsonObject changed=exact.deepCopy();switch(defect) {
                case "missing4":changed.getAsJsonObject("ipv4").remove("outputPolicy");break;
                case "missing6":changed.getAsJsonObject("ipv6").remove("outputPolicy");break;
                case "legacy":changed.addProperty("schemaVersion",3);break;
                case "null":changed.getAsJsonObject("ipv4").add("outputPolicy",com.google.gson.JsonNull.INSTANCE);break;
                default:changed.getAsJsonObject("ipv6").addProperty("expression","accept");
            }
            assertThrows(IllegalArgumentException.class,()->KuraFirewallCandidate.decode(changed),defect);
        }
    }

}
