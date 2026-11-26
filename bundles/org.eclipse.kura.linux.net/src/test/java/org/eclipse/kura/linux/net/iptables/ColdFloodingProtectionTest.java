package org.eclipse.kura.linux.net.iptables;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;

import org.eclipse.kura.core.net.firewall.FloodingProtectionRules;
import org.eclipse.kura.executor.CommandExecutorService;
import org.eclipse.kura.net.IP4Address;
import org.eclipse.kura.net.IP6Address;
import org.eclipse.kura.net.IPAddress;
import org.eclipse.kura.net.NetworkPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ColdFloodingProtectionTest {

    @TempDir
    Path dir;

    @Test
    void coldMainRestoresBothFamiliesWithAndWithoutFloodingAndIcmp() throws Exception {
        for (var policy : FloodingProtectionRules.values()) {
            for (boolean flooding : new boolean[] { true, false }) {
                for (boolean icmp : new boolean[] { true, false }) {
                    boolean ipv4 = policy == FloodingProtectionRules.IPV4;
                    var saved = ipv4 ? new IptablesConfig() : new IptablesConfigIPv6();
                    IPAddress address = ipv4 ? IP4Address.getDefaultAddress() : IP6Address.getDefaultAddress();
                    saved.setLocalRules(Set.of(new LocalRule(18443, "tcp", new NetworkPair<>(address, (short) 0),
                            "lo", null, null, null)));
                    saved.setAllowIcmp(icmp);
                    if (flooding) {
                        saved.setAdditionalFilterRules(new LinkedHashSet<>(policy.filterRules()));
                        saved.setAdditionalMangleRules(new LinkedHashSet<>(policy.mangleRules()));
                    }
                    Path file = this.dir.resolve("rules");
                    String rules = saved.renderKuraChains();
                    Files.writeString(file, rules);
                    var executor = mock(CommandExecutorService.class);
                    var config = ipv4 ? new IptablesConfig(executor, file) : new IptablesConfigIPv6(executor, file);
                    var main = new LegacyFirewallModelSourceTest.Model(config);
                    main.initialize();
                    String label = policy + " flooding=" + flooding + " icmp=" + icmp;
                    assertEquals(saved.getAdditionalMangleRules(), config.getAdditionalMangleRules(), label);
                    assertEquals(saved.getAdditionalFilterRules(), config.getAdditionalFilterRules(), label);
                    assertEquals(rules, main.observeModel(ipv4 ? "ipv4" : "ipv6").expectedRuleset(), label);
                    assertEquals(rules, Files.readString(file));
                    verifyNoInteractions(executor);
                }
            }
        }
    }

    @Test
    void partialPolicyOrUnrelatedEditDoesNotRestoreThePackagedPreset() throws Exception {
        var config = new IptablesConfig();
        config.setAdditionalMangleRules(new LinkedHashSet<>(FloodingProtectionRules.IPV4.mangleRules()));
        String rules = config.renderKuraChains();
        String last = FloodingProtectionRules.IPV4.mangleRules().getLast();
        for (String changed : new String[] { rules.replace(last + "\n", ""), rules + "# external edit\n" }) {
            Path file = this.dir.resolve("rules");
            Files.writeString(file, changed);
            var read = new IptablesConfig(null, file);
            read.restore();
            assertTrue(read.getAdditionalMangleRules().isEmpty());
            assertEquals(changed, Files.readString(file));
        }
    }
}
