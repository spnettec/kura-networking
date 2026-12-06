/*******************************************************************************
 * Copyright (c) 2021, 2026 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 ******************************************************************************/
package org.eclipse.kura.rest.network.configuration.provider.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.cloudconnection.message.KuraMessage;
import org.eclipse.kura.cloudconnection.request.RequestHandlerMessageConstants;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.core.configuration.ComponentConfigurationImpl;
import org.eclipse.kura.core.configuration.metatype.ObjectFactory;
import org.eclipse.kura.crypto.CryptoService;
import org.eclipse.kura.internal.rest.network.configuration.NetworkConfigurationRestService;
import org.eclipse.kura.message.KuraPayload;
import org.eclipse.kura.message.KuraResponsePayload;
import org.eclipse.kura.request.handler.jaxrs.DefaultExceptionHandler;
import org.eclipse.kura.request.handler.jaxrs.JaxRsRequestHandlerProxy;
import org.eclipse.kura.rest.network.configuration.provider.test.responses.MockComponentConfiguration;
import org.eclipse.kura.rest.network.configuration.provider.test.responses.RestNetworkConfigurationJson;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.mockito.stubbing.Answer;

/** Endpoint/DTO scenarios through the actual in-process proxy; transport and authentication require runtime acceptance. */
public class NetworkConfigurationRestServiceTest {

    private static final String METHOD_SPEC_GET = "GET";
    private static final String METHOD_SPEC_POST = "POST";
    private static final String METHOD_SPEC_PUT = "PUT";
    private static final String METHOD_SPEC_DELETE = "DELETE";

    private static final String NETWORK_CONF_SERVICE_PID = "org.eclipse.kura.net.admin.NetworkConfigurationService";
    private static final String IP4_FIREWALL_CONF_SERVICE_PID =
            "org.eclipse.kura.net.admin.FirewallConfigurationService";
    private static final String IP6_FIREWALL_CONF_SERVICE_PID =
            "org.eclipse.kura.net.admin.ipv6.FirewallConfigurationServiceIPv6";

    private final Map<String, Map<String, Object>> receivedConfigsByPid = new HashMap<>();

    private final ConfigurationService configurationService = Mockito.mock(ConfigurationService.class);

    public NetworkConfigurationRestServiceTest() {
        var endpoint = new NetworkConfigurationRestService();
        this.endpoint = endpoint;
        endpoint.setConfigurationService(this.configurationService);
        endpoint.setCryptoService(Mockito.mock(CryptoService.class));
        this.proxy = new JaxRsRequestHandlerProxy(endpoint);
    }

    @Test
    public void shouldReturnNotFoundIfNoServiceIsRegistered() {
        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_GET), "/nothing");

        thenResponseCodeIs(404);
    }

    @Test
    public void shouldReturnListOfNetworkConfigurationPids() {
        givenMockGetNetworkConfigurationPids();

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_GET), "/configurableComponents");

        thenRequestSucceeds();
        var actualPids = JsonParser.parseString(new String(this.response.getPayload().getBody(),
                StandardCharsets.UTF_8)).getAsJsonObject().getAsJsonArray("pids");
        Set<String> names = new HashSet<>();
        actualPids.forEach(pid -> names.add(pid.getAsString()));
        assertEquals(3, actualPids.size());
        assertEquals(Set.of(NETWORK_CONF_SERVICE_PID, IP4_FIREWALL_CONF_SERVICE_PID,
                IP6_FIREWALL_CONF_SERVICE_PID), names);
    }

    @Test
    public void shouldReturnMockedConfigurationList() throws KuraException {
        givenMockGetNetworkConfigurationsList();

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_GET), "/configurableComponents/configurations");

        thenRequestSucceeds();
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.ALL_CONFIGURATIONS_RESPONSE);
    }

    @Test
    public void shouldReturnAMockedNetworkConfiguration() throws KuraException {
        givenMockGetNetworkConfiguration();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_POST),
                "/configurableComponents/configurations/byPid",
                RestNetworkConfigurationJson.FIREWALL_IP6_BYPID_REQUEST);

        thenRequestSucceeds();
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.SINGLE_CONFIG_RESPONSE);
    }

    @Test
    public void shouldReturnAMockedDefaultNetworkConfiguration() throws KuraException {
        givenMockGetDefaultNetworkConfiguration();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_POST),
                "/configurableComponents/configurations/byPid/_default",
                RestNetworkConfigurationJson.FIREWALL_IP6_BYPID_REQUEST);

        thenRequestSucceeds();
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.SINGLE_CONFIG_RESPONSE);
    }

    @Test
    public void shouldUpdateWithoutErrors() throws KuraException {
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_PUT),
                "/configurableComponents/configurations/_update",
                RestNetworkConfigurationJson.FIREWALL_IP6_UPDATE_REQUEST);

        thenRequestSucceeds();
        thenValueIsUpdated(
                IP6_FIREWALL_CONF_SERVICE_PID, "firewall.ipv6.open.ports", "1234,tcp,0:0:0:0:0:0:0:0/0,,,,,#");
    }

    @Test
    public void shouldUpdateNetInterfacesProperty() throws KuraException {
        givenMockUpdateConfiguration();
        givenMockNetworkConfigurationService();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_PUT),
                "/configurableComponents/configurations/_update",
                RestNetworkConfigurationJson.NETWORK_CONFIGURATION_UPDATE_REQUEST);

        thenRequestSucceeds();
        thenValueIsUpdated(NETWORK_CONF_SERVICE_PID, "net.interface.wlan0.config.ip4.status", "netIPv4StatusDisabled");
        thenValueIsUpdated(NETWORK_CONF_SERVICE_PID, "net.interfaces", "eth0,wlan0");
    }

    @Test
    public void shouldSnapshotTheSubmittedNetworkUpdatesWithTheConfigurationWrite() throws KuraException {
        givenMockNetworkConfigurationService();
        var request = JsonParser.parseString(RestNetworkConfigurationJson.NETWORK_CONFIGURATION_UPDATE_REQUEST)
                .getAsJsonObject();
        request.addProperty("takeSnapshot", true);
        var firewall = JsonParser.parseString(RestNetworkConfigurationJson.FIREWALL_IP6_UPDATE_REQUEST)
                .getAsJsonObject().getAsJsonArray("configs").get(0);
        request.getAsJsonArray("configs").add(firewall);

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                request.toString());

        thenRequestSucceeds();
        Mockito.verify(configurationService).updateConfigurations(ArgumentMatchers.argThat(configurations ->
                configurations.size() == 2
                        && configurations.stream().anyMatch(config -> NETWORK_CONF_SERVICE_PID.equals(config.getPid())
                                && "eth0,wlan0".equals(config.getConfigurationProperties().get("net.interfaces")))
                        && configurations.stream().anyMatch(config -> IP6_FIREWALL_CONF_SERVICE_PID.equals(config.getPid())
                                && config.getConfigurationProperties().containsKey("firewall.ipv6.open.ports"))),
                ArgumentMatchers.eq(true));
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void rejectsTruncatedNatPolicyBeforeWritingEitherComponent(boolean ipv6) throws KuraException {
        givenMockNetworkConfigurationService();
        String valid = "eth0,wlan0,udp,,,true,#";
        String joined = "eth0,wlan0,udp,,,false,#eth0,eth1,udp,,,true,#";

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithNat(ipv6, valid + ";" + joined));

        thenResponseCodeIs(400);
        Mockito.verify(configurationService, Mockito.never())
                .updateConfigurations(ArgumentMatchers.anyList(), ArgumentMatchers.anyBoolean());
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @Test
    public void rejectsInvalidMasqueradeWithoutNormalizingItToFalse() throws KuraException {
        givenMockNetworkConfigurationService();

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithNat(true, "eth0,wlan0,udp,,,enabled,#"));

        thenResponseCodeIs(400);
        Mockito.verify(configurationService, Mockito.never())
                .updateConfigurations(ArgumentMatchers.anyList(), ArgumentMatchers.anyBoolean());
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "eth0,wlan0,udp,,,true,#;eth0,eth1,udp,,,false,#;"})
    public void preservesValidNatRulesAndExplicitClearing(String nat) throws KuraException {
        givenMockNetworkConfigurationService();
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithNat(true, nat));

        thenRequestSucceeds();
        thenValueIsUpdated(IP6_FIREWALL_CONF_SERVICE_PID, "firewall.ipv6.nat", nat);
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    private String networkUpdateWithNat(boolean ipv6, String rules) {
        return networkUpdateWithFirewallRule(ipv6, ipv6 ? "firewall.ipv6.nat" : "firewall.nat", rules);
    }

    private String networkUpdateWithFirewallRule(boolean ipv6, String property, String value) {
        return networkUpdateWithFirewallRules(ipv6, Map.of(property, value));
    }

    private String networkUpdateWithFirewallRules(boolean ipv6, Map<String, String> rulesByProperty) {
        var request = JsonParser.parseString(RestNetworkConfigurationJson.NETWORK_CONFIGURATION_UPDATE_REQUEST)
                .getAsJsonObject();
        request.addProperty("takeSnapshot", true);
        var firewall = new JsonObject();
        firewall.addProperty("pid", ipv6 ? IP6_FIREWALL_CONF_SERVICE_PID : IP4_FIREWALL_CONF_SERVICE_PID);
        var properties = new JsonObject();
        rulesByProperty.forEach((name, value) -> {
            var property = new JsonObject();
            property.addProperty("type", "STRING");
            property.addProperty("value", value);
            properties.add(name, property);
        });
        firewall.add("properties", properties);
        request.getAsJsonArray("configs").add(firewall);
        return request.toString();
    }

    private static String openPorts(boolean ipv6) {
        return ipv6 ? "firewall.ipv6.open.ports" : "firewall.open.ports";
    }

    private static String portForwarding(boolean ipv6) {
        return ipv6 ? "firewall.ipv6.port.forwarding" : "firewall.port.forwarding";
    }

    private static String nat(boolean ipv6) {
        return ipv6 ? "firewall.ipv6.nat" : "firewall.nat";
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void rejectsOpenPortAndPortForwardingRowsTheLegacyParserWouldDrop(boolean ipv6) throws KuraException {
        givenMockNetworkConfigurationService();
        String anyNet = ipv6 ? "0:0:0:0:0:0:0:0/0" : "0.0.0.0/0";
        String open = ipv6 ? "1234,tcp," + anyNet + ",,,,#" : "22,tcp," + anyNet + ",,,,#";
        String truncatedOpen = open.substring(0, open.indexOf(",") + 5);
        String forward = ipv6 ? "eth0,eth1,2001:db8::10,tcp,8080,80,true," + anyNet + ",,,#"
                : "eth0,eth1,192.0.2.10,tcp,8080,80,true," + anyNet + ",,,#";
        String[][] malformed = {
            { openPorts(ipv6), open + ";" + truncatedOpen }, // truncated second row
            { openPorts(ipv6), open + open }, // rows joined without a separator
            { openPorts(ipv6), "22,xxx," + anyNet + ",,,,#" }, // unknown protocol
            { openPorts(ipv6), "abc,tcp," + anyNet + ",,,,#" }, // non numeric port
            { openPorts(ipv6), "22,tcp,999.0.0.0/24,,,,,#" }, // unparseable permitted network
            { portForwarding(ipv6), forward + ";eth0,eth1,192.0.2.10,tcp,8080" }, // truncated second row
            { portForwarding(ipv6), forward.replace("192.0.2.10", "not-an-address").replace("2001:db8::10",
                    "not-an-address") }, // unparseable address
            { portForwarding(ipv6), forward.replace(",true,", ",enabled,") }, // unrecognized masquerade
        };

        for (String[] rule : malformed) {
            whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                    networkUpdateWithFirewallRule(ipv6, rule[0], rule[1]));
            int status = new KuraResponsePayload(this.response.getPayload()).getResponseCode();
            assertEquals(400, status, () -> rule[0] + " :: " + rule[1]);
        }
        Mockito.verify(configurationService, Mockito.never())
                .updateConfigurations(ArgumentMatchers.anyList(), ArgumentMatchers.anyBoolean());
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void preservesValidOpenPortAndPortForwardingRowsAndExplicitClearing(boolean ipv6) throws KuraException {
        givenMockNetworkConfigurationService();
        givenMockUpdateConfiguration();
        // An empty permitted network is the parser's documented default-network shorthand.
        String open = ipv6 ? "1234,tcp,0:0:0:0:0:0:0:0/0,,,,,#;1235,udp,,,,,,#;"
                : "22,tcp,0.0.0.0/0,,,,,#;8080:8090,udp,,,eth0,,,#;";
        String forward = ipv6 ? "eth0,eth1,2001:db8::10,tcp,8080,80,TRUE,0:0:0:0:0:0:0:0/0,,,#;"
                : "eth0,eth1,192.0.2.10,tcp,8080,80,FALSE,,,,#;";

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithFirewallRules(ipv6, Map.of(openPorts(ipv6), open, portForwarding(ipv6), forward,
                        nat(ipv6), "")));

        thenRequestSucceeds();
        String pid = ipv6 ? IP6_FIREWALL_CONF_SERVICE_PID : IP4_FIREWALL_CONF_SERVICE_PID;
        thenValueIsUpdated(pid, openPorts(ipv6), open);
        thenValueIsUpdated(pid, portForwarding(ipv6), forward);
        thenValueIsUpdated(pid, nat(ipv6), "");
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @ParameterizedTest
    @ValueSource(strings = { "ip4.address|STRING|999.1.2.3", "ip4.address|STRING|kura.local", "ip4.address|STRING|2001:db8::1",
            "ip4.gateway|STRING|999.1.2.1", "ip4.prefix|SHORT|33", "ip4.prefix|STRING|24", "ip4.prefix|DOUBLE|24.5",
            "ip6.address|STRING|gggg::1", "ip6.address|STRING|192.0.2.9", "ip6.gateway|STRING|gggg::1",
            "ip6.prefix|SHORT|129", "ip4.mtu|INTEGER|70000", "ip6.mtu|INTEGER|-1", "ip4.status|STRING|netIPv4StatusBogus",
            "ip4.status|STRING|netIPv6StatusEnabledLAN", "ip6.status|STRING|enabledWAN", "ip6.status|STRING| ",
            "ip6.address.method|STRING|netIPv6MethodStatic", "vlan.id|INTEGER|4095", "vlan.id|STRING|10",
            "vlan.parent|STRING| " })
    public void rejectsInterfaceValuesTheProviderCouldNotApply(String spec) throws KuraException {
        givenMockNetworkConfigurationService();
        String[] property = spec.split("\\|");
        Map<String, Object> values = Map.of("net.interface.eth0.config." + property[0], typed(property[1], property[2]));

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithInterfaceValues(values));

        thenResponseCodeIs(400);
        Mockito.verify(configurationService, Mockito.never())
                .updateConfigurations(ArgumentMatchers.anyList(), ArgumentMatchers.anyBoolean());
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @Test
    public void preservesValidInterfaceValuesIncludingEmptyGatewayAndHostnameFreeLiterals() throws KuraException {
        givenMockNetworkConfigurationService();
        givenMockUpdateConfiguration();
        Map<String, Object> values = new java.util.LinkedHashMap<>();
        values.put("net.interface.eth0.config.ip4.address", typed("STRING", "192.0.2.9"));
        values.put("net.interface.eth0.config.ip4.prefix", typed("SHORT", "24"));
        values.put("net.interface.eth0.config.ip4.gateway", typed("STRING", ""));
        values.put("net.interface.eth0.config.ip6.address", typed("STRING", "2001:db8::1"));
        values.put("net.interface.eth0.config.ip6.prefix", typed("SHORT", "64"));
        values.put("net.interface.eth0.config.ip6.gateway", typed("STRING", "fe80::1"));
        values.put("net.interface.eth0.config.ip4.mtu", typed("INTEGER", "1500"));
        values.put("net.interface.eth0.config.ip4.status", typed("STRING", "netIPv4StatusEnabledLAN"));
        values.put("net.interface.eth0.config.ip6.status", typed("STRING", "netIPv6StatusEnabledLAN"));
        values.put("net.interface.eth0.config.ip6.address.method", typed("STRING", "netIPv6MethodAuto"));
        values.put("net.interface.eth1.config.vlan.id", typed("INTEGER", "100"));
        values.put("net.interface.eth1.config.vlan.parent", typed("STRING", "eth0"));

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithInterfaceValues(values));

        thenRequestSucceeds();
        values.forEach((key, value) -> thenValueIsUpdated(NETWORK_CONF_SERVICE_PID, key, value));
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @Test
    public void writesBackTheUnsetPrefixOfAFamilyWithoutAnAddress() throws KuraException {
        givenMockNetworkConfigurationService();
        givenMockUpdateConfiguration();
        // The shape of this service's own GET after any update: Kura materialises prefix -1
        // for a disabled family and for a client that has no address yet.
        Map<String, Object> values = new java.util.LinkedHashMap<>();
        values.put("net.interface.eth0.config.ip4.status", typed("STRING", "netIPv4StatusEnabledWAN"));
        values.put("net.interface.eth0.config.dhcpClient4.enabled", typed("BOOLEAN", "true"));
        values.put("net.interface.eth0.config.ip4.prefix", typed("SHORT", "-1"));
        values.put("net.interface.eth0.config.ip6.status", typed("STRING", "netIPv6StatusDisabled"));
        values.put("net.interface.eth0.config.ip6.prefix", typed("SHORT", "-1"));
        values.put("net.interface.eth1.config.ip6.status", typed("STRING", "netIPv6StatusEnabledLAN"));
        values.put("net.interface.eth1.config.ip6.address", typed("STRING", ""));
        values.put("net.interface.eth1.config.ip6.prefix", typed("SHORT", "-1"));

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithInterfaceValues(values));

        thenRequestSucceeds();
        values.forEach((key, value) -> thenValueIsUpdated(NETWORK_CONF_SERVICE_PID, key, value));
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    @ParameterizedTest
    @ValueSource(strings = { "ip6.status|STRING|netIPv6StatusEnabledLAN", "ip6.status|STRING|netIPv6StatusEnabledWAN",
            "ip4.status|STRING|netIPv4StatusEnabledLAN" })
    public void stillRefusesAnUnsetPrefixNextToAStaticAddress(String status) throws KuraException {
        givenMockNetworkConfigurationService();
        String[] property = status.split("\\|");
        String family = property[0].substring(0, 3);
        Map<String, Object> values = Map.of( //
                "net.interface.eth0.config." + property[0], typed(property[1], property[2]), //
                "net.interface.eth0.config." + family + ".address", typed("STRING", "192.0.2.9"), //
                "net.interface.eth0.config." + family + ".prefix", typed("SHORT", "-1"));

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_PUT), "/configurableComponents/configurations/_update",
                networkUpdateWithInterfaceValues(values));

        thenResponseCodeIs(400);
        Mockito.verify(configurationService, Mockito.never())
                .updateConfigurations(ArgumentMatchers.anyList(), ArgumentMatchers.anyBoolean());
        Mockito.verify(configurationService, Mockito.never()).snapshot();
    }

    private static Object typed(String type, String text) {
        return switch (type) {
        case "BOOLEAN" -> Boolean.valueOf(text);
        case "SHORT" -> Short.valueOf(text);
        case "INTEGER" -> Integer.valueOf(text);
        case "DOUBLE" -> Double.valueOf(text);
        default -> text;
        };
    }

    private String networkUpdateWithInterfaceValues(Map<String, Object> values) {
        var request = JsonParser.parseString(RestNetworkConfigurationJson.NETWORK_CONFIGURATION_UPDATE_REQUEST)
                .getAsJsonObject();
        request.addProperty("takeSnapshot", true);
        var network = request.getAsJsonArray("configs").get(0).getAsJsonObject();
        network.getAsJsonObject("properties").entrySet().clear();
        var properties = network.getAsJsonObject("properties");
        values.forEach((key, value) -> {
            var property = new JsonObject();
            if (value instanceof Boolean bool) {
                property.addProperty("type", "BOOLEAN");
                property.addProperty("value", bool);
            } else if (value instanceof Short || value instanceof Integer) {
                property.addProperty("type", value instanceof Short ? "SHORT" : "INTEGER");
                property.addProperty("value", (Number) value);
            } else if (value instanceof Double) {
                property.addProperty("type", "DOUBLE");
                property.addProperty("value", (Number) value);
            } else {
                property.addProperty("type", "STRING");
                property.addProperty("value", (String) value);
            }
            properties.add(key, property);
        });
        return request.toString();
    }

    @Test
    public void shouldReturnEmptyArray() throws KuraException {
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_GET), "/factoryComponents");

        thenRequestSucceeds();
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.EMPTY_PIDS_RESPONSE);
    }

    @Test
    public void shouldReturnNothing() throws KuraException {
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_POST),
                "/factoryComponents",
                RestNetworkConfigurationJson.EMPTY_CONFIGS_REQUEST);

        thenResponseCodeIs(200);
    }

    @Test
    public void shouldReturnInvalidPidResponse() throws KuraException {
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_DELETE, "DEL"),
                "/factoryComponents/byPid",
                RestNetworkConfigurationJson.INVALID_PID_DELETE_REQUEST);

        thenResponseCodeIs(500);
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.INVALID_PID_DELETE_RESPONSE);
    }

    @Test
    public void shouldReturnEmptyConfigsOnGet() throws KuraException {
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(new MethodSpec(METHOD_SPEC_GET), "/factoryComponents/ocd");

        thenRequestSucceeds();
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.EMPTY_CONFIGS_RESPONSE);
    }

    @Test
    public void shouldReturnEmptyConfigsOnPost() throws KuraException {
        givenMockUpdateConfiguration();

        whenRequestIsPerformed(
                new MethodSpec(METHOD_SPEC_POST),
                "/factoryComponents/ocd/byFactoryPid",
                RestNetworkConfigurationJson.EMPTY_PIDS_REQUEST);

        thenRequestSucceeds();
        thenResponseBodyEqualsJson(RestNetworkConfigurationJson.EMPTY_CONFIGS_RESPONSE);
    }

    /*
     * Given
     */

    private void givenMockGetNetworkConfigurationPids() {
        Set<String> pids = new HashSet<>();
        pids.add(IP6_FIREWALL_CONF_SERVICE_PID);
        pids.add(NETWORK_CONF_SERVICE_PID);
        pids.add(IP4_FIREWALL_CONF_SERVICE_PID);
        pids.add("org.example.non.network.Component");
        when(configurationService.getConfigurableComponentPids()).thenReturn(pids);
    }

    private void givenMockGetNetworkConfigurationsList() throws KuraException {
        MockComponentConfiguration mockNetworkConfig = new MockComponentConfiguration(0);
        MockComponentConfiguration mockIp4Config = new MockComponentConfiguration(1);
        MockComponentConfiguration mockIp6Config = new MockComponentConfiguration(2);
        when(configurationService.getComponentConfiguration(NETWORK_CONF_SERVICE_PID))
                .thenReturn(mockNetworkConfig.getComponentConfiguration());
        when(configurationService.getComponentConfiguration(IP4_FIREWALL_CONF_SERVICE_PID))
                .thenReturn(mockIp4Config.getComponentConfiguration());
        when(configurationService.getComponentConfiguration(IP6_FIREWALL_CONF_SERVICE_PID))
                .thenReturn(mockIp6Config.getComponentConfiguration());
    }

    private void givenMockGetNetworkConfiguration() throws KuraException {
        MockComponentConfiguration mockIp6Config = new MockComponentConfiguration(0);
        when(configurationService.getComponentConfiguration(IP6_FIREWALL_CONF_SERVICE_PID))
                .thenReturn(mockIp6Config.getComponentConfiguration());
    }

    private void givenMockGetDefaultNetworkConfiguration() throws KuraException {
        MockComponentConfiguration mockIp6Config = new MockComponentConfiguration(0);
        when(configurationService.getDefaultComponentConfiguration(IP6_FIREWALL_CONF_SERVICE_PID))
                .thenReturn(mockIp6Config.getComponentConfiguration());
    }

    private void givenMockUpdateConfiguration() throws KuraException {
        final Answer<?> configurationUpdateAnswer = i -> {
            final List<ComponentConfiguration> configs = i.getArgument(0);
            configs.forEach(config -> this.receivedConfigsByPid.put(config.getPid(), config.getConfigurationProperties()));
            return (Void) null;
        };
        Mockito.doAnswer(configurationUpdateAnswer)
                .when(configurationService)
                .updateConfigurations(ArgumentMatchers.anyList(), ArgumentMatchers.anyBoolean());
    }

    private void givenMockNetworkConfigurationService() throws KuraException {
        Map<String, Object> properties = new HashMap<>();
        properties.put("net.interfaces", "eth0");
        ComponentConfiguration componentConfig =
                new ComponentConfigurationImpl(NETWORK_CONF_SERVICE_PID, new ObjectFactory().createTocd(), properties);
        when(configurationService.getComponentConfiguration(NETWORK_CONF_SERVICE_PID))
                .thenReturn(componentConfig);
    }

    /*
     * Then
     */

    private void thenValueIsUpdated(final String pid, final String expectedKey, final Object expectedValue) {
        assertEquals(expectedValue, this.receivedConfigsByPid.get(pid).get(expectedKey));
    }

    /*
     * Utils
     */

    protected NetworkConfigurationRestService endpoint;
    private JaxRsRequestHandlerProxy proxy;
    private KuraMessage response;

    protected record MethodSpec(String method, String... aliases) { }

    private void whenRequestIsPerformed(MethodSpec method, String path) {
        whenRequestIsPerformed(method, path, null);
    }

    private void whenRequestIsPerformed(MethodSpec method, String path, String body) {
        this.response = performRequest(method, path, body);
    }

    /** Allows transport tests to retain all component setup and response assertions. */
    protected KuraMessage performRequest(MethodSpec method, String path, String body) {
        var payload = new KuraPayload();
        if (body != null) {
            payload.setBody(body.getBytes(StandardCharsets.UTF_8));
        }
        var request = new KuraMessage(payload);
        request.getProperties().put(
                RequestHandlerMessageConstants.ARGS_KEY.value(),
                Arrays.asList(path.substring(1).split("/")));
        try {
            return switch (method.method()) {
            case "GET" -> this.proxy.doGet(null, request);
            case "POST" -> this.proxy.doPost(null, request);
            case "PUT" -> this.proxy.doPut(null, request);
            case "DELETE" -> this.proxy.doDel(null, request);
            default -> throw new AssertionError(method);
            };
        } catch (KuraException e) {
            return DefaultExceptionHandler.toKuraMessage(
                    DefaultExceptionHandler.toWebApplicationException(e),
                    Optional.empty());
        } catch (Exception e) {
            throw new AssertionError("Request failed", e);
        }
    }

    private void thenRequestSucceeds() {
        thenResponseCodeIs(200);
    }

    private void thenResponseCodeIs(int expected) {
        Assertions.assertNotNull(this.response);
        var payload = new KuraResponsePayload(this.response.getPayload());
        Assertions.assertEquals(expected, payload.getResponseCode(), payload::getExceptionStack);
    }

    private void thenResponseBodyEqualsJson(String expected) {
        Assertions.assertEquals(JsonParser.parseString(expected),
                JsonParser.parseString(new String(this.response.getPayload().getBody(),
                        StandardCharsets.UTF_8)));
    }
}
