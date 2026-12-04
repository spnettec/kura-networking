/*******************************************************************************
 * Copyright (c) 2021, 2025 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 *******************************************************************************/
package org.eclipse.kura.internal.rest.network.configuration;

import static java.util.Objects.isNull;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.apache.commons.lang3.StringUtils;
import org.eclipse.kura.KuraErrorCode;
import org.eclipse.kura.KuraException;
import org.eclipse.kura.configuration.ComponentConfiguration;
import org.eclipse.kura.configuration.ConfigurationService;
import org.eclipse.kura.core.configuration.ComponentConfigurationImpl;
import org.eclipse.kura.core.net.FirewallConfigurationIPv6;
import org.eclipse.kura.crypto.CryptoService;
import org.eclipse.kura.net.firewall.FirewallConfiguration;
import org.eclipse.kura.request.handler.jaxrs.DefaultExceptionHandler;
import org.eclipse.kura.rest.configuration.api.ComponentConfigurationDTO;
import org.eclipse.kura.rest.configuration.api.ComponentConfigurationList;
import org.eclipse.kura.rest.configuration.api.CreateFactoryComponentConfigurationsRequest;
import org.eclipse.kura.rest.configuration.api.DTOUtil;
import org.eclipse.kura.rest.configuration.api.DeleteFactoryComponentRequest;
import org.eclipse.kura.rest.configuration.api.FactoryComponentConfigurationDTO;
import org.eclipse.kura.rest.configuration.api.FailureHandler;
import org.eclipse.kura.rest.configuration.api.PidSet;
import org.eclipse.kura.rest.configuration.api.UpdateComponentConfigurationRequest;
import org.osgi.service.useradmin.Role;
import org.osgi.service.useradmin.UserAdmin;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.Response.Status;

@Path("networkConfiguration/v1")
public class NetworkConfigurationRestService {

    private static final Logger logger = LoggerFactory.getLogger(NetworkConfigurationRestService.class);
    private static final String KURA_PERMISSION_REST_CONFIGURATION_ROLE = "kura.permission.rest.network.configuration";
    private static final String NETWORK_CONFIGURATION_SERVICE_PID = "org.eclipse.kura.net.admin.NetworkConfigurationService";
    private static final String FIREWALL_CONFIGURATION_SERVICE_PID = "org.eclipse.kura.net.admin.FirewallConfigurationService";
    private static final String FIREWALL_IPV6_CONFIGURATION_SERVICE_PID = "org.eclipse.kura.net.admin.ipv6.FirewallConfigurationServiceIPv6";
    private static final List<String> NETWORK_CONFIGURATION_PIDS = Arrays.asList(NETWORK_CONFIGURATION_SERVICE_PID,
            FIREWALL_CONFIGURATION_SERVICE_PID, FIREWALL_IPV6_CONFIGURATION_SERVICE_PID);
    private static final String SUBTASK_SNAPSHOT_TAG = "snapshot";
    private ConfigurationService configurationService;
    private CryptoService cryptoService;

    public void setUserAdmin(UserAdmin userAdmin) {
        userAdmin.createRole(KURA_PERMISSION_REST_CONFIGURATION_ROLE, Role.GROUP);
    }

    public void setConfigurationService(ConfigurationService configurationService) {
        this.configurationService = configurationService;
    }

    public void setCryptoService(CryptoService cryptoService) {
        this.cryptoService = cryptoService;
    }

    @GET
    @RolesAllowed("network.configuration")
    @Path("/configurableComponents")
    @Produces(MediaType.APPLICATION_JSON)
    public PidSet listNetworkConfigurableComponentsPids() {
        Set<String> pids = this.configurationService.getConfigurableComponentPids().stream()
                .filter(this::isNetworkConfigurationPid).collect(Collectors.toSet());

        return new PidSet(pids);
    }

    @GET
    @RolesAllowed("network.configuration")
    @Path("/configurableComponents/configurations")
    @Produces(MediaType.APPLICATION_JSON)
    public ComponentConfigurationList listNetworkConfiguration() {
        final List<ComponentConfiguration> ccs = new ArrayList<>();
        try {
            for (String config : NETWORK_CONFIGURATION_PIDS) {
                ComponentConfiguration configuration = this.configurationService.getComponentConfiguration(config);
                if (null != configuration) {
                    ccs.add(configuration);
                }
            }
        } catch (final Exception e) {
            throw DefaultExceptionHandler.toWebApplicationException(e);
        }
        return DTOUtil.toComponentConfigurationList(ccs, this.cryptoService, false).replacePasswordsWithPlaceholder();
    }

    @POST
    @RolesAllowed("network.configuration")
    @Path("/configurableComponents/configurations/byPid")
    @Produces(MediaType.APPLICATION_JSON)
    @Consumes(MediaType.APPLICATION_JSON)
    public ComponentConfigurationList listNetworkComponentConfigurations(final PidSet pids) {
        pids.validate();
        final List<ComponentConfiguration> networkConfigurations = new ArrayList<>();
        pids.getPids().forEach(pid -> {
            try {
                ComponentConfiguration config = this.configurationService.getComponentConfiguration(pid);
                if (!isNull(config) && isNetworkConfigurationPid(pid)) {
                    networkConfigurations.add(config);
                }
            } catch (Exception ex) {
                throw DefaultExceptionHandler.toWebApplicationException(ex);
            }
        });
        return DTOUtil.toComponentConfigurationList(networkConfigurations, this.cryptoService, false)
                .replacePasswordsWithPlaceholder();
    }

    @POST
    @RolesAllowed("network.configuration")
    @Path("/configurableComponents/configurations/byPid/_default")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public ComponentConfigurationList listDefaultNetworkComponentConfiguration(final PidSet pids) {
        pids.validate();
        final List<ComponentConfigurationDTO> requestResult = new ArrayList<>();
        for (final String pid : pids.getPids()) {
            try {
                final ComponentConfiguration componentConfiguration = this.configurationService
                        .getDefaultComponentConfiguration(pid);
                if (!isNetworkConfigurationPid(pid) || componentConfiguration == null
                        || componentConfiguration.getDefinition() == null) {
                    logger.warn("cannot find default network configuration for {}", pid);
                    continue;
                }
                requestResult
                        .add(DTOUtil.toComponentConfigurationDTO(componentConfiguration, this.cryptoService, false));
            } catch (final Exception ex) {
                logger.warn("failed to get default configuration for {}", pid, ex);
            }
        }
        return new ComponentConfigurationList(requestResult);
    }

    @PUT
    @RolesAllowed("network.configuration")
    @Path("/configurableComponents/configurations/_update")
    @Produces(MediaType.APPLICATION_JSON)
    @Consumes(MediaType.APPLICATION_JSON)
    public Response updateNetworkComponentConfigurations(UpdateComponentConfigurationRequest request) {
        request.validate();
        final FailureHandler failureHandler = new FailureHandler();
        final Map<String, Map<String, Object>> updates = new LinkedHashMap<>();
        for (ComponentConfigurationDTO componentConfig : request.getComponentConfigurations()) {
            final String pid = componentConfig.getPid();
            if (!isNetworkConfigurationPid(pid)) {
                continue;
            }
            failureHandler.runFallibleSubtask("update:" + pid, () -> {
                final Map<String, Object> properties = new LinkedHashMap<>(updates.getOrDefault(pid, Map.of()));
                properties.putAll(DTOUtil.dtosToConfigurationProperties(componentConfig.getProperties()));
                updateNetInterfaces(properties, pid);
                updates.put(pid, properties);
            });
        }
        failureHandler.checkStatus();
        updates.forEach(NetworkConfigurationRestService::validateFirewallRules);
        if (!updates.isEmpty()) {
            final List<ComponentConfiguration> configurations = new ArrayList<>();
            updates.forEach((pid, properties) ->
                    configurations.add(new ComponentConfigurationImpl(pid, null, properties)));
            // A separate snapshot could read the old provider state before Config Admin delivers the updates.
            failureHandler.runFallibleSubtask("update",
                    () -> this.configurationService.updateConfigurations(configurations, request.isTakeSnapshot()));
        } else if (request.isTakeSnapshot()) {
            failureHandler.runFallibleSubtask(SUBTASK_SNAPSHOT_TAG, () -> this.configurationService.snapshot());
        }
        failureHandler.checkStatus();
        return Response.ok().build();
    }

    /**
     * The legacy firewall parsers silently skip every row they cannot parse and map any
     * unrecognized masquerade token to false, so a submitted policy could be acknowledged
     * while a different one is persisted. Require that each row survives the parser and
     * that masquerade is spelled as a Boolean before anything is written.
     */
    private static void validateFirewallRules(String pid, Map<String, Object> properties) {
        boolean ipv6 = FIREWALL_IPV6_CONFIGURATION_SERVICE_PID.equals(pid);
        if (!ipv6 && !FIREWALL_CONFIGURATION_SERVICE_PID.equals(pid)) {
            return;
        }
        List<String> ruleProperties = ipv6
                ? List.of(FirewallConfigurationIPv6.OPEN_PORTS_IPV6_PROP_NAME,
                        FirewallConfigurationIPv6.PORT_FORWARDING_IPV6_PROP_NAME,
                        FirewallConfigurationIPv6.NAT_IPV6_PROP_NAME)
                : List.of(FirewallConfiguration.OPEN_PORTS_PROP_NAME, FirewallConfiguration.PORT_FORWARDING_PROP_NAME,
                        FirewallConfiguration.NAT_PROP_NAME);
        for (String property : ruleProperties) {
            if (!properties.containsKey(property)) {
                continue;
            }
            if (!(properties.get(property) instanceof String rules) || !rowsParseLosslessly(pid, property, rules)) {
                throw DefaultExceptionHandler.buildWebApplicationException(Status.BAD_REQUEST,
                        (property.endsWith(".nat") ? "Malformed NAT rules in " : "Malformed firewall rules in ") + property);
            }
        }
    }

    private static boolean rowsParseLosslessly(String pid, String property, String rules) {
        int masqueradeIndex = property.endsWith(".nat") ? 5 : property.endsWith(".port.forwarding") ? 6 : -1;
        int submitted = 0;
        for (String row : rules.split(";")) {
            if (row.isEmpty()) {
                continue;
            }
            submitted++;
            if (masqueradeIndex >= 0) {
                String[] fields = row.split(",");
                String token = fields.length > masqueradeIndex ? fields[masqueradeIndex] : "";
                if (!token.equalsIgnoreCase("true") && !token.equalsIgnoreCase("false")) {
                    return false;
                }
            }
        }
        Map<String, Object> single = Map.of(property, rules);
        FirewallConfiguration parsed = FIREWALL_IPV6_CONFIGURATION_SERVICE_PID.equals(pid)
                ? new FirewallConfigurationIPv6(single)
                : new FirewallConfiguration(single);
        int accepted = property.endsWith(".open.ports") ? parsed.getOpenPortConfigs().size()
                : property.endsWith(".port.forwarding") ? parsed.getPortForwardConfigs().size()
                        : parsed.getNatConfigs().size();
        // The parsers tolerate an optional trailing rule separator; nothing else may vanish.
        return submitted == accepted;
    }

    @GET
    @RolesAllowed("network.configuration")
    @Path("/factoryComponents")
    @Produces(MediaType.APPLICATION_JSON)
    public PidSet listFactoryComponentsPids() {
        return new PidSet(Collections.emptySet());
    }

    @POST
    @RolesAllowed("network.configuration")
    @Path("/factoryComponents")
    @Produces(MediaType.APPLICATION_JSON)
    @Consumes(MediaType.APPLICATION_JSON)
    public Response createNetworkFactoryComponents(CreateFactoryComponentConfigurationsRequest configs) {
        configs.validate();

        final FailureHandler handler = new FailureHandler();

        for (final FactoryComponentConfigurationDTO config : configs.getConfigs()) {
            handler.runFallibleSubtask("create:" + config.getPid(), () -> {

                throw new KuraException(KuraErrorCode.INVALID_PARAMETER,
                        "Factory pid doesn't correspond to a network component factory");

            });
        }

        if (configs.isTakeSnapshot()) {
            handler.runFallibleSubtask(SUBTASK_SNAPSHOT_TAG, () -> this.configurationService.snapshot());
        }

        handler.checkStatus();
        return Response.ok().build();
    }

    @DELETE
    @RolesAllowed("network.configuration")
    @Path("/factoryComponents/byPid")
    @Produces(MediaType.APPLICATION_JSON)
    @Consumes(MediaType.APPLICATION_JSON)
    public Response deleteFactoryConfigurations(final DeleteFactoryComponentRequest request) {
        request.validate();

        final FailureHandler handler = new FailureHandler();

        for (final String pid : request.getPids()) {
            handler.runFallibleSubtask("delete:" + pid, () -> {
                throw new KuraException(KuraErrorCode.INVALID_PARAMETER,
                        "Pid doesn't correspond to a network factory component");
            });
        }

        if (request.isTakeSnapshot()) {
            handler.runFallibleSubtask(SUBTASK_SNAPSHOT_TAG, () -> this.configurationService.snapshot());
        }

        handler.checkStatus();
        return Response.ok().build();
    }

    @GET
    @RolesAllowed("network.configuration")
    @Path("/factoryComponents/ocd")
    @Produces(MediaType.APPLICATION_JSON)
    public ComponentConfigurationList getFactoryComponentOcds() {

        return DTOUtil.toComponentConfigurationList(Collections.emptyList(), this.cryptoService, false);
    }

    @POST
    @RolesAllowed("network.configuration")
    @Path("/factoryComponents/ocd/byFactoryPid")
    @Produces(MediaType.APPLICATION_JSON)
    @Consumes(MediaType.APPLICATION_JSON)
    public ComponentConfigurationList getFactoryComponentOcdsByPid(final PidSet factoryPids) {
        factoryPids.validate();
        return DTOUtil.toComponentConfigurationList(Collections.emptyList(), this.cryptoService, false);
    }

    /*
     * Utils
     */

    private boolean isNetworkConfigurationPid(String pid) {
        boolean result = false;
        for (String filter : NETWORK_CONFIGURATION_PIDS) {
            if (pid.equals(filter)) {
                result = true;
            }
        }
        return result;
    }

    private void updateNetInterfaces(Map<String, Object> configurationProperties, String pid) throws KuraException {
        if (pid.equals(NETWORK_CONFIGURATION_SERVICE_PID)) {
            Map<String, Object> properties = this.configurationService.getComponentConfiguration(pid)
                    .getConfigurationProperties();
            String netInterfaces = (String) properties.getOrDefault("net.interfaces", "");
            Set<String> interfaceNames = new LinkedHashSet<>(Arrays.asList(netInterfaces.split(",")));
            interfaceNames.remove("");
            configurationProperties.keySet().forEach(key -> parseInterfaceName(key).ifPresent(interfaceNames::add));
            configurationProperties.put("net.interfaces", String.join(",", interfaceNames));
        }
    }

    private Optional<String> parseInterfaceName(String key) {
        return Optional.ofNullable(StringUtils.substringBetween(key, "net.interface.", ".config."));
    }
}
