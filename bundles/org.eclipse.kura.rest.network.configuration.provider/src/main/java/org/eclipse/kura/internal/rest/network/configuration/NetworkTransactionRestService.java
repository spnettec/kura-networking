/*******************************************************************************
 * Copyright (c) 2026 YOFC and/or its affiliates and others
 * SPDX-License-Identifier: EPL-2.0
 *******************************************************************************/
package org.eclipse.kura.internal.rest.network.configuration;

import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.eclipse.kura.net.transaction.NetworkTransactionException;
import org.eclipse.kura.net.transaction.NetworkTransactionService;
import org.osgi.service.useradmin.Role;
import org.osgi.service.useradmin.UserAdmin;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.ToNumberPolicy;
import com.google.gson.reflect.TypeToken;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

/** Additive transaction endpoints; original configuration endpoints retain their contracts. */
@Path("networkConfiguration/v1/transactions")
@Produces(MediaType.APPLICATION_JSON)
public final class NetworkTransactionRestService {
    private static final Gson VALUES = new GsonBuilder()
            .setObjectToNumberStrategy(ToNumberPolicy.BIG_DECIMAL).create();
    private volatile NetworkTransactionService service;

    public void setNetworkTransactionService(NetworkTransactionService service) { this.service = service; }
    public void unsetNetworkTransactionService(NetworkTransactionService service) {
        if (this.service == service) { this.service = null; }
    }
    public void setUserAdmin(UserAdmin userAdmin) {
        userAdmin.createRole("kura.permission.rest.network.configuration", Role.GROUP);
    }

    @GET
    @Path("/view")
    @RolesAllowed("network.configuration")
    public Response view() {
        return invoke(service -> service.getNetworkView(), false);
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @RolesAllowed("network.configuration")
    public Response prepare(JsonObject request) {
        try {
            fields(request, Set.of("requestId", "change"));
            String requestId = string(request, "requestId", 64);
            if (!requestId.matches("[A-Za-z0-9_.:-]+")) { throw invalid(); }
            JsonElement change = request.get("change");
            if (change == null || !change.isJsonObject()) { throw invalid(); }
            // Gson's default raw Map reader uses doubles. Never let a revision go through it.
            Map<String, Object> values = VALUES.fromJson(change, new TypeToken<Map<String, Object>>() { }.getType());
            return invoke(service -> service.prepareNetworkChange(requestId, values), true);
        } catch (NetworkTransactionException e) { return failure(e); }
    }

    @GET
    @Path("/{transactionId}")
    @RolesAllowed("network.configuration")
    public Response transaction(@PathParam("transactionId") String transactionId) {
        return invoke(service -> service.getNetworkTransaction(transactionId(transactionId)), false);
    }

    @POST
    @Path("/{transactionId}/confirm")
    @Consumes(MediaType.APPLICATION_JSON)
    @RolesAllowed("network.configuration")
    public Response confirm(@PathParam("transactionId") String transactionId, JsonObject request) {
        return action(transactionId, request, true);
    }

    @POST
    @Path("/{transactionId}/rollback")
    @Consumes(MediaType.APPLICATION_JSON)
    @RolesAllowed("network.configuration")
    public Response rollback(@PathParam("transactionId") String transactionId, JsonObject request) {
        return action(transactionId, request, false);
    }

    private Response action(String transactionId, JsonObject request, boolean confirm) {
        try {
            String id = transactionId(transactionId);
            fields(request, Set.of("confirmationToken"));
            String token = string(request, "confirmationToken", 256);
            return invoke(service -> confirm ? service.confirmNetworkChange(id, token)
                    : service.rollbackNetworkChange(id, token), false);
        } catch (NetworkTransactionException e) { return failure(e); }
    }

    private interface Operation {
        Map<String, Object> call(NetworkTransactionService service) throws NetworkTransactionException;
    }

    private Response invoke(Operation operation, boolean prepared) {
        NetworkTransactionService current = this.service;
        if (current == null) { return failure(new NetworkTransactionException("AGENT_UNAVAILABLE", "")); }
        try {
            Map<String, Object> result = operation.call(current);
            if (result == null) { return failure(new NetworkTransactionException("PROTOCOL_MISMATCH", "")); }
            // 202 means a candidate awaits explicit confirmation, never a completed network change.
            int status = prepared && "WAIT_CONFIRM".equals(result.get("state")) ? 202 : 200;
            return response(status, result);
        } catch (NetworkTransactionException e) { return failure(e); }
    }

    private static Response failure(NetworkTransactionException exception) {
        String code = exception.getCode();
        int status;
        switch (code) {
        case "INVALID_ARGUMENT": status = 400; break;
        case "FORBIDDEN": status = 403; break;
        case "NOT_FOUND": status = 404; break;
        case "CONFLICT": case "RECOVERY_REQUIRED": status = 409; break;
        case "UNSUPPORTED": status = 422; break;
        case "RESOURCE_EXHAUSTED": status = 429; break;
        case "TIMEOUT": status = 504; break;
        case "PROTOCOL_MISMATCH": status = 502; break;
        default: code = "AGENT_UNAVAILABLE"; status = 503;
        }
        String requestId = exception.getRequestId();
        if (requestId == null || !requestId.matches("[A-Za-z0-9_.:-]{1,64}")) {
            requestId = UUID.randomUUID().toString();
        }
        return response(status, Map.of("error", Map.of("code", code, "requestId", requestId)));
    }

    private static Response response(int status, Object value) {
        return Response.status(status).type(MediaType.APPLICATION_JSON_TYPE).entity(value)
                .header("Cache-Control", "no-store").header("Pragma", "no-cache").build();
    }

    private static String transactionId(String id) throws NetworkTransactionException {
        if (id == null || !id.matches("[A-Za-z0-9_-]{1,128}")) { throw invalid(); }
        return id;
    }

    private static void fields(JsonObject request, Set<String> expected) throws NetworkTransactionException {
        if (request == null || !request.keySet().equals(expected)) { throw invalid(); }
    }

    private static String string(JsonObject request, String key, int max) throws NetworkTransactionException {
        JsonElement element = request.get(key);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) { throw invalid(); }
        String value = element.getAsString();
        if (value.isBlank() || value.length() > max || value.chars().anyMatch(Character::isISOControl)) { throw invalid(); }
        return value;
    }

    private static NetworkTransactionException invalid() {
        return new NetworkTransactionException("INVALID_ARGUMENT", "");
    }
}
