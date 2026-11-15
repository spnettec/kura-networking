/* SPDX-License-Identifier: EPL-2.0 */
package org.eclipse.kura.management.bridge;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.util.Set;
import org.eclipse.kura.configuration.RecoveryCompletionService;

/** A separate write capability; accepts no file path, unit, command or expected configuration value. */
final class RecoveryCompletionCommand {
    static JsonObject complete(RecoveryCompletionService service, JsonObject params) throws Exception {
        if (!params.keySet().equals(Set.of("challenge", "completionId", "decisionSha256", "healthReceiptSha256",
                "policySha256", "notAfterUnixMillis", "bounds")) || !params.get("challenge").isJsonObject()
                || !params.get("bounds").isJsonObject()) {
            throw new IllegalArgumentException();
        }
        String id=text(params,"completionId");
        if (!id.matches("complete-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) { throw new IllegalArgumentException(); }
        String decision=text(params,"decisionSha256"), health=text(params,"healthReceiptSha256"), policy=text(params,"policySha256");
        for (String value : new String[]{decision,health,policy}) {
            if (!value.matches("[0-9a-f]{64}")) { throw new IllegalArgumentException(); }
        }
        var time=params.get("notAfterUnixMillis");
        if (!time.isJsonPrimitive() || !time.getAsJsonPrimitive().isNumber()
                || !time.toString().matches("[1-9][0-9]{0,15}")) { throw new IllegalArgumentException(); }
        var bounds=params.getAsJsonObject("bounds");
        if (!bounds.keySet().equals(Set.of("sourceCount","managedCount","propertyCount","materializedSelfPids"))) {
            throw new IllegalArgumentException();
        }
        var limits=new RecoveryCompletionService.Bounds(count(bounds,"sourceCount",4096),count(bounds,"managedCount",4096),
                count(bounds,"propertyCount",65536),RecoveryVerificationCommand.names(bounds,"materializedSelfPids"));
        var request=new RecoveryCompletionService.Request(RecoveryVerificationCommand.challenge(params.getAsJsonObject("challenge")),
                id,decision,health,policy,Long.parseLong(time.toString()),limits);
        return new Gson().toJsonTree(service.complete(request)).getAsJsonObject();
    }
    private static String text(JsonObject params,String key) {
        var value=params.get(key);
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) { throw new IllegalArgumentException(); }
        return value.getAsString();
    }
    private static int count(JsonObject params,String key,int maximum) {
        var value=params.get(key);
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()
                || !value.toString().matches("0|[1-9][0-9]{0,5}")) { throw new IllegalArgumentException(); }
        int number=Integer.parseInt(value.toString());
        if(number>maximum){throw new IllegalArgumentException();} return number;
    }
}
