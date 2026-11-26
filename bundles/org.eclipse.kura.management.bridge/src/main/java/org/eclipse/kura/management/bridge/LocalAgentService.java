package org.eclipse.kura.management.bridge;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/** Bounded calls over the authenticated local connection; never retries a mutation. */
public interface LocalAgentService {
    boolean isConnected();

    /** Reuse a mutation ID only for identical method/content; query its outcome with a separate ID. */
    JsonElement request(String requestId, String method, JsonObject parameters) throws LocalAgentException;

    /** Identity of the actual current registered connection; null on older providers. @since 1.2 */
    default String connectionIdentity(){return null;}

    /** Bounded request on that same connection, never following a replacement. @since 1.2 */
    default JsonElement requestOnConnection(String connectionIdentity,String requestId,String method,JsonObject parameters,
            java.time.Duration budget) throws LocalAgentException {
        throw new LocalAgentException("UNSUPPORTED",requestId);
    }
}
