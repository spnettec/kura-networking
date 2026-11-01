package org.eclipse.kura.management.bridge;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/** Bounded calls over the authenticated local connection; never retries a mutation. */
public interface LocalAgentService {
    boolean isConnected();

    /** Reuse a mutation ID only for identical method/content; query its outcome with a separate ID. */
    JsonElement request(String requestId, String method, JsonObject parameters) throws LocalAgentException;
}
