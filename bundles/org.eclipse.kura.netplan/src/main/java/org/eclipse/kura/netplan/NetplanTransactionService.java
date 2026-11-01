package org.eclipse.kura.netplan;

import org.eclipse.kura.management.bridge.LocalAgentException;

import com.google.gson.JsonObject;

/** Explicit transactions. Request acceptance is never a confirmed network change. */
public interface NetplanTransactionService {
    JsonObject view() throws LocalAgentException;
    /** Reuse requestId only for the identical change. A timeout may have applied the candidate. */
    JsonObject prepare(String requestId, JsonObject change) throws LocalAgentException;
    JsonObject transaction(String transactionId) throws LocalAgentException;
    JsonObject confirm(String transactionId, String confirmationToken) throws LocalAgentException;
    JsonObject rollback(String transactionId, String confirmationToken) throws LocalAgentException;
}
