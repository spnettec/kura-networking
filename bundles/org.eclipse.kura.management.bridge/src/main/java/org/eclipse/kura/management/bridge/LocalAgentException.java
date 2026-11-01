package org.eclipse.kura.management.bridge;

import java.io.IOException;

/** A protocol code and original request ID; TIMEOUT is not proof of cancellation. */
public final class LocalAgentException extends IOException {
    private static final long serialVersionUID = 1L;
    private final String code;
    private final String requestId;

    public LocalAgentException(String code, String requestId) {
        super(code);
        this.code = code;
        this.requestId = requestId;
    }

    public String getCode() { return this.code; }
    public String getRequestId() { return this.requestId; }
}
