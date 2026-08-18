package com.nomendi6.orgsec.keycloak;

/**
 * Person API rejected the callback credential.
 */
public class CallbackAuthException extends IllegalStateException {

    private final int statusCode;

    public CallbackAuthException(int statusCode) {
        super("Person API authentication error: " + statusCode);
        this.statusCode = statusCode;
    }

    public int getStatusCode() {
        return statusCode;
    }
}
