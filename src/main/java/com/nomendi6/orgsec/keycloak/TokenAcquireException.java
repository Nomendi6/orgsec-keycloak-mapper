package com.nomendi6.orgsec.keycloak;

/**
 * client_credentials token endpoint failed or returned an unusable token.
 */
public class TokenAcquireException extends RuntimeException {

    public enum Kind {
        CREDENTIAL_REJECTED,
        TRANSIENT,
        TIMEOUT,
        NETWORK,
        INVALID_RESPONSE,
        INTERRUPTED
    }

    private final Kind kind;

    public TokenAcquireException(String message) {
        this(message, Kind.INVALID_RESPONSE);
    }

    public TokenAcquireException(String message, Kind kind) {
        super(message);
        this.kind = kind == null ? Kind.INVALID_RESPONSE : kind;
    }

    public TokenAcquireException(String message, Throwable cause) {
        this(message, Kind.INVALID_RESPONSE, cause);
    }

    public TokenAcquireException(String message, Kind kind, Throwable cause) {
        super(message, cause);
        this.kind = kind == null ? Kind.INVALID_RESPONSE : kind;
    }

    public Kind kind() {
        return kind;
    }

    public OrgSecDiagnostic diagnostic() {
        return switch (kind) {
            case CREDENTIAL_REJECTED -> OrgSecDiagnostic.CALLBACK_AUTH_FAILED;
            case TRANSIENT, NETWORK -> OrgSecDiagnostic.CALLBACK_UPSTREAM_UNAVAILABLE;
            case TIMEOUT -> OrgSecDiagnostic.CALLBACK_TIMEOUT;
            case INVALID_RESPONSE -> OrgSecDiagnostic.TOKEN_RESPONSE_INVALID;
            case INTERRUPTED -> OrgSecDiagnostic.MAPPER_INTERNAL_ERROR;
        };
    }
}
