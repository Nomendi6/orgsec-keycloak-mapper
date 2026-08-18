package com.nomendi6.orgsec.keycloak;

/**
 * Invalid mapper auth configuration. Fail-closed for oauth-client-credentials.
 */
public class AuthConfigException extends RuntimeException {

    private final OrgSecDiagnostic diagnostic;

    public AuthConfigException(String message) {
        this(message, OrgSecDiagnostic.MAPPER_CONFIG_INVALID);
    }

    public AuthConfigException(String message, OrgSecDiagnostic diagnostic) {
        super(message);
        this.diagnostic = diagnostic == null ? OrgSecDiagnostic.MAPPER_CONFIG_INVALID : diagnostic;
    }

    public AuthConfigException(String message, Throwable cause) {
        this(message, OrgSecDiagnostic.MAPPER_CONFIG_INVALID, cause);
    }

    public AuthConfigException(String message, OrgSecDiagnostic diagnostic, Throwable cause) {
        super(message, cause);
        this.diagnostic = diagnostic == null ? OrgSecDiagnostic.MAPPER_CONFIG_INVALID : diagnostic;
    }

    public OrgSecDiagnostic diagnostic() {
        return diagnostic;
    }
}
