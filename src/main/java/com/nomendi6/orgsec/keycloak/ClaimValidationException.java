package com.nomendi6.orgsec.keycloak;

/**
 * Person snapshot or serialized claim violated mapper-owned identity or size rules.
 */
public final class ClaimValidationException extends RuntimeException {

    private final OrgSecDiagnostic diagnostic;

    public ClaimValidationException(OrgSecDiagnostic diagnostic, String message) {
        super(message);
        this.diagnostic = diagnostic == null ? OrgSecDiagnostic.MEMBERSHIP_INVALID : diagnostic;
    }

    public OrgSecDiagnostic diagnostic() {
        return diagnostic;
    }
}
