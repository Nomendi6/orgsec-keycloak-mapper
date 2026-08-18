package com.nomendi6.orgsec.keycloak;

/**
 * Coarse public token-endpoint error class. Diagnostic IDs are not public.
 */
public enum OrgSecErrorClass {
    ORGSEC_DENIED(400, "orgsec_access_denied", "OrgSec access denied"),
    ORGSEC_UNAVAILABLE(503, "orgsec_temporarily_unavailable", "OrgSec temporarily unavailable"),
    ORGSEC_FAILURE(500, "orgsec_server_error", "OrgSec server error");

    private final int httpStatus;
    private final String error;
    private final String errorDescription;

    OrgSecErrorClass(int httpStatus, String error, String errorDescription) {
        this.httpStatus = httpStatus;
        this.error = error;
        this.errorDescription = errorDescription;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public String error() {
        return error;
    }

    public String errorDescription() {
        return errorDescription;
    }
}
