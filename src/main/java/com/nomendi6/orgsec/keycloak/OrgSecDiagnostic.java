package com.nomendi6.orgsec.keycloak;

/**
 * Protected diagnostic cause. Never written into the public token-endpoint body.
 */
public enum OrgSecDiagnostic {
    PERSON_REQUIRED(OrgSecErrorClass.ORGSEC_DENIED),
    IDENTITY_MISMATCH(OrgSecErrorClass.ORGSEC_DENIED),
    MEMBERSHIP_INVALID(OrgSecErrorClass.ORGSEC_DENIED),
    CLAIM_TOO_LARGE(OrgSecErrorClass.ORGSEC_DENIED),

    CALLBACK_RATE_LIMITED(OrgSecErrorClass.ORGSEC_UNAVAILABLE),
    CALLBACK_UPSTREAM_UNAVAILABLE(OrgSecErrorClass.ORGSEC_UNAVAILABLE),
    CALLBACK_TIMEOUT(OrgSecErrorClass.ORGSEC_UNAVAILABLE),
    BULKHEAD_REJECTED(OrgSecErrorClass.ORGSEC_UNAVAILABLE),

    CALLBACK_AUTH_FAILED(OrgSecErrorClass.ORGSEC_FAILURE),
    TOKEN_RESPONSE_INVALID(OrgSecErrorClass.ORGSEC_FAILURE),
    PERSON_RESPONSE_INVALID(OrgSecErrorClass.ORGSEC_FAILURE),
    MAPPER_CONFIG_INVALID(OrgSecErrorClass.ORGSEC_FAILURE),
    VAULT_SECRET_UNAVAILABLE(OrgSecErrorClass.ORGSEC_FAILURE),
    MAPPER_INTERNAL_ERROR(OrgSecErrorClass.ORGSEC_FAILURE);

    private final OrgSecErrorClass errorClass;

    OrgSecDiagnostic(OrgSecErrorClass errorClass) {
        this.errorClass = errorClass;
    }

    public OrgSecErrorClass errorClass() {
        return errorClass;
    }
}
