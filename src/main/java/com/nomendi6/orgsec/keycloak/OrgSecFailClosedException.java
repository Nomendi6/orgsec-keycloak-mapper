package com.nomendi6.orgsec.keycloak;

import org.keycloak.OAuth2Constants;
import org.keycloak.services.ErrorResponseException;

import jakarta.ws.rs.core.Response;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Fail-closed token-endpoint error. {@link ErrorResponseException#getResponse()} marks rollback.
 */
public final class OrgSecFailClosedException extends ErrorResponseException {

    public static final String KEY_ERROR = "error";
    public static final String KEY_ERROR_DESCRIPTION = "error_description";
    public static final String KEY_ORGSEC_CLASS = "orgsec_class";
    public static final String KEY_ORGSEC_RECOVERY = "orgsec_recovery";
    public static final String KEY_ORGSEC_RETRYABLE = "orgsec_retryable";
    public static final String RECOVERY_RESTART_AUTHORIZATION = "restart_authorization";
    public static final String RECOVERY_REPEAT_TOKEN_REQUEST = "repeat_token_request";
    public static final String RETRY_AFTER_SECONDS = "5";

    private final OrgSecErrorClass errorClass;
    private final OrgSecDiagnostic diagnostic;
    private final String grantType;

    public OrgSecFailClosedException(OrgSecErrorClass errorClass, OrgSecDiagnostic diagnostic, String grantType) {
        super(buildResponse(errorClass, grantType));
        if (errorClass == null || diagnostic == null) {
            throw new IllegalArgumentException("error class and diagnostic are required");
        }
        if (diagnostic.errorClass() != errorClass) {
            throw new IllegalArgumentException("diagnostic " + diagnostic + " does not map to " + errorClass);
        }
        this.errorClass = errorClass;
        this.diagnostic = diagnostic;
        this.grantType = grantType == null || grantType.isBlank()
                ? OAuth2Constants.AUTHORIZATION_CODE
                : grantType;
    }

    public static OrgSecFailClosedException of(OrgSecDiagnostic diagnostic, String grantType) {
        return new OrgSecFailClosedException(diagnostic.errorClass(), diagnostic, grantType);
    }

    public OrgSecErrorClass errorClass() {
        return errorClass;
    }

    public OrgSecDiagnostic diagnostic() {
        return diagnostic;
    }

    public String grantType() {
        return grantType;
    }

    public static boolean isRepeatableGrant(String grantType) {
        return OAuth2Constants.REFRESH_TOKEN.equals(grantType)
                || OAuth2Constants.PASSWORD.equals(grantType);
    }

    static Response buildResponse(OrgSecErrorClass errorClass, String grantType) {
        OrgSecErrorResponse response = new OrgSecErrorResponse(errorClass.httpStatus(), publicBody(errorClass, grantType));
        if (errorClass == OrgSecErrorClass.ORGSEC_UNAVAILABLE && isRepeatableGrant(grantType)) {
            response.header("Retry-After", RETRY_AFTER_SECONDS);
        }
        return response;
    }

    public static Map<String, Object> publicBody(OrgSecErrorClass errorClass, String grantType) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(KEY_ERROR, errorClass.error());
        body.put(KEY_ERROR_DESCRIPTION, errorClass.errorDescription());
        body.put(KEY_ORGSEC_CLASS, errorClass.name());
        if (errorClass == OrgSecErrorClass.ORGSEC_UNAVAILABLE) {
            boolean retryable = isRepeatableGrant(grantType);
            body.put(KEY_ORGSEC_RECOVERY, retryable ? RECOVERY_REPEAT_TOKEN_REQUEST : RECOVERY_RESTART_AUTHORIZATION);
            body.put(KEY_ORGSEC_RETRYABLE, retryable);
        }
        return body;
    }
}
