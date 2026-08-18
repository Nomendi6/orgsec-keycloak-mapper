package com.nomendi6.orgsec.keycloak;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * Mapper-owned input limits. Overflow is fail-closed and never truncated.
 */
public final class OrgSecMapperLimits {

    public static final int PERSON_BODY_BYTES = 256 * 1024;
    public static final int TOKEN_RESPONSE_BODY_BYTES = 64 * 1024;
    public static final int CALLBACK_ACCESS_TOKEN_BYTES = 32 * 1024;
    public static final int MEMBERSHIPS = 128;
    public static final int ROLE_IDS_PER_MEMBERSHIP = 64;
    public static final int ROLE_IDS_TOTAL = 1024;
    public static final int SCALAR_UTF8_BYTES = 256;
    public static final int SERIALIZED_CLAIM_BYTES = 16 * 1024;
    public static final int TIMEOUT_MIN_SECONDS = 1;
    public static final int TIMEOUT_MAX_SECONDS = 5;
    public static final int TIMEOUT_DEFAULT_SECONDS = 5;
    public static final String DEFAULT_CLAIM_NAME = "orgsec";
    public static final Pattern CLAIM_NAME = Pattern.compile("^[A-Za-z][A-Za-z0-9_-]{0,63}$");
    public static final Pattern PATH_ID = Pattern.compile("^[A-Za-z0-9_]{1,30}$");
    public static final Set<String> RESERVED_CLAIM_NAMES = Set.of(
            "sub", "aud", "azp", "iss", "exp", "iat", "jti"
    );
    public static final Set<String> HTTP_HOSTS = Set.of(
            "localhost", "127.0.0.1", "::1", "app", "keycloak"
    );

    private OrgSecMapperLimits() {
    }

    public static boolean withinScalarLimit(String value) {
        if (value == null) {
            return true;
        }
        return value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length <= SCALAR_UTF8_BYTES;
    }
}
