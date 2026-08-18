package com.nomendi6.orgsec.keycloak;

import java.net.URI;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Shared Admin/runtime mapper config scan. Realm import skips {@code validateConfig}.
 */
public final class OrgSecMapperConfig {

    public enum Mode {
        ADMIN,
        RUNTIME_OAUTH,
        RUNTIME_LEGACY
    }

    private static final Set<String> AUTH_TYPES = Set.of(
            OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS,
            "bearer",
            "api-key",
            "basic"
    );

    private final String apiUrl;
    private final String authType;
    private final String callbackClientId;
    private final int timeoutSeconds;
    private final String claimName;
    private final boolean includeMemberships;
    private final boolean personRequired;
    private final boolean qualificationProfile;

    private OrgSecMapperConfig(
            String apiUrl,
            String authType,
            String callbackClientId,
            int timeoutSeconds,
            String claimName,
            boolean includeMemberships,
            boolean personRequired,
            boolean qualificationProfile
    ) {
        this.apiUrl = apiUrl;
        this.authType = authType;
        this.callbackClientId = callbackClientId;
        this.timeoutSeconds = timeoutSeconds;
        this.claimName = claimName;
        this.includeMemberships = includeMemberships;
        this.personRequired = personRequired;
        this.qualificationProfile = qualificationProfile;
    }

    public String apiUrl() {
        return apiUrl;
    }

    public String authType() {
        return authType;
    }

    public String callbackClientId() {
        return callbackClientId;
    }

    public int timeoutSeconds() {
        return timeoutSeconds;
    }

    public String claimName() {
        return claimName;
    }

    public boolean includeMemberships() {
        return includeMemberships;
    }

    public boolean personRequired() {
        return personRequired;
    }

    public boolean qualificationProfile() {
        return qualificationProfile;
    }

    public boolean oauth() {
        return OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS.equals(authType);
    }

    public static OrgSecMapperConfig parse(Map<String, String> config, Mode mode) {
        Map<String, String> values = config == null ? Map.of() : config;
        String authType = normalizeAuthType(values.get(OrgSecProtocolMapper.CONFIG_AUTH_TYPE), mode);
        String apiUrl = requireUrl(values.get(OrgSecProtocolMapper.CONFIG_API_URL), mode);
        int timeout = parseTimeout(values.get(OrgSecProtocolMapper.CONFIG_TIMEOUT));
        String claimName = parseClaimName(values.get(OrgSecProtocolMapper.CONFIG_CLAIM_NAME));
        boolean includeMemberships = parseBoolean(values.get(OrgSecProtocolMapper.CONFIG_INCLUDE_MEMBERSHIPS), true);
        boolean personRequired = parseBoolean(values.get(OrgSecProtocolMapper.CONFIG_PERSON_REQUIRED), false);
        boolean qualification = parseBoolean(values.get(OrgSecProtocolMapper.CONFIG_QUALIFICATION_PROFILE), false);

        if (OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS.equals(authType)) {
            requireOauthKeys(values);
        }
        if (mode == Mode.ADMIN && isStaticAuth(authType)) {
            String token = values.get(OrgSecProtocolMapper.CONFIG_AUTH_TOKEN);
            if (token == null || token.isBlank()) {
                throw new AuthConfigException("api.auth.token is required");
            }
        }
        if (qualification) {
            if (!personRequired) {
                throw new AuthConfigException("qualification.profile requires person.required=true");
            }
            if (!includeMemberships) {
                throw new AuthConfigException("qualification.profile requires include.memberships=true");
            }
            if (!OrgSecMapperLimits.DEFAULT_CLAIM_NAME.equals(claimName)) {
                throw new AuthConfigException("qualification.profile requires claim.name=orgsec");
            }
        }
        return new OrgSecMapperConfig(
                apiUrl,
                authType,
                values.get(OrgSecProtocolMapper.CONFIG_CLIENT_ID),
                timeout,
                claimName,
                includeMemberships,
                personRequired,
                qualification);
    }

    static String normalizeAuthType(String raw, Mode mode) {
        if (raw == null || raw.isBlank()) {
            if (mode == Mode.RUNTIME_LEGACY) {
                return "bearer";
            }
            if (mode == Mode.ADMIN) {
                return "bearer";
            }
            throw new AuthConfigException("api.auth.type is required");
        }
        String authType = raw.toLowerCase(Locale.ROOT);
        if (!AUTH_TYPES.contains(authType)) {
            throw new AuthConfigException("api.auth.type is not supported");
        }
        return authType;
    }

    static String requireUrl(String raw, Mode mode) {
        if (raw == null || raw.isBlank()) {
            if (mode == Mode.RUNTIME_LEGACY) {
                return raw;
            }
            throw new AuthConfigException("api.url is required");
        }
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException ex) {
            throw new AuthConfigException("api.url is not a valid URI");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new AuthConfigException("api.url must be http or https");
        }
        if (uri.getUserInfo() != null) {
            throw new AuthConfigException("api.url must not contain userinfo");
        }
        if (uri.getQuery() != null || uri.getRawQuery() != null) {
            throw new AuthConfigException("api.url must not contain a query");
        }
        if (uri.getFragment() != null || uri.getRawFragment() != null) {
            throw new AuthConfigException("api.url must not contain a fragment");
        }
        if (uri.getHost() == null || uri.getPath() == null || uri.getPath().isBlank()) {
            throw new AuthConfigException("api.url must include host and path");
        }
        if ("http".equals(scheme)
                && !OrgSecMapperLimits.HTTP_HOSTS.contains(uri.getHost().toLowerCase(Locale.ROOT))) {
            throw new AuthConfigException("api.url must use https outside the acceptance host allowlist");
        }
        return raw;
    }

    static int parseTimeout(String raw) {
        if (raw == null || raw.isBlank()) {
            return OrgSecMapperLimits.TIMEOUT_DEFAULT_SECONDS;
        }
        int timeout;
        try {
            timeout = Integer.parseInt(raw.trim());
        } catch (NumberFormatException ex) {
            throw new AuthConfigException("api.timeout must be an integer");
        }
        if (timeout < OrgSecMapperLimits.TIMEOUT_MIN_SECONDS
                || timeout > OrgSecMapperLimits.TIMEOUT_MAX_SECONDS) {
            throw new AuthConfigException("api.timeout must be between 1 and 5 seconds");
        }
        return timeout;
    }

    static String parseClaimName(String raw) {
        if (raw == null || raw.isBlank()) {
            return OrgSecMapperLimits.DEFAULT_CLAIM_NAME;
        }
        if (raw.contains(".")) {
            throw new AuthConfigException("claim.name must be a top-level name");
        }
        if (OrgSecMapperLimits.RESERVED_CLAIM_NAMES.contains(raw)) {
            throw new AuthConfigException("claim.name is reserved");
        }
        if (!OrgSecMapperLimits.CLAIM_NAME.matcher(raw).matches()) {
            throw new AuthConfigException("claim.name is not a valid top-level name");
        }
        return raw;
    }

    static void requireOauthKeys(Map<String, String> values) {
        String tokenUrl = values.get(OrgSecProtocolMapper.CONFIG_TOKEN_URL);
        String clientId = values.get(OrgSecProtocolMapper.CONFIG_CLIENT_ID);
        String vault = values.get(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT);
        String staticToken = values.get(OrgSecProtocolMapper.CONFIG_AUTH_TOKEN);
        if (tokenUrl == null || tokenUrl.isBlank()) {
            throw new AuthConfigException("api.auth.token-url is required");
        }
        ClientCredentialsTokenSource.validateTokenUrl(tokenUrl);
        if (clientId == null || clientId.isBlank()) {
            throw new AuthConfigException("api.auth.client-id is required");
        }
        VaultExpressions.requireValid(vault);
        if (staticToken != null && !staticToken.isBlank()) {
            throw new AuthConfigException("oauth-client-credentials must not set api.auth.token");
        }
        String scope = values.get(OrgSecProtocolMapper.CONFIG_AUTH_SCOPE);
        if (scope != null && scope.contains(" ")) {
            throw new AuthConfigException("api.auth.scope must be at most one scope");
        }
    }

    private static boolean isStaticAuth(String authType) {
        return "bearer".equals(authType) || "api-key".equals(authType) || "basic".equals(authType);
    }

    private static boolean parseBoolean(String raw, boolean defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        if ("true".equalsIgnoreCase(raw) || "false".equalsIgnoreCase(raw)) {
            return Boolean.parseBoolean(raw);
        }
        throw new AuthConfigException("boolean mapper option has an invalid value");
    }
}
