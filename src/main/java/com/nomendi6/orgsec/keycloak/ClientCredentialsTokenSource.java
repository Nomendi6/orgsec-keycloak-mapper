package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Acquires and caches {@code client_credentials} tokens with {@code client_secret_basic}.
 */
public final class ClientCredentialsTokenSource {

    private static final Logger log = Logger.getLogger(ClientCredentialsTokenSource.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final int MAX_BODY_BYTES = 64 * 1024;
    private static final ClientCredentialsTokenSource INSTANCE = new ClientCredentialsTokenSource();

    private final HttpClient httpClient;
    private final Map<String, CachedToken> cache = new ConcurrentHashMap<>();
    private final Map<String, Object> locks = new ConcurrentHashMap<>();

    ClientCredentialsTokenSource() {
        this(HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build());
    }

    ClientCredentialsTokenSource(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    public static ClientCredentialsTokenSource shared() {
        return INSTANCE;
    }

    public String getAccessToken(String tokenUrl, String clientId, String clientSecret, String scope, Duration timeout) {
        validateTokenUrl(tokenUrl);
        if (clientId == null || clientId.isBlank()) {
            throw new AuthConfigException("api.auth.client-id is required");
        }
        if (clientSecret == null || clientSecret.isBlank()) {
            throw new AuthConfigException("callback client secret is empty", OrgSecDiagnostic.VAULT_SECRET_UNAVAILABLE);
        }
        if (scope != null && scope.isBlank()) {
            scope = null;
        }
        if (scope != null && scope.contains(" ")) {
            throw new AuthConfigException("api.auth.scope must be at most one scope");
        }

        String cacheKey = tokenUrl + "\0" + clientId + "\0" + String.valueOf(scope);
        CachedToken cached = cache.get(cacheKey);
        if (cached != null && cached.isValid()) {
            return cached.token();
        }

        Object lock = locks.computeIfAbsent(cacheKey, key -> new Object());
        synchronized (lock) {
            cached = cache.get(cacheKey);
            if (cached != null && cached.isValid()) {
                return cached.token();
            }
            TokenResponse acquired = acquireWithRetry(tokenUrl, clientId, clientSecret, scope, timeout);
            cache.put(cacheKey, new CachedToken(acquired.accessToken(), Instant.now().plusSeconds(acquired.cacheTtlSeconds())));
            return acquired.accessToken();
        }
    }

    public void invalidate(String tokenUrl, String clientId, String scope) {
        if (scope != null && scope.isBlank()) {
            scope = null;
        }
        cache.remove(tokenUrl + "\0" + clientId + "\0" + String.valueOf(scope));
    }

    static void validateTokenUrl(String tokenUrl) {
        if (tokenUrl == null || tokenUrl.isBlank()) {
            throw new AuthConfigException("api.auth.token-url is required");
        }
        URI uri;
        try {
            uri = URI.create(tokenUrl);
        } catch (IllegalArgumentException ex) {
            throw new AuthConfigException("api.auth.token-url is not a valid URI");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new AuthConfigException("api.auth.token-url must be http or https");
        }
        if (uri.getUserInfo() != null) {
            throw new AuthConfigException("api.auth.token-url must not contain userinfo");
        }
        if (uri.getQuery() != null || uri.getRawQuery() != null) {
            throw new AuthConfigException("api.auth.token-url must not contain a query");
        }
        if (uri.getFragment() != null || uri.getRawFragment() != null) {
            throw new AuthConfigException("api.auth.token-url must not contain a fragment");
        }
        if (uri.getHost() == null || uri.getPath() == null || uri.getPath().isBlank()) {
            throw new AuthConfigException("api.auth.token-url must include host and path");
        }
    }

    static String clientSecretBasic(String clientId, String clientSecret) {
        String encodedId = formEncode(clientId);
        String encodedSecret = formEncode(clientSecret);
        return Base64.getEncoder().encodeToString(
                (encodedId + ":" + encodedSecret).getBytes(StandardCharsets.UTF_8)
        );
    }

    private TokenResponse acquireWithRetry(
            String tokenUrl,
            String clientId,
            String clientSecret,
            String scope,
            Duration timeout
    ) {
        try {
            return acquire(tokenUrl, clientId, clientSecret, scope, timeout);
        } catch (TokenAcquireException ex) {
            if (ex.kind() != TokenAcquireException.Kind.TRANSIENT
                    && ex.kind() != TokenAcquireException.Kind.NETWORK) {
                throw ex;
            }
            return acquire(tokenUrl, clientId, clientSecret, scope, timeout);
        }
    }

    private TokenResponse acquire(
            String tokenUrl,
            String clientId,
            String clientSecret,
            String scope,
            Duration timeout
    ) {
        String body = "grant_type=client_credentials";
        if (scope != null) {
            body += "&scope=" + formEncode(scope);
        }
        HttpRequest request = HttpRequest.newBuilder(URI.create(tokenUrl))
                .timeout(timeout == null ? Duration.ofSeconds(5) : timeout)
                .header("Authorization", "Basic " + clientSecretBasic(clientId, clientSecret))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            int status = response.statusCode();
            String responseBody = response.body() == null ? "" : response.body();
            if (responseBody.length() > MAX_BODY_BYTES) {
                throw new TokenAcquireException(
                        "token response exceeds " + MAX_BODY_BYTES + " bytes",
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            if (status == 400 || status == 401 || status == 403) {
                throw new TokenAcquireException(
                        "token endpoint rejected credentials with HTTP " + status,
                        TokenAcquireException.Kind.CREDENTIAL_REJECTED
                );
            }
            if (status == 429 || (status >= 500 && status <= 599)) {
                throw new TokenAcquireException(
                        "token endpoint returned HTTP " + status,
                        TokenAcquireException.Kind.TRANSIENT
                );
            }
            if (status != 200) {
                throw new TokenAcquireException(
                        "token endpoint returned HTTP " + status,
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            JsonNode json;
            try {
                json = OBJECT_MAPPER.readTree(responseBody);
            } catch (IOException ex) {
                throw new TokenAcquireException(
                        "token response is not JSON",
                        TokenAcquireException.Kind.INVALID_RESPONSE,
                        ex
                );
            }
            String accessToken = text(json, "access_token");
            String tokenType = text(json, "token_type");
            if (accessToken == null || accessToken.isBlank()) {
                throw new TokenAcquireException(
                        "token response missing access_token",
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            if (accessToken.getBytes(StandardCharsets.UTF_8).length > OrgSecMapperLimits.CALLBACK_ACCESS_TOKEN_BYTES) {
                throw new TokenAcquireException(
                        "access_token exceeds " + OrgSecMapperLimits.CALLBACK_ACCESS_TOKEN_BYTES + " bytes",
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            if (tokenType == null || !"bearer".equalsIgnoreCase(tokenType.trim())) {
                throw new TokenAcquireException(
                        "token_type must be Bearer",
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            if (!json.has("expires_in") || !json.get("expires_in").canConvertToLong()) {
                throw new TokenAcquireException(
                        "token response missing expires_in",
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            long expiresIn = json.get("expires_in").asLong();
            if (expiresIn <= 0) {
                throw new TokenAcquireException(
                        "expires_in must be positive",
                        TokenAcquireException.Kind.INVALID_RESPONSE
                );
            }
            long cacheTtl = Math.max(1L, expiresIn - 30L);
            return new TokenResponse(accessToken, cacheTtl);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new TokenAcquireException("token request interrupted", TokenAcquireException.Kind.INTERRUPTED, ex);
        } catch (java.net.http.HttpTimeoutException ex) {
            throw new TokenAcquireException("token request timed out", TokenAcquireException.Kind.TIMEOUT, ex);
        } catch (IOException ex) {
            throw new TokenAcquireException("token request failed", TokenAcquireException.Kind.NETWORK, ex);
        }
    }

    private static String text(JsonNode json, String field) {
        JsonNode node = json.get(field);
        return node == null || node.isNull() ? null : node.asText();
    }

    private static String formEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private record CachedToken(String token, Instant expiresAt) {
        boolean isValid() {
            return Instant.now().isBefore(expiresAt);
        }
    }

    private record TokenResponse(String accessToken, long cacheTtlSeconds) {
    }
}
