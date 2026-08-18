package com.nomendi6.orgsec.keycloak;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.OAuth2Constants;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.IDToken;
import org.keycloak.vault.VaultStringSecret;
import org.keycloak.vault.VaultTranscriber;

import jakarta.ws.rs.core.Response;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OrgSecFailClosedTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
        ClientCredentialsTokenSource.shared().invalidate(
                "http://127.0.0.1/unused",
                "callback",
                null
        );
    }

    @Test
    void missingPersonRequiredDeniesAndOmitsDiagnosticFromPublicBody() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(404, """
                {"code":"PERSON_NOT_FOUND"}
                """));
        model.getConfig().put(OrgSecProtocolMapper.CONFIG_PERSON_REQUIRED, "true");

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_DENIED, OrgSecDiagnostic.PERSON_REQUIRED, 400);
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) ex.getResponse().getEntity();
        assertEquals(Set.of("error", "error_description", "orgsec_class"), body.keySet());
        assertFalse(body.containsValue(OrgSecDiagnostic.PERSON_REQUIRED.name()));
        assertFalse(body.containsValue("PERSON_NOT_FOUND"));
    }

    @Test
    void missingPersonWithoutRequiredStillSkipsClaims() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(404, """
                {"code":"PERSON_NOT_FOUND"}
                """));

        IDToken token = apply(model, OAuth2Constants.AUTHORIZATION_CODE);

        assertNull(token.getOtherClaims().get("orgsec"));
    }

    @Test
    void missingPersonWithoutDiscriminatorIsFailure() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(404, "{}"));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.PERSON_RESPONSE_INVALID, 500);
    }

    @Test
    void personForbiddenIsFailureWithoutTokenRenewal() throws IOException {
        AtomicInteger tokenCalls = new AtomicInteger();
        AtomicInteger personCalls = new AtomicInteger();
        ProtocolMapperModel model = oauthModel(startCountedServer(tokenCalls, personCalls, 403, """
                {"code":"CALLBACK_FORBIDDEN"}
                """));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.CALLBACK_AUTH_FAILED, 500);
        assertEquals(1, tokenCalls.get());
        assertEquals(1, personCalls.get());
    }

    @Test
    void repeatedUnauthorizedAfterRenewIsFailure() throws IOException {
        AtomicInteger tokenCalls = new AtomicInteger();
        AtomicInteger personCalls = new AtomicInteger();
        ProtocolMapperModel model = oauthModel(startCountedServer(tokenCalls, personCalls, 401, """
                {"code":"CALLBACK_UNAUTHENTICATED"}
                """));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.CALLBACK_AUTH_FAILED, 500);
        assertEquals(2, tokenCalls.get());
        assertEquals(2, personCalls.get());
    }

    @Test
    void persistentPersonUnavailableIs503WithoutRetryAfterOnAuthorizationCode() throws IOException {
        AtomicInteger personCalls = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange -> respond(exchange, 200, """
                {"access_token":"svc-token","token_type":"Bearer","expires_in":120}
                """));
        server.createContext("/api/orgsec/person/by-user", exchange -> {
            personCalls.incrementAndGet();
            respond(exchange, 503, "{}");
        });
        server.start();
        ProtocolMapperModel model = oauthModel(origin());

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_UNAVAILABLE, OrgSecDiagnostic.CALLBACK_UPSTREAM_UNAVAILABLE, 503);
        assertEquals(2, personCalls.get());
        Response response = ex.getResponse();
        assertNull(response.getHeaderString("Retry-After"));
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) response.getEntity();
        assertEquals("restart_authorization", body.get("orgsec_recovery"));
        assertEquals(false, body.get("orgsec_retryable"));
        assertEquals(
                Set.of("error", "error_description", "orgsec_class", "orgsec_recovery", "orgsec_retryable"),
                new LinkedHashSet<>(body.keySet())
        );
    }

    @Test
    void refreshGrantUnavailableAdvertisesRepeatableRecovery() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(503, "{}"));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.REFRESH_TOKEN));

        assertEquals(OrgSecErrorClass.ORGSEC_UNAVAILABLE, ex.errorClass());
        Response response = ex.getResponse();
        assertEquals("5", response.getHeaderString("Retry-After"));
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) response.getEntity();
        assertEquals("repeat_token_request", body.get("orgsec_recovery"));
        assertEquals(true, body.get("orgsec_retryable"));
    }

    @Test
    void missingVersionIsFailureNotATokenWithoutOrgSec() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(200, """
                {"id":42,"relatedUserId":"user-1","memberships":[]}
                """));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.PERSON_RESPONSE_INVALID, 500);
    }

    @Test
    void malformedPersonBodyIsFailure() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(200, "not-json"));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.PERSON_RESPONSE_INVALID, 500);
    }

    @Test
    void unexpectedPersonStatusIsFailure() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(422, """
                {"code":"PERSON_NOT_FOUND"}
                """));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.PERSON_RESPONSE_INVALID, 500);
    }

    @Test
    void emptyVaultIsFailure() {
        ProtocolMapperModel model = new ProtocolMapperModel();
        Map<String, String> config = new HashMap<>();
        config.put(OrgSecProtocolMapper.CONFIG_API_URL, "http://127.0.0.1/api/orgsec/person/by-user");
        config.put(OrgSecProtocolMapper.CONFIG_AUTH_TYPE, OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS);
        config.put(OrgSecProtocolMapper.CONFIG_TOKEN_URL, "http://127.0.0.1/realms/app/protocol/openid-connect/token");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_ID, "callback");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "${vault.ORGSEC_CC_SECRET}");
        model.setConfig(config);

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                new Exposed().applyClaim(new IDToken(), model, userSession("user-1"), vaultSession("  "), null));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.VAULT_SECRET_UNAVAILABLE, 500);
    }

    @Test
    void rejectedTokenEndpointIsFailure() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange ->
                respond(exchange, 401, "{\"error\":\"invalid_client\"}"));
        server.createContext("/api/orgsec/person/by-user", exchange -> respond(exchange, 200, "{}"));
        server.start();

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(oauthModel(origin()), OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_FAILURE, OrgSecDiagnostic.CALLBACK_AUTH_FAILED, 500);
    }

    @Test
    void transientTokenEndpointIsUnavailable() throws IOException {
        AtomicInteger tokenCalls = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange -> {
            tokenCalls.incrementAndGet();
            respond(exchange, 503, "{\"error\":\"temporarily_unavailable\"}");
        });
        server.createContext("/api/orgsec/person/by-user", exchange -> respond(exchange, 200, "{}"));
        server.start();

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(oauthModel(origin()), OAuth2Constants.PASSWORD));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_UNAVAILABLE, OrgSecDiagnostic.CALLBACK_UPSTREAM_UNAVAILABLE, 503);
        assertEquals(2, tokenCalls.get());
        assertEquals("5", ex.getResponse().getHeaderString("Retry-After"));
    }

    @Test
    void identityMismatchIsDeniedBeforeAnyClaimIsWritten() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(200, """
                {"version":"1.0","id":42,"relatedUserId":"other","relatedUserLogin":"user-1","memberships":[]}
                """));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_DENIED, OrgSecDiagnostic.IDENTITY_MISMATCH, 400);
    }

    @Test
    void invalidPathIdIsDeniedBeforePartialClaim() throws IOException {
        ProtocolMapperModel model = oauthModel(startPersonServer(200, """
                {"version":"1.0","id":42,"relatedUserId":"user-1","relatedUserLogin":"user-1",
                 "memberships":[{"organizationId":11,"pathId":"ow$","positionRoleIds":[1]}]}
                """));

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                apply(model, OAuth2Constants.AUTHORIZATION_CODE));

        assertPublicError(ex, OrgSecErrorClass.ORGSEC_DENIED, OrgSecDiagnostic.MEMBERSHIP_INVALID, 400);
    }

    @Test
    void diagnosticsMapToExactlyOnePublicClass() {
        Map<OrgSecErrorClass, Integer> counts = new HashMap<>();
        for (OrgSecDiagnostic diagnostic : OrgSecDiagnostic.values()) {
            counts.merge(diagnostic.errorClass(), 1, Integer::sum);
            OrgSecFailClosedException ex = OrgSecFailClosedException.of(diagnostic, OAuth2Constants.AUTHORIZATION_CODE);
            assertEquals(diagnostic.errorClass(), ex.errorClass());
            @SuppressWarnings("unchecked")
            Map<String, Object> body = (Map<String, Object>) ex.getResponse().getEntity();
            assertFalse(body.containsValue(diagnostic.name()));
        }
        assertEquals(4, counts.get(OrgSecErrorClass.ORGSEC_DENIED));
        assertEquals(4, counts.get(OrgSecErrorClass.ORGSEC_UNAVAILABLE));
        assertEquals(6, counts.get(OrgSecErrorClass.ORGSEC_FAILURE));
    }

    private IDToken apply(ProtocolMapperModel model, String grantType) {
        IDToken token = new IDToken();
        try {
            new Exposed().applyClaim(token, model, userSession("user-1"), vaultSession("s3cret"), grantContext(grantType));
            return token;
        } finally {
            ClientCredentialsTokenSource.shared().invalidate(
                    model.getConfig().get(OrgSecProtocolMapper.CONFIG_TOKEN_URL),
                    "callback",
                    null
            );
        }
    }

    private ProtocolMapperModel oauthModel(String origin) {
        ProtocolMapperModel model = new ProtocolMapperModel();
        Map<String, String> config = new HashMap<>();
        config.put(OrgSecProtocolMapper.CONFIG_API_URL, origin + "/api/orgsec/person/by-user");
        config.put(OrgSecProtocolMapper.CONFIG_AUTH_TYPE, OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS);
        config.put(OrgSecProtocolMapper.CONFIG_TOKEN_URL, origin + "/realms/app/protocol/openid-connect/token");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_ID, "callback");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "${vault.ORGSEC_CC_SECRET}");
        model.setConfig(config);
        return model;
    }

    private String startPersonServer(int personStatus, String personBody) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange -> respond(exchange, 200, """
                {"access_token":"svc-token","token_type":"Bearer","expires_in":120}
                """));
        server.createContext("/api/orgsec/person/by-user", exchange -> respond(exchange, personStatus, personBody));
        server.start();
        return origin();
    }

    private String startCountedServer(
            AtomicInteger tokenCalls,
            AtomicInteger personCalls,
            int personStatus,
            String personBody
    ) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange -> {
            tokenCalls.incrementAndGet();
            respond(exchange, 200, """
                    {"access_token":"svc-token","token_type":"Bearer","expires_in":120}
                    """);
        });
        server.createContext("/api/orgsec/person/by-user", exchange -> {
            personCalls.incrementAndGet();
            respond(exchange, personStatus, personBody);
        });
        server.start();
        return origin();
    }

    private String origin() {
        return "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort();
    }

    private static void assertPublicError(
            OrgSecFailClosedException ex,
            OrgSecErrorClass errorClass,
            OrgSecDiagnostic diagnostic,
            int status
    ) {
        assertEquals(errorClass, ex.errorClass());
        assertEquals(diagnostic, ex.diagnostic());
        Response response = ex.getResponse();
        assertEquals(status, response.getStatus());
        assertNotNull(response.getMediaType());
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) response.getEntity();
        assertEquals(errorClass.error(), body.get("error"));
        assertEquals(errorClass.errorDescription(), body.get("error_description"));
        assertEquals(errorClass.name(), body.get("orgsec_class"));
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static UserSessionModel userSession(String userId) {
        UserModel user = proxy(UserModel.class, Map.of("getId", userId, "getUsername", userId));
        return proxy(UserSessionModel.class, Map.of("getUser", user));
    }

    private static KeycloakSession vaultSession(String secret) {
        Map<String, Object> secretMethods = new HashMap<>();
        secretMethods.put("get", Optional.of(secret));
        VaultStringSecret vaultString = proxy(VaultStringSecret.class, secretMethods);
        VaultTranscriber transcriber = proxy(VaultTranscriber.class, Map.of(
                "getStringSecret", vaultString
        ));
        return proxy(KeycloakSession.class, Map.of("vault", transcriber));
    }

    private static ClientSessionContext grantContext(String grantType) {
        return (ClientSessionContext) Proxy.newProxyInstance(
                ClientSessionContext.class.getClassLoader(),
                new Class<?>[]{ClientSessionContext.class},
                (instance, method, args) -> {
                    if ("getAttribute".equals(method.getName())
                            && args != null
                            && args.length >= 1
                            && OAuth2Constants.GRANT_TYPE.equals(args[0])) {
                        return grantType;
                    }
                    if ("toString".equals(method.getName())) {
                        return "ClientSessionContextTestProxy";
                    }
                    Class<?> returnType = method.getReturnType();
                    if (!returnType.isPrimitive()) {
                        return null;
                    }
                    if (returnType == boolean.class) {
                        return false;
                    }
                    return 0;
                }
        );
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Map<String, Object> results) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (instance, method, args) -> {
            if (results.containsKey(method.getName())) {
                return results.get(method.getName());
            }
            if ("toString".equals(method.getName())) {
                return type.getSimpleName() + "TestProxy";
            }
            if ("close".equals(method.getName()) || method.getReturnType() == void.class) {
                return null;
            }
            Class<?> returnType = method.getReturnType();
            if (!returnType.isPrimitive()) {
                return null;
            }
            if (returnType == boolean.class) {
                return false;
            }
            return 0;
        });
    }

    private static final class Exposed extends OrgSecProtocolMapper {
        void applyClaim(
                IDToken token,
                ProtocolMapperModel model,
                UserSessionModel user,
                KeycloakSession session,
                ClientSessionContext clientSessionCtx
        ) {
            setClaim(token, model, user, session, clientSessionCtx);
        }
    }
}
