package com.nomendi6.orgsec.keycloak;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.IDToken;
import org.keycloak.vault.VaultStringSecret;
import org.keycloak.vault.VaultTranscriber;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class OrgSecProtocolMapperOauthTest {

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
    void missingSessionFailsClosed() {
        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setConfig(Map.of(
                OrgSecProtocolMapper.CONFIG_API_URL, "http://127.0.0.1/api/orgsec/person/by-user",
                OrgSecProtocolMapper.CONFIG_AUTH_TYPE, OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS,
                OrgSecProtocolMapper.CONFIG_TOKEN_URL, "http://127.0.0.1/realms/app/protocol/openid-connect/token",
                OrgSecProtocolMapper.CONFIG_CLIENT_ID, "callback",
                OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "${vault.ORGSEC_CC_SECRET}"
        ));
        Exposed mapper = new Exposed();
        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                mapper.applyClaim(new IDToken(), model, userSession("user-1"), null));
        assertEquals(OrgSecErrorClass.ORGSEC_FAILURE, ex.errorClass());
        assertEquals(OrgSecDiagnostic.MAPPER_CONFIG_INVALID, ex.diagnostic());
    }

    @Test
    void acquiresTokenFromVaultAndRequiresPersonVersion() throws IOException {
        AtomicInteger tokenCalls = new AtomicInteger();
        AtomicReference<String> personAuthorization = new AtomicReference<>();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange -> {
            tokenCalls.incrementAndGet();
            respond(exchange, 200, """
                    {"access_token":"svc-token","token_type":"Bearer","expires_in":120}
                    """);
        });
        server.createContext("/api/orgsec/person/by-user", exchange -> {
            personAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            respond(exchange, 200, """
                    {"version":"1.0","id":42,"relatedUserId":"user-1","relatedUserLogin":"user-1","memberships":[]}
                    """);
        });
        server.start();

        String origin = "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort();
        ProtocolMapperModel model = new ProtocolMapperModel();
        Map<String, String> config = new HashMap<>();
        config.put(OrgSecProtocolMapper.CONFIG_API_URL, origin + "/api/orgsec/person/by-user");
        config.put(OrgSecProtocolMapper.CONFIG_AUTH_TYPE, OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS);
        config.put(OrgSecProtocolMapper.CONFIG_TOKEN_URL, origin + "/realms/app/protocol/openid-connect/token");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_ID, "callback");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "${vault.ORGSEC_CC_SECRET}");
        model.setConfig(config);

        IDToken token = new IDToken();
        new Exposed().applyClaim(token, model, userSession("user-1"), vaultSession("s3cret"));

        assertEquals("Bearer svc-token", personAuthorization.get());
        assertEquals(1, tokenCalls.get());
        assertNotNull(token.getOtherClaims().get("orgsec"));
        ClientCredentialsTokenSource.shared().invalidate(
                origin + "/realms/app/protocol/openid-connect/token",
                "callback",
                null
        );
    }

    @Test
    void personUnauthorizedFailsClosed() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/realms/app/protocol/openid-connect/token", exchange ->
                respond(exchange, 200, """
                        {"access_token":"svc-token","token_type":"Bearer","expires_in":120}
                        """));
        server.createContext("/api/orgsec/person/by-user", exchange ->
                respond(exchange, 401, """
                        {"code":"CALLBACK_UNAUTHENTICATED"}
                        """));
        server.start();

        String origin = "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort();
        ProtocolMapperModel model = new ProtocolMapperModel();
        Map<String, String> config = new HashMap<>();
        config.put(OrgSecProtocolMapper.CONFIG_API_URL, origin + "/api/orgsec/person/by-user");
        config.put(OrgSecProtocolMapper.CONFIG_AUTH_TYPE, OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS);
        config.put(OrgSecProtocolMapper.CONFIG_TOKEN_URL, origin + "/realms/app/protocol/openid-connect/token");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_ID, "callback");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "${vault.ORGSEC_CC_SECRET}");
        model.setConfig(config);

        OrgSecFailClosedException ex = assertThrows(OrgSecFailClosedException.class, () ->
                new Exposed().applyClaim(new IDToken(), model, userSession("user-1"), vaultSession("s3cret")));
        assertEquals(OrgSecErrorClass.ORGSEC_FAILURE, ex.errorClass());
        assertEquals(OrgSecDiagnostic.CALLBACK_AUTH_FAILED, ex.diagnostic());
        ClientCredentialsTokenSource.shared().invalidate(
                origin + "/realms/app/protocol/openid-connect/token",
                "callback",
                null
        );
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
        void applyClaim(IDToken token, ProtocolMapperModel model, UserSessionModel user, KeycloakSession session) {
            setClaim(token, model, user, session, (ClientSessionContext) null);
        }
    }
}
