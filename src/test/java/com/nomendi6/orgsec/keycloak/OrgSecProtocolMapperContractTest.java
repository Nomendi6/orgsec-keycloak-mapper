package com.nomendi6.orgsec.keycloak;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.IDToken;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OrgSecProtocolMapperContractTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void exposesStableProviderAndConfigurationContract() {
        OrgSecProtocolMapper mapper = new OrgSecProtocolMapper();
        Map<String, ProviderConfigProperty> properties = mapper.getConfigProperties().stream()
                .collect(Collectors.toMap(ProviderConfigProperty::getName, Function.identity()));

        assertEquals("orgsec-person-mapper", mapper.getId());
        assertTrue(properties.keySet().containsAll(java.util.Set.of(
                OrgSecProtocolMapper.CONFIG_API_URL,
                OrgSecProtocolMapper.CONFIG_AUTH_TYPE,
                OrgSecProtocolMapper.CONFIG_AUTH_TOKEN,
                OrgSecProtocolMapper.CONFIG_TOKEN_URL,
                OrgSecProtocolMapper.CONFIG_CLIENT_ID,
                OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT,
                OrgSecProtocolMapper.CONFIG_AUTH_SCOPE,
                OrgSecProtocolMapper.CONFIG_TIMEOUT,
                OrgSecProtocolMapper.CONFIG_CLAIM_NAME,
                OrgSecProtocolMapper.CONFIG_INCLUDE_MEMBERSHIPS,
                OrgSecProtocolMapper.CONFIG_PERSON_REQUIRED,
                OrgSecProtocolMapper.CONFIG_QUALIFICATION_PROFILE
        )));
        assertEquals("false", properties.get(OrgSecProtocolMapper.CONFIG_PERSON_REQUIRED).getDefaultValue());
        assertEquals("false", properties.get(OrgSecProtocolMapper.CONFIG_QUALIFICATION_PROFILE).getDefaultValue());
        assertTrue(properties.get(OrgSecProtocolMapper.CONFIG_AUTH_TYPE).getOptions()
                .contains(OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS));
        assertTrue(properties.get(OrgSecProtocolMapper.CONFIG_AUTH_TOKEN).isSecret());
        assertEquals("true", properties.get(OrgSecProtocolMapper.CONFIG_INCLUDE_MEMBERSHIPS).getDefaultValue());
    }

    @Test
    void serviceDescriptorRegistersMapper() throws IOException {
        try (InputStream stream = getClass().getClassLoader()
                .getResourceAsStream("META-INF/services/org.keycloak.protocol.ProtocolMapper")) {
            assertNotNull(stream);
            assertEquals(
                    OrgSecProtocolMapper.class.getName(),
                    new String(stream.readAllBytes(), StandardCharsets.UTF_8).trim()
            );
        }
    }

    @Test
    void setClaimHonorsDisabledMembershipConfiguration() throws IOException {
        startServer(exchange -> respond(exchange, 200, """
                {
                  "id": 42,
                  "relatedUserId": "user-42",
                  "relatedUserLogin": "user-42",
                  "memberships": [{
                    "organizationId": 11,
                    "companyId": 7,
                    "pathId": "ow",
                    "positionRoleIds": [101, 102]
                  }]
                }
                """));

        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setConfig(Map.of(
                OrgSecProtocolMapper.CONFIG_API_URL, apiUrl(),
                OrgSecProtocolMapper.CONFIG_TIMEOUT, "2",
                OrgSecProtocolMapper.CONFIG_CLAIM_NAME, "orgsec-test",
                OrgSecProtocolMapper.CONFIG_INCLUDE_MEMBERSHIPS, "false"
        ));
        IDToken token = new IDToken();

        new ExposedOrgSecProtocolMapper().applyClaim(token, model, userSession("user-42"));

        @SuppressWarnings("unchecked")
        Map<String, Object> claim = (Map<String, Object>) token.getOtherClaims().get("orgsec-test");
        assertNotNull(claim);
        assertTrue(claim.containsKey("person"));
        assertFalse(claim.containsKey("memberships"));
    }

    @Test
    void setClaimIncludesMembershipsWhenConfigurationIsTrueOrAbsent() throws IOException {
        startServer(exchange -> respond(exchange, 200, """
                {
                  "id": 42,
                  "relatedUserId": "user-42",
                  "relatedUserLogin": "user-42",
                  "memberships": [{
                    "organizationId": 11,
                    "companyId": 7,
                    "pathId": "ow",
                    "positionRoleIds": [101, 102]
                  }]
                }
                """));

        assertMembershipClaimPresent("true");
        assertMembershipClaimPresent(null);
    }

    private void assertMembershipClaimPresent(String configuredValue) {
        Map<String, String> config = new HashMap<>();
        config.put(OrgSecProtocolMapper.CONFIG_API_URL, apiUrl());
        config.put(OrgSecProtocolMapper.CONFIG_TIMEOUT, "2");
        if (configuredValue != null) {
            config.put(OrgSecProtocolMapper.CONFIG_INCLUDE_MEMBERSHIPS, configuredValue);
        }

        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setConfig(config);
        IDToken token = new IDToken();

        new ExposedOrgSecProtocolMapper().applyClaim(token, model, userSession("user-42"));

        @SuppressWarnings("unchecked")
        Map<String, Object> claim = (Map<String, Object>) token.getOtherClaims().get("orgsec");
        assertNotNull(claim);
        @SuppressWarnings("unchecked")
        java.util.List<Map<String, Object>> memberships =
                (java.util.List<Map<String, Object>>) claim.get("memberships");
        assertNotNull(memberships);
        assertEquals(1, memberships.size());
        assertEquals(11L, memberships.get(0).get("organizationId"));
    }

    private void startServer(com.sun.net.httpserver.HttpHandler handler) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/api/orgsec/person/by-user", handler);
        server.start();
    }

    private String apiUrl() {
        return "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort()
                + "/api/orgsec/person/by-user";
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static UserSessionModel userSession(String userId) {
        UserModel user = (UserModel) java.lang.reflect.Proxy.newProxyInstance(
                UserModel.class.getClassLoader(),
                new Class<?>[]{UserModel.class},
                (instance, method, args) -> {
                    if ("getId".equals(method.getName()) || "getUsername".equals(method.getName())) {
                        return userId;
                    }
                    if ("toString".equals(method.getName())) {
                        return "UserModelTestProxy";
                    }
                    Class<?> returnType = method.getReturnType();
                    if (!returnType.isPrimitive()) {
                        return null;
                    }
                    if (returnType == boolean.class) {
                        return false;
                    }
                    if (returnType == char.class) {
                        return '\0';
                    }
                    return 0;
                }
        );
        return proxy(UserSessionModel.class, "getUser", user);
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, String methodName, Object result) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (instance, method, args) -> {
            if (method.getName().equals(methodName)) {
                return result;
            }
            if (method.getName().equals("toString")) {
                return type.getSimpleName() + "TestProxy";
            }
            Class<?> returnType = method.getReturnType();
            if (!returnType.isPrimitive()) {
                return null;
            }
            if (returnType == boolean.class) {
                return false;
            }
            if (returnType == char.class) {
                return '\0';
            }
            return 0;
        });
    }

    private static final class ExposedOrgSecProtocolMapper extends OrgSecProtocolMapper {
        void applyClaim(IDToken token, ProtocolMapperModel model, UserSessionModel userSession) {
            setClaim(token, model, userSession, (KeycloakSession) null, (ClientSessionContext) null);
        }
    }
}
