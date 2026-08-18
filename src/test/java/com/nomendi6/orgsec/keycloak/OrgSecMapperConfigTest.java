package com.nomendi6.orgsec.keycloak;

import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperContainerModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.ProtocolMapperConfigException;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OrgSecMapperConfigTest {

    @Test
    void acceptsOauthAcceptanceUrlAndDefaults() {
        OrgSecMapperConfig parsed = OrgSecMapperConfig.parse(validOauth(), OrgSecMapperConfig.Mode.RUNTIME_OAUTH);

        assertEquals("http://app:8080/api/orgsec/person/by-user", parsed.apiUrl());
        assertEquals(OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS, parsed.authType());
        assertEquals(5, parsed.timeoutSeconds());
        assertEquals("orgsec", parsed.claimName());
        assertTrue(parsed.includeMemberships());
    }

    @Test
    void rejectsEmptyUrlUnknownAuthReservedClaimAndBadTimeout() {
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(Map.of(), OrgSecMapperConfig.Mode.RUNTIME_OAUTH));
        Map<String, String> unknown = validOauth();
        unknown.put(OrgSecProtocolMapper.CONFIG_AUTH_TYPE, "mutual-tls");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(unknown, OrgSecMapperConfig.Mode.RUNTIME_OAUTH));

        Map<String, String> reserved = validOauth();
        reserved.put(OrgSecProtocolMapper.CONFIG_CLAIM_NAME, "aud");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(reserved, OrgSecMapperConfig.Mode.ADMIN));

        Map<String, String> nested = validOauth();
        nested.put(OrgSecProtocolMapper.CONFIG_CLAIM_NAME, "orgsec.person");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(nested, OrgSecMapperConfig.Mode.ADMIN));

        Map<String, String> timeout = validOauth();
        timeout.put(OrgSecProtocolMapper.CONFIG_TIMEOUT, "6");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(timeout, OrgSecMapperConfig.Mode.ADMIN));
        timeout.put(OrgSecProtocolMapper.CONFIG_TIMEOUT, "0");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(timeout, OrgSecMapperConfig.Mode.ADMIN));
    }

    @Test
    void rejectsProductionHttpAndOauthMissingKeys() {
        Map<String, String> http = validOauth();
        http.put(OrgSecProtocolMapper.CONFIG_API_URL, "http://example.com/api/orgsec/person/by-user");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(http, OrgSecMapperConfig.Mode.ADMIN));

        Map<String, String> missingVault = validOauth();
        missingVault.remove(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT);
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(missingVault, OrgSecMapperConfig.Mode.ADMIN));

        Map<String, String> rawSecret = validOauth();
        rawSecret.put(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "ORGSEC_CC_SECRET");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(rawSecret, OrgSecMapperConfig.Mode.ADMIN));

        Map<String, String> staticToken = validOauth();
        staticToken.put(OrgSecProtocolMapper.CONFIG_AUTH_TOKEN, "leaked");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(staticToken, OrgSecMapperConfig.Mode.ADMIN));
    }

    @Test
    void qualificationProfileRequiresStrictFlags() {
        Map<String, String> qualification = validOauth();
        qualification.put(OrgSecProtocolMapper.CONFIG_QUALIFICATION_PROFILE, "true");
        assertThrows(AuthConfigException.class, () ->
                OrgSecMapperConfig.parse(qualification, OrgSecMapperConfig.Mode.ADMIN));

        qualification.put(OrgSecProtocolMapper.CONFIG_PERSON_REQUIRED, "true");
        OrgSecMapperConfig parsed = OrgSecMapperConfig.parse(qualification, OrgSecMapperConfig.Mode.ADMIN);
        assertTrue(parsed.qualificationProfile());
        assertTrue(parsed.personRequired());
    }

    @Test
    void adminHookRejectsBlankBearerToken() {
        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setConfig(Map.of(
                OrgSecProtocolMapper.CONFIG_API_URL, "http://app:8080/api/orgsec/person/by-user",
                OrgSecProtocolMapper.CONFIG_AUTH_TYPE, "bearer"
        ));
        ProtocolMapperConfigException ex = assertThrows(ProtocolMapperConfigException.class, () ->
                new OrgSecProtocolMapper().validateConfig(
                        (KeycloakSession) null,
                        (RealmModel) null,
                        (ProtocolMapperContainerModel) null,
                        model
                ));
        assertTrue(ex.getMessage().contains("api.auth.token"));
    }

    @Test
    void adminHookAcceptsValidOauthConfig() throws ProtocolMapperConfigException {
        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setConfig(validOauth());
        new OrgSecProtocolMapper().validateConfig(null, null, null, model);
    }

    private static Map<String, String> validOauth() {
        Map<String, String> config = new HashMap<>();
        config.put(OrgSecProtocolMapper.CONFIG_API_URL, "http://app:8080/api/orgsec/person/by-user");
        config.put(OrgSecProtocolMapper.CONFIG_AUTH_TYPE, OrgSecProtocolMapper.AUTH_OAUTH_CLIENT_CREDENTIALS);
        config.put(OrgSecProtocolMapper.CONFIG_TOKEN_URL, "http://keycloak:9080/realms/app/protocol/openid-connect/token");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_ID, "callback");
        config.put(OrgSecProtocolMapper.CONFIG_CLIENT_SECRET_VAULT, "${vault.ORGSEC_CC_SECRET}");
        return config;
    }
}
