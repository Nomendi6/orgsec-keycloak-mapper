package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PersonApiSecurityContractTest {

    @Test
    void pinsMapperCallbackPathAndStatusCodes() throws IOException {
        Path contract = Path.of("contracts/person-api-security-v1.contract.json");
        JsonNode root = new ObjectMapper().readTree(Files.readString(contract));

        assertEquals("person-api-security-v1", root.path("contractId").asText());
        assertEquals("/api/orgsec/person/by-user/{keycloakUserId}", root.path("mapperCallbackPath").asText());
        assertEquals("1.0", root.path("success").path("requiredVersion").asText());
        assertEquals(200, root.path("success").path("status").asInt());

        Set<String> codes = new HashSet<>();
        for (JsonNode row : root.path("errors").path("map")) {
            codes.add(row.path("status").asInt() + ":" + row.path("code").asText());
        }
        assertTrue(codes.contains("401:CALLBACK_UNAUTHENTICATED"));
        assertTrue(codes.contains("403:CALLBACK_FORBIDDEN"));
        assertTrue(codes.contains("404:PERSON_NOT_FOUND"));
        assertEquals(3, codes.size());
    }
}
