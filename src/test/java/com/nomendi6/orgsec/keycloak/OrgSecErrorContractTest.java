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

class OrgSecErrorContractTest {

    @Test
    void pinsPublicClassesAndDiagnosticMap() throws IOException {
        JsonNode root = new ObjectMapper().readTree(Files.readString(
                Path.of("contracts/oauth-error-contract-v1.schema.json")));

        assertEquals("https://orgsec.nomendi6.com/contracts/oauth-error-contract-v1.schema.json",
                root.path("$id").asText());
        Set<String> classes = new HashSet<>();
        root.path("properties").path("orgsec_class").path("enum").forEach(node -> classes.add(node.asText()));
        assertEquals(Set.of("ORGSEC_DENIED", "ORGSEC_UNAVAILABLE", "ORGSEC_FAILURE"), classes);

        assertEquals(400, root.path("x-http").path("ORGSEC_DENIED").path("status").asInt());
        assertEquals(503, root.path("x-http").path("ORGSEC_UNAVAILABLE").path("status").asInt());
        assertEquals(500, root.path("x-http").path("ORGSEC_FAILURE").path("status").asInt());

        JsonNode map = root.path("x-diagnosticMap");
        assertEquals(OrgSecDiagnostic.values().length, map.size());
        for (OrgSecDiagnostic diagnostic : OrgSecDiagnostic.values()) {
            assertEquals(diagnostic.errorClass().name(), map.path(diagnostic.name()).asText());
        }
        assertTrue(root.path("x-notes").toString().contains("authorization_code"));
    }
}
