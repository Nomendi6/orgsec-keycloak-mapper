package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OrgSecClaimWireTest {

    @Test
    void pinsCanonicalClaimSchemaAndFixture() throws IOException {
        JsonNode schema = new ObjectMapper().readTree(Files.readString(
                Path.of("contracts/orgsec-claim-v1.schema.json")));
        JsonNode fixture = new ObjectMapper().readTree(Files.readString(
                Path.of("contracts/fixtures/canonical-output.json")));

        assertEquals("https://orgsec.nomendi6.com/contracts/orgsec-claim-v1.schema.json", schema.path("$id").asText());
        assertEquals("1.0", schema.path("properties").path("version").path("const").asText());
        assertEquals("^[A-Za-z0-9_]{1,30}$",
                schema.path("properties").path("memberships").path("items").path("properties")
                        .path("pathId").path("pattern").asText());
        assertEquals("1.0", fixture.path("version").asText());
        assertEquals("ow", fixture.path("memberships").get(1).path("pathId").asText());
        assertTrue(OrgSecMapperLimits.PATH_ID.matcher(fixture.path("memberships").get(0).path("pathId").asText()).matches());
    }
}
