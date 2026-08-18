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

class OrgSecMapperInputContractTest {

    @Test
    void pinsLimitsReservedNamesAndQualification() throws IOException {
        JsonNode root = new ObjectMapper().readTree(Files.readString(
                Path.of("contracts/mapper-input-contract-v1.json")));

        assertEquals("mapper-input-contract-v1", root.path("contractId").asText());
        assertEquals(OrgSecMapperLimits.DEFAULT_CLAIM_NAME, root.path("claimName").path("default").asText());
        assertEquals(OrgSecMapperLimits.CLAIM_NAME.pattern(), root.path("claimName").path("pattern").asText());
        assertEquals(OrgSecMapperLimits.PATH_ID.pattern(), root.path("limits").path("pathId").asText());

        Set<String> reserved = new HashSet<>();
        root.path("claimName").path("forbiddenExact").forEach(node -> reserved.add(node.asText()));
        assertEquals(OrgSecMapperLimits.RESERVED_CLAIM_NAMES, reserved);

        JsonNode limits = root.path("limits");
        assertEquals(OrgSecMapperLimits.PERSON_BODY_BYTES, limits.path("personBodyBytes").asInt());
        assertEquals(OrgSecMapperLimits.TOKEN_RESPONSE_BODY_BYTES, limits.path("tokenResponseBodyBytes").asInt());
        assertEquals(OrgSecMapperLimits.CALLBACK_ACCESS_TOKEN_BYTES, limits.path("callbackAccessTokenBytes").asInt());
        assertEquals(OrgSecMapperLimits.MEMBERSHIPS, limits.path("memberships").asInt());
        assertEquals(OrgSecMapperLimits.ROLE_IDS_PER_MEMBERSHIP, limits.path("roleIdsPerMembership").asInt());
        assertEquals(OrgSecMapperLimits.ROLE_IDS_TOTAL, limits.path("roleIdsTotal").asInt());
        assertEquals(OrgSecMapperLimits.SCALAR_UTF8_BYTES, limits.path("scalarUtf8Bytes").asInt());
        assertEquals(OrgSecMapperLimits.SERIALIZED_CLAIM_BYTES, limits.path("serializedOrgsecClaimBytes").asInt());

        Set<String> httpHosts = new HashSet<>();
        root.path("httpHostsAllowedWithoutTls").forEach(node -> httpHosts.add(node.asText()));
        assertEquals(OrgSecMapperLimits.HTTP_HOSTS, httpHosts);
        assertTrue(root.path("qualification").path("personRequired").asBoolean());
    }
}
