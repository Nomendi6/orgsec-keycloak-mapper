package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nomendi6.orgsec.keycloak.dto.OrganizationMembershipDTO;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClaimsBuilderTest {

    private final ClaimsBuilder claimsBuilder = new ClaimsBuilder();
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void buildsCanonicalPersonAndMembershipClaims() {
        PersonDTO person = personWithMembership();

        Map<String, Object> claims = claimsBuilder.buildClaims(person, true);

        assertEquals("1.0", claims.get("version"));
        @SuppressWarnings("unchecked")
        Map<String, Object> personClaim = (Map<String, Object>) claims.get("person");
        assertEquals(42L, personClaim.get("id"));
        assertEquals("user-42", personClaim.get("relatedUserId"));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> memberships = (List<Map<String, Object>>) claims.get("memberships");
        assertEquals(1, memberships.size());
        assertEquals(11L, memberships.get(0).get("organizationId"));
        assertEquals(7L, memberships.get(0).get("companyId"));
        assertEquals("ow", memberships.get(0).get("pathId"));
        assertEquals(List.of(101L, 102L), memberships.get(0).get("positionRoleIds"));
    }

    @Test
    void omitsMembershipClaimWhenDisabled() {
        Map<String, Object> claims = claimsBuilder.buildClaims(personWithMembership(), false);

        assertTrue(claims.containsKey("person"));
        assertFalse(claims.containsKey("memberships"));
    }

    @Test
    void emitsEmptyMembershipListWhenEnabledAndPersonHasNone() {
        PersonDTO person = new PersonDTO();
        person.setId(42L);

        Map<String, Object> claims = claimsBuilder.buildClaims(person, true);

        assertEquals(List.of(), claims.get("memberships"));
    }

    @Test
    void normalizesLegacyFullPathAndSortsIndependentlyOfInputOrder() throws Exception {
        OrganizationMembershipDTO later = membership(11L, 7L, "|root|ow|", List.of(102L, 101L));
        OrganizationMembershipDTO earlier = membership(7L, 1L, "c1", List.of(20L, 10L));
        PersonDTO person = new PersonDTO();
        person.setId(42L);
        person.setName("Example Person");
        person.setRelatedUserId("user-42");
        person.setRelatedUserLogin("example");
        person.setDefaultCompanyId(7L);
        person.setDefaultOrgunitId(11L);
        person.setMemberships(new ArrayList<>(List.of(later, earlier)));

        Map<String, Object> claims = claimsBuilder.buildClaims(person, true);
        JsonNode actual = objectMapper.readTree(objectMapper.writeValueAsString(claims));
        JsonNode expected = objectMapper.readTree(Files.readString(
                Path.of("contracts/fixtures/canonical-output.json")));

        assertEquals(expected.toPrettyString(), actual.toPrettyString());
        assertEquals(List.of("version", "person", "memberships"), new ArrayList<>(claims.keySet()));
    }

    @Test
    void rejectsMalformedPathIdInsteadOfPassingItThrough() {
        PersonDTO person = personWithMembership();
        person.getMemberships().get(0).setPathId("|A|B");

        ClaimValidationException ex = assertThrows(ClaimValidationException.class, () ->
                claimsBuilder.buildClaims(person, true));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, ex.diagnostic());
    }

    private PersonDTO personWithMembership() {
        PersonDTO person = new PersonDTO();
        person.setId(42L);
        person.setName("Example Person");
        person.setRelatedUserId("user-42");
        person.setRelatedUserLogin("example");
        person.setDefaultCompanyId(7L);
        person.setDefaultOrgunitId(11L);
        person.setMemberships(new ArrayList<>(List.of(membership(11L, 7L, "ow", List.of(101L, 102L)))));
        return person;
    }

    private static OrganizationMembershipDTO membership(long organizationId, long companyId, String pathId, List<Long> roles) {
        OrganizationMembershipDTO membership = new OrganizationMembershipDTO();
        membership.setOrganizationId(organizationId);
        membership.setCompanyId(companyId);
        membership.setPathId(pathId);
        membership.setPositionRoleIds(new ArrayList<>(roles));
        return membership;
    }
}
