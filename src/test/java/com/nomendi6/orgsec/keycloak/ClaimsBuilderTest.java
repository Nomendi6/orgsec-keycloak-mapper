package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.OrganizationMembershipDTO;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClaimsBuilderTest {

    private final ClaimsBuilder claimsBuilder = new ClaimsBuilder();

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
        assertEquals("|root|ow|", memberships.get(0).get("pathId"));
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

    private PersonDTO personWithMembership() {
        OrganizationMembershipDTO membership = new OrganizationMembershipDTO();
        membership.setOrganizationId(11L);
        membership.setCompanyId(7L);
        membership.setPathId("|root|ow|");
        membership.setPositionRoleIds(List.of(101L, 102L));

        PersonDTO person = new PersonDTO();
        person.setId(42L);
        person.setName("Example Person");
        person.setRelatedUserId("user-42");
        person.setRelatedUserLogin("example");
        person.setDefaultCompanyId(7L);
        person.setDefaultOrgunitId(11L);
        person.setMemberships(List.of(membership));
        return person;
    }
}
