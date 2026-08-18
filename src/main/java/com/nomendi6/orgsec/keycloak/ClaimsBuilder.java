package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.OrganizationMembershipDTO;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Canonical OrgSec JWT claim producer ({@code version=1.0}, local {@code pathId}, stable order).
 */
public class ClaimsBuilder {

    private static final String CLAIMS_VERSION = "1.0";

    /**
     * Build OrgSec claims map from PersonDTO.
     *
     * @param person the person data
     * @return claims map suitable for JWT token
     */
    public Map<String, Object> buildClaims(PersonDTO person) {
        return buildClaims(person, true);
    }

    /**
     * Build OrgSec claims and optionally include organization memberships.
     *
     * @param person the person data
     * @param includeMemberships whether the memberships claim is emitted
     * @return claims map suitable for a JWT token
     */
    public Map<String, Object> buildClaims(PersonDTO person, boolean includeMemberships) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("version", CLAIMS_VERSION);
        claims.put("person", personClaim(person));
        if (includeMemberships) {
            claims.put("memberships", buildMemberships(person));
        }
        return claims;
    }

    private static Map<String, Object> personClaim(PersonDTO person) {
        Map<String, Object> personClaim = new LinkedHashMap<>();
        personClaim.put("id", person.getId());
        putIfPresent(personClaim, "name", person.getName());
        putIfPresent(personClaim, "relatedUserId", person.getRelatedUserId());
        putIfPresent(personClaim, "relatedUserLogin", person.getRelatedUserLogin());
        putIfPresent(personClaim, "defaultCompanyId", person.getDefaultCompanyId());
        putIfPresent(personClaim, "defaultOrgunitId", person.getDefaultOrgunitId());
        return personClaim;
    }

    private static List<Map<String, Object>> buildMemberships(PersonDTO person) {
        List<OrganizationMembershipDTO> source = new ArrayList<>();
        if (person.getMemberships() != null) {
            source.addAll(person.getMemberships());
        }
        source.sort(Comparator.comparing(OrganizationMembershipDTO::getOrganizationId, Comparator.nullsLast(Long::compareTo)));

        List<Map<String, Object>> memberships = new ArrayList<>();
        for (OrganizationMembershipDTO membership : source) {
            Map<String, Object> membershipClaim = new LinkedHashMap<>();
            membershipClaim.put("organizationId", membership.getOrganizationId());
            putIfPresent(membershipClaim, "companyId", membership.getCompanyId());
            membershipClaim.put("pathId", PathIds.canonicalize(membership.getPathId()));
            membershipClaim.put("positionRoleIds", sortedRoles(membership.getPositionRoleIds()));
            memberships.add(membershipClaim);
        }
        return memberships;
    }

    private static List<Long> sortedRoles(List<Long> roles) {
        if (roles == null || roles.isEmpty()) {
            return new ArrayList<>();
        }
        List<Long> copy = new ArrayList<>(roles);
        copy.sort(Comparator.nullsLast(Long::compareTo));
        return copy;
    }

    private static void putIfPresent(Map<String, Object> target, String key, Object value) {
        if (value != null) {
            target.put(key, value);
        }
    }
}
