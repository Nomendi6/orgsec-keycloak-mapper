package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.OrganizationMembershipDTO;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Builder for OrgSec JWT claims from PersonDTO.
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
        Map<String, Object> claims = new HashMap<>();

        // Version
        claims.put("version", CLAIMS_VERSION);

        // Person
        Map<String, Object> personClaim = new HashMap<>();
        personClaim.put("id", person.getId());
        personClaim.put("name", person.getName());

        if (person.getRelatedUserId() != null) {
            personClaim.put("relatedUserId", person.getRelatedUserId());
        }
        if (person.getRelatedUserLogin() != null) {
            personClaim.put("relatedUserLogin", person.getRelatedUserLogin());
        }
        if (person.getDefaultCompanyId() != null) {
            personClaim.put("defaultCompanyId", person.getDefaultCompanyId());
        }
        if (person.getDefaultOrgunitId() != null) {
            personClaim.put("defaultOrgunitId", person.getDefaultOrgunitId());
        }

        claims.put("person", personClaim);

        if (includeMemberships) {
            claims.put("memberships", buildMemberships(person));
        }

        return claims;
    }

    private List<Map<String, Object>> buildMemberships(PersonDTO person) {
        List<Map<String, Object>> memberships = new ArrayList<>();

        if (person.getMemberships() != null) {
            for (OrganizationMembershipDTO membership : person.getMemberships()) {
                Map<String, Object> membershipClaim = new HashMap<>();
                membershipClaim.put("organizationId", membership.getOrganizationId());
                membershipClaim.put("companyId", membership.getCompanyId());
                membershipClaim.put("pathId", membership.getPathId());

                if (membership.getPositionRoleIds() != null) {
                    membershipClaim.put("positionRoleIds", membership.getPositionRoleIds());
                } else {
                    membershipClaim.put("positionRoleIds", new ArrayList<>());
                }

                memberships.add(membershipClaim);
            }
        }

        return memberships;
    }
}
