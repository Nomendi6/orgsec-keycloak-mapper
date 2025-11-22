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

        // Memberships
        List<Map<String, Object>> membershipsList = new ArrayList<>();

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

                membershipsList.add(membershipClaim);
            }
        }

        claims.put("memberships", membershipsList);

        return claims;
    }
}
