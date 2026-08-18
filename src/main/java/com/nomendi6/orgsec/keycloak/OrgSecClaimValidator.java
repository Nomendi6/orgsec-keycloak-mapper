package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nomendi6.orgsec.keycloak.dto.OrganizationMembershipDTO;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Identity binding and mapper-owned claim limits. Failures never emit a partial claim.
 */
public final class OrgSecClaimValidator {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private OrgSecClaimValidator() {
    }

    public static void requireBound(PersonDTO person, String keycloakUserId, String keycloakUsername,
                                    boolean includeMemberships) {
        if (person == null || person.getId() == null) {
            throw new ClaimValidationException(OrgSecDiagnostic.PERSON_RESPONSE_INVALID, "Person id is required");
        }
        String expectedUserId = normalize(keycloakUserId);
        String expectedLogin = normalize(keycloakUsername);
        if (expectedUserId == null || !expectedUserId.equals(normalize(person.getRelatedUserId()))) {
            throw new ClaimValidationException(OrgSecDiagnostic.IDENTITY_MISMATCH, "relatedUserId does not match");
        }
        if (expectedLogin == null || !expectedLogin.equals(normalize(person.getRelatedUserLogin()))) {
            throw new ClaimValidationException(OrgSecDiagnostic.IDENTITY_MISMATCH, "relatedUserLogin does not match");
        }
        if (!OrgSecMapperLimits.withinScalarLimit(person.getName())
                || !OrgSecMapperLimits.withinScalarLimit(person.getRelatedUserId())
                || !OrgSecMapperLimits.withinScalarLimit(person.getRelatedUserLogin())) {
            throw new ClaimValidationException(OrgSecDiagnostic.CLAIM_TOO_LARGE, "person scalar exceeds limit");
        }
        if (includeMemberships) {
            validateMemberships(person.getMemberships());
        }
    }

    public static void requireSerializedSize(Object claims) {
        byte[] json;
        try {
            json = OBJECT_MAPPER.writeValueAsBytes(claims);
        } catch (JsonProcessingException ex) {
            throw new ClaimValidationException(OrgSecDiagnostic.PERSON_RESPONSE_INVALID, "claim is not JSON");
        }
        if (json.length > OrgSecMapperLimits.SERIALIZED_CLAIM_BYTES) {
            throw new ClaimValidationException(OrgSecDiagnostic.CLAIM_TOO_LARGE, "serialized orgsec claim exceeds 16 KiB");
        }
    }

    static void validateMemberships(List<OrganizationMembershipDTO> memberships) {
        if (memberships == null) {
            return;
        }
        if (memberships.size() > OrgSecMapperLimits.MEMBERSHIPS) {
            throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "too many memberships");
        }
        Set<Long> organizationIds = new HashSet<>();
        int totalRoles = 0;
        for (OrganizationMembershipDTO membership : memberships) {
            if (membership == null || membership.getOrganizationId() == null) {
                throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "organizationId is required");
            }
            if (!organizationIds.add(membership.getOrganizationId())) {
                throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "duplicate organizationId");
            }
            String pathId = PathIds.canonicalize(membership.getPathId());
            if (!OrgSecMapperLimits.withinScalarLimit(pathId)) {
                throw new ClaimValidationException(OrgSecDiagnostic.CLAIM_TOO_LARGE, "pathId exceeds scalar limit");
            }
            List<Long> roles = membership.getPositionRoleIds();
            if (roles == null) {
                continue;
            }
            if (roles.size() > OrgSecMapperLimits.ROLE_IDS_PER_MEMBERSHIP) {
                throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "too many role ids");
            }
            Set<Long> uniqueRoles = new HashSet<>();
            for (Long roleId : roles) {
                if (roleId == null || !uniqueRoles.add(roleId)) {
                    throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "duplicate or null role id");
                }
            }
            totalRoles += roles.size();
            if (totalRoles > OrgSecMapperLimits.ROLE_IDS_TOTAL) {
                throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "too many role ids in total");
            }
        }
    }

    static String normalize(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    static int serializedSize(Object claims) {
        try {
            return OBJECT_MAPPER.writeValueAsBytes(claims).length;
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException(ex);
        }
    }

    static boolean sameIdentity(String left, String right) {
        return Objects.equals(normalize(left), normalize(right));
    }
}
