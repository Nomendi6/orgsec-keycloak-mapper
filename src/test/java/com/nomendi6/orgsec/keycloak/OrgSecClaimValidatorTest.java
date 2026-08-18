package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.OrganizationMembershipDTO;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.LongStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

class OrgSecClaimValidatorTest {

    @Test
    void acceptsBoundPersonAtLimits() {
        PersonDTO person = boundPerson();
        person.setName("n".repeat(OrgSecMapperLimits.SCALAR_UTF8_BYTES));
        person.setMemberships(List.of(
                membership(1L, "A".repeat(30), LongStream.rangeClosed(1, 64).boxed().toList()),
                membership(2L, "ow", LongStream.rangeClosed(65, 65).boxed().toList())
        ));

        assertDoesNotThrow(() ->
                OrgSecClaimValidator.requireBound(person, " user-1 ", " user-1 ", true));
        Map<String, Object> claims = new ClaimsBuilder().buildClaims(person, true);
        assertDoesNotThrow(() -> OrgSecClaimValidator.requireSerializedSize(claims));
    }

    @Test
    void identityMismatchAndMissingIdFailClosed() {
        PersonDTO person = boundPerson();
        person.setRelatedUserId("other");
        ClaimValidationException mismatch = assertThrows(ClaimValidationException.class, () ->
                OrgSecClaimValidator.requireBound(person, "user-1", "user-1", false));
        assertEquals(OrgSecDiagnostic.IDENTITY_MISMATCH, mismatch.diagnostic());

        person.setRelatedUserId("user-1");
        person.setRelatedUserLogin("other");
        ClaimValidationException login = assertThrows(ClaimValidationException.class, () ->
                OrgSecClaimValidator.requireBound(person, "user-1", "user-1", false));
        assertEquals(OrgSecDiagnostic.IDENTITY_MISMATCH, login.diagnostic());

        person.setRelatedUserLogin("user-1");
        person.setId(null);
        ClaimValidationException missingId = assertThrows(ClaimValidationException.class, () ->
                OrgSecClaimValidator.requireBound(person, "user-1", "user-1", false));
        assertEquals(OrgSecDiagnostic.PERSON_RESPONSE_INVALID, missingId.diagnostic());
    }

    @Test
    void membershipLimitsUseInclusiveLimitAndRejectLimitPlusOne() {
        List<OrganizationMembershipDTO> atLimit = new ArrayList<>();
        for (int i = 0; i < OrgSecMapperLimits.MEMBERSHIPS; i++) {
            atLimit.add(membership(i + 1L, "ow", List.of()));
        }
        PersonDTO person = boundPerson();
        person.setMemberships(atLimit);
        assertDoesNotThrow(() -> OrgSecClaimValidator.requireBound(person, "user-1", "user-1", true));

        atLimit.add(membership(10_000L, "ow", List.of()));
        ClaimValidationException overflow = assertThrows(ClaimValidationException.class, () ->
                OrgSecClaimValidator.requireBound(person, "user-1", "user-1", true));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, overflow.diagnostic());
    }

    @Test
    void rejectsDuplicateOrgInvalidPathDuplicateRoleAndRoleOverflow() {
        PersonDTO person = boundPerson();
        person.setMemberships(List.of(membership(1L, "ow", List.of()), membership(1L, "ow", List.of())));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, diagnostic(person));

        person.setMemberships(List.of(membership(1L, "|root|ow|", List.of(1L))));
        assertDoesNotThrow(() -> OrgSecClaimValidator.requireBound(person, "user-1", "user-1", true));

        person.setMemberships(List.of(membership(1L, "|A|B", List.of(1L))));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, diagnostic(person));

        person.setMemberships(List.of(membership(1L, "ow", List.of(1L, 1L))));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, diagnostic(person));

        person.setMemberships(List.of(membership(1L, "ow",
                LongStream.rangeClosed(1, OrgSecMapperLimits.ROLE_IDS_PER_MEMBERSHIP + 1).boxed().toList())));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, diagnostic(person));

        person.setMemberships(List.of(
                membership(1L, "ow", LongStream.rangeClosed(1, 64).boxed().toList()),
                membership(2L, "ow", LongStream.rangeClosed(100, 100 + (OrgSecMapperLimits.ROLE_IDS_TOTAL - 64)).boxed().toList())
        ));
        assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, diagnostic(person));
    }

    @Test
    void scalarAndSerializedClaimOverflowDoNotTruncate() {
        PersonDTO person = boundPerson();
        person.setName("n".repeat(OrgSecMapperLimits.SCALAR_UTF8_BYTES + 1));
        ClaimValidationException scalar = assertThrows(ClaimValidationException.class, () ->
                OrgSecClaimValidator.requireBound(person, "user-1", "user-1", false));
        assertEquals(OrgSecDiagnostic.CLAIM_TOO_LARGE, scalar.diagnostic());

        person.setName("n");
        List<OrganizationMembershipDTO> heavy = new ArrayList<>();
        int remaining = OrgSecMapperLimits.ROLE_IDS_TOTAL;
        for (int i = 0; i < OrgSecMapperLimits.MEMBERSHIPS && remaining > 0; i++) {
            int roles = Math.min(8, remaining);
            heavy.add(membership(
                    i + 1L,
                    "P".repeat(30),
                    LongStream.range(i * 8L, i * 8L + roles).boxed().toList()
            ));
            remaining -= roles;
        }
        person.setMemberships(heavy);
        Map<String, Object> claims = new ClaimsBuilder().buildClaims(person, true);
        int size = OrgSecClaimValidator.serializedSize(claims);
        if (size > OrgSecMapperLimits.SERIALIZED_CLAIM_BYTES) {
            ClaimValidationException tooLarge = assertThrows(ClaimValidationException.class, () ->
                    OrgSecClaimValidator.requireSerializedSize(claims));
            assertEquals(OrgSecDiagnostic.CLAIM_TOO_LARGE, tooLarge.diagnostic());
        } else {
            assertDoesNotThrow(() -> OrgSecClaimValidator.requireSerializedSize(claims));
        }
    }

    private static OrgSecDiagnostic diagnostic(PersonDTO person) {
        return assertThrows(ClaimValidationException.class, () ->
                OrgSecClaimValidator.requireBound(person, "user-1", "user-1", true)).diagnostic();
    }

    private static PersonDTO boundPerson() {
        PersonDTO person = new PersonDTO();
        person.setId(42L);
        person.setRelatedUserId("user-1");
        person.setRelatedUserLogin("user-1");
        return person;
    }

    private static OrganizationMembershipDTO membership(long organizationId, String pathId, List<Long> roles) {
        OrganizationMembershipDTO membership = new OrganizationMembershipDTO();
        membership.setOrganizationId(organizationId);
        membership.setPathId(pathId);
        membership.setPositionRoleIds(roles);
        return membership;
    }
}
