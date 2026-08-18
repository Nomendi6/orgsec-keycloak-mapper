package com.nomendi6.orgsec.keycloak;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PathIdsTest {

    @Test
    void keepsCanonicalLocalSegmentsAndNormalizesLegacyFullPaths() {
        assertEquals("ow", PathIds.canonicalize("ow"));
        assertEquals("101", PathIds.canonicalize("101"));
        assertEquals("ow", PathIds.canonicalize("|root|ow|"));
        assertEquals("22", PathIds.canonicalize("|1|10|22|"));
    }

    @Test
    void rejectsMalformedPaths() {
        for (String raw : new String[]{null, "", "   ", "|", "|A|B", "|A||", "ow$", "|ow$|"}) {
            ClaimValidationException ex = assertThrows(ClaimValidationException.class, () -> PathIds.canonicalize(raw));
            assertEquals(OrgSecDiagnostic.MEMBERSHIP_INVALID, ex.diagnostic());
        }
    }
}
