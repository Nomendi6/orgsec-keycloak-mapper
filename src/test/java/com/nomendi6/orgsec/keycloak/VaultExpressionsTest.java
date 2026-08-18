package com.nomendi6.orgsec.keycloak;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VaultExpressionsTest {

    @Test
    void acceptsKeycloakVaultExpression() {
        assertTrue(VaultExpressions.isValid("${vault.ORGSEC_CC_SECRET}"));
        assertEquals("ORGSEC_CC_SECRET", VaultExpressions.requireValid("${vault.ORGSEC_CC_SECRET}"));
    }

    @Test
    void rejectsBareAliasAndRawSecret() {
        assertFalse(VaultExpressions.isValid("ORGSEC_CC_SECRET"));
        assertFalse(VaultExpressions.isValid("s3cret"));
        assertFalse(VaultExpressions.isValid("${vault.}"));
        assertFalse(VaultExpressions.isValid("${VAULT.ORGSEC_CC_SECRET}"));
        assertThrows(AuthConfigException.class, () -> VaultExpressions.requireValid("ORGSEC_CC_SECRET"));
    }
}
