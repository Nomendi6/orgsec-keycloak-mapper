package com.nomendi6.orgsec.keycloak;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Keycloak vault expressions are {@code ${vault.KEY}}. A bare alias is treated as a literal secret.
 */
public final class VaultExpressions {

    private static final Pattern EXPRESSION = Pattern.compile("^\\$\\{vault\\.([A-Za-z0-9][A-Za-z0-9_.-]*)}$");

    private VaultExpressions() {
    }

    public static boolean isValid(String value) {
        return value != null && EXPRESSION.matcher(value).matches();
    }

    public static String requireValid(String value) {
        if (!isValid(value)) {
            throw new AuthConfigException("api.auth.client-secret-vault must be ${vault.KEY}, not a raw secret or alias");
        }
        Matcher matcher = EXPRESSION.matcher(value);
        if (!matcher.matches()) {
            throw new AuthConfigException("api.auth.client-secret-vault must be ${vault.KEY}");
        }
        return matcher.group(1);
    }
}
