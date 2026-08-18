package com.nomendi6.orgsec.keycloak;

import java.util.regex.Pattern;

/**
 * Producer-side pathId: emit only the local segment. A well-formed legacy full path
 * ({@code |root|ow|}) is normalized to its last segment, matching OrgSec {@code JwtClaimsParser}.
 */
public final class PathIds {

    private static final Pattern FULL_PATH = Pattern.compile("^\\|([A-Za-z0-9_]+\\|)+$");
    private static final int MAX_DEPTH = 20;

    private PathIds() {
    }

    public static String canonicalize(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "pathId is required");
        }
        String value = raw.trim();
        if (OrgSecMapperLimits.PATH_ID.matcher(value).matches()) {
            return value;
        }
        if (!FULL_PATH.matcher(value).matches()) {
            throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "pathId is invalid");
        }
        String[] segments = value.substring(1, value.length() - 1).split("\\|");
        if (segments.length > MAX_DEPTH) {
            throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "pathId is too deep");
        }
        for (String segment : segments) {
            if (!OrgSecMapperLimits.PATH_ID.matcher(segment).matches()) {
                throw new ClaimValidationException(OrgSecDiagnostic.MEMBERSHIP_INVALID, "pathId is invalid");
            }
        }
        return segments[segments.length - 1];
    }
}
