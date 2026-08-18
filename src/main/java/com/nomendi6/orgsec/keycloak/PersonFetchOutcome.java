package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.PersonDTO;

/**
 * Closed Person API outcome. Status without the matching error code is never a user deny.
 */
public final class PersonFetchOutcome {

    public enum Kind {
        SUCCESS,
        PERSON_NOT_FOUND,
        UNAUTHENTICATED,
        FORBIDDEN,
        RATE_LIMITED,
        UPSTREAM_UNAVAILABLE,
        TIMEOUT,
        NETWORK,
        INTERRUPTED,
        RESPONSE_INVALID
    }

    private final Kind kind;
    private final PersonDTO person;
    private final int httpStatus;
    private final String errorCode;

    private PersonFetchOutcome(Kind kind, PersonDTO person, int httpStatus, String errorCode) {
        this.kind = kind;
        this.person = person;
        this.httpStatus = httpStatus;
        this.errorCode = errorCode;
    }

    public static PersonFetchOutcome success(PersonDTO person, int httpStatus) {
        return new PersonFetchOutcome(Kind.SUCCESS, person, httpStatus, null);
    }

    public static PersonFetchOutcome of(Kind kind, int httpStatus, String errorCode) {
        return new PersonFetchOutcome(kind, null, httpStatus, errorCode);
    }

    public Kind kind() {
        return kind;
    }

    public PersonDTO person() {
        return person;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public String errorCode() {
        return errorCode;
    }
}
