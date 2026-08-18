package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;

/**
 * HTTP client for fetching Person data from the application API.
 */
public class PersonApiClient {

    private static final Logger log = Logger.getLogger(PersonApiClient.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final HttpClient HTTP_CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    static final int MAX_BODY_BYTES = OrgSecMapperLimits.PERSON_BODY_BYTES;
    static final String CODE_PERSON_NOT_FOUND = "PERSON_NOT_FOUND";
    static final String CODE_CALLBACK_UNAUTHENTICATED = "CALLBACK_UNAUTHENTICATED";
    static final String CODE_CALLBACK_FORBIDDEN = "CALLBACK_FORBIDDEN";

    private final String apiUrl;
    private final String authType;
    private final String authToken;
    private final Duration timeout;

    /**
     * Create a Person API client.
     *
     * @param apiUrl base URL ending immediately before the user id
     * @param authType bearer, api-key or basic
     * @param authToken bearer token, API key, or raw {@code username:password}
     * @param timeoutSeconds connect and request timeout in seconds
     */
    public PersonApiClient(String apiUrl, String authType, String authToken, int timeoutSeconds) {
        this.apiUrl = apiUrl;
        this.authType = authType;
        this.authToken = authToken;
        this.timeout = Duration.ofSeconds(Math.max(1, timeoutSeconds));
    }

    /**
     * Fetch Person data for one Keycloak user.
     *
     * @param userId Keycloak user ID
     * @return Person data, or {@code null} for not-found and recoverable failures
     */
    public PersonDTO fetchPerson(String userId) {
        PersonFetchOutcome outcome = fetchPersonOutcome(userId);
        if (outcome.kind() == PersonFetchOutcome.Kind.SUCCESS) {
            return outcome.person();
        }
        if (outcome.kind() == PersonFetchOutcome.Kind.UNAUTHENTICATED
                || outcome.kind() == PersonFetchOutcome.Kind.FORBIDDEN
                || outcome.httpStatus() == 401
                || outcome.httpStatus() == 403) {
            throw new CallbackAuthException(outcome.httpStatus() == 0 ? 401 : outcome.httpStatus());
        }
        return null;
    }

    /**
     * Closed Person outcome used by the oauth fail-closed path.
     */
    public PersonFetchOutcome fetchPersonOutcome(String userId) {
        String url = apiUrl + "/" + userId;
        log.debugf("Fetching person from API: %s", url);
        try {
            return execute(url, true);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.errorf(e, "Interrupted while fetching person from API: %s", url);
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.INTERRUPTED, 0, null);
        } catch (HttpTimeoutException e) {
            log.errorf(e, "Timed out while fetching person from API: %s", url);
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.TIMEOUT, 0, null);
        } catch (IOException | IllegalArgumentException e) {
            log.errorf(e, "Failed to fetch person from API: %s", url);
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.NETWORK, 0, null);
        }
    }

    private PersonFetchOutcome execute(String url, boolean retryTransient) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .GET();
        addAuthentication(request);

        HttpResponse<byte[]> response = HTTP_CLIENT.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
        PersonFetchOutcome outcome = interpret(response);
        if (retryTransient && isTransient(outcome.kind())) {
            log.warnf("Person API returned %s; retrying once", outcome.kind());
            return execute(url, false);
        }
        return outcome;
    }

    static PersonFetchOutcome interpret(HttpResponse<byte[]> response) {
        int statusCode = response.statusCode();
        byte[] raw = response.body() == null ? new byte[0] : response.body();
        if (raw.length > MAX_BODY_BYTES) {
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, null);
        }
        String contentType = response.headers().firstValue("Content-Type").orElse(null);
        String body = new String(raw, StandardCharsets.UTF_8);

        if (statusCode == 200) {
            if (!isJsonContentType(contentType)) {
                return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, null);
            }
            try {
                PersonDTO person = OBJECT_MAPPER.readValue(body, PersonDTO.class);
                return PersonFetchOutcome.success(person, statusCode);
            } catch (IOException ex) {
                return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, null);
            }
        }

        String code = readErrorCode(body, contentType);

        if (statusCode == 404) {
            if (CODE_PERSON_NOT_FOUND.equals(code)) {
                return PersonFetchOutcome.of(PersonFetchOutcome.Kind.PERSON_NOT_FOUND, statusCode, code);
            }
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, code);
        }
        if (statusCode == 401) {
            if (CODE_CALLBACK_UNAUTHENTICATED.equals(code)) {
                return PersonFetchOutcome.of(PersonFetchOutcome.Kind.UNAUTHENTICATED, statusCode, code);
            }
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, code);
        }
        if (statusCode == 403) {
            if (CODE_CALLBACK_FORBIDDEN.equals(code)) {
                return PersonFetchOutcome.of(PersonFetchOutcome.Kind.FORBIDDEN, statusCode, code);
            }
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, code);
        }
        if (statusCode == 429) {
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RATE_LIMITED, statusCode, code);
        }
        if (statusCode >= 500 && statusCode <= 599) {
            return PersonFetchOutcome.of(PersonFetchOutcome.Kind.UPSTREAM_UNAVAILABLE, statusCode, code);
        }
        return PersonFetchOutcome.of(PersonFetchOutcome.Kind.RESPONSE_INVALID, statusCode, code);
    }

    private static boolean isTransient(PersonFetchOutcome.Kind kind) {
        return kind == PersonFetchOutcome.Kind.RATE_LIMITED
                || kind == PersonFetchOutcome.Kind.UPSTREAM_UNAVAILABLE;
    }

    static boolean isJsonContentType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            return false;
        }
        String mediaType = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        return "application/json".equals(mediaType);
    }

    static String readErrorCode(String body, String contentType) {
        if (!isJsonContentType(contentType) || body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode node = OBJECT_MAPPER.readTree(body);
            JsonNode code = node.get("code");
            return code == null || code.isNull() ? null : code.asText();
        } catch (IOException ex) {
            return null;
        }
    }

    static Optional<OrgSecDiagnostic> diagnosticFor(PersonFetchOutcome outcome) {
        return switch (outcome.kind()) {
            case SUCCESS, PERSON_NOT_FOUND -> Optional.empty();
            case UNAUTHENTICATED, FORBIDDEN -> Optional.of(OrgSecDiagnostic.CALLBACK_AUTH_FAILED);
            case RATE_LIMITED -> Optional.of(OrgSecDiagnostic.CALLBACK_RATE_LIMITED);
            case UPSTREAM_UNAVAILABLE, NETWORK -> Optional.of(OrgSecDiagnostic.CALLBACK_UPSTREAM_UNAVAILABLE);
            case TIMEOUT -> Optional.of(OrgSecDiagnostic.CALLBACK_TIMEOUT);
            case INTERRUPTED -> Optional.of(OrgSecDiagnostic.MAPPER_INTERNAL_ERROR);
            case RESPONSE_INVALID -> Optional.of(OrgSecDiagnostic.PERSON_RESPONSE_INVALID);
        };
    }

    private void addAuthentication(HttpRequest.Builder request) {
        if (authType == null || authToken == null || authToken.isBlank()) {
            return;
        }

        switch (authType.toLowerCase(Locale.ROOT)) {
            case "bearer" -> request.header("Authorization", "Bearer " + authToken);
            case "api-key" -> request.header("X-API-Key", authToken);
            case "basic" -> request.header(
                    "Authorization",
                    "Basic " + Base64.getEncoder().encodeToString(authToken.getBytes(StandardCharsets.UTF_8))
            );
            default -> log.warnf("Unknown auth type: %s", authType);
        }
    }
}
