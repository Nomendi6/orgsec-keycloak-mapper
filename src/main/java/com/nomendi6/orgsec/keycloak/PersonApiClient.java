package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;

/**
 * HTTP client for fetching Person data from the application API.
 */
public class PersonApiClient {

    private static final Logger log = Logger.getLogger(PersonApiClient.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final HttpClient HTTP_CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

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
        String url = apiUrl + "/" + userId;
        log.debugf("Fetching person from API: %s", url);

        try {
            return execute(url, true);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.errorf(e, "Interrupted while fetching person from API: %s", url);
            return null;
        } catch (IOException | IllegalArgumentException e) {
            log.errorf(e, "Failed to fetch person from API: %s", url);
            return null;
        }
    }

    private PersonDTO execute(String url, boolean retryServerError) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .GET();
        addAuthentication(request);

        HttpResponse<String> response = HTTP_CLIENT.send(request.build(), HttpResponse.BodyHandlers.ofString());
        int statusCode = response.statusCode();

        if (statusCode == 200) {
            PersonDTO person = OBJECT_MAPPER.readValue(response.body(), PersonDTO.class);
            log.infof("Successfully fetched person from API: %s", url);
            return person;
        }
        if (statusCode == 404) {
            log.warnf("Person not found: %s", url);
            return null;
        }
        if (statusCode == 401 || statusCode == 403) {
            throw new IllegalStateException("Authentication error: " + statusCode);
        }
        if (statusCode >= 500 && retryServerError) {
            log.warnf("Person API returned HTTP %d; retrying once", statusCode);
            return execute(url, false);
        }

        log.errorf("Person API returned HTTP %d", statusCode);
        return null;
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
