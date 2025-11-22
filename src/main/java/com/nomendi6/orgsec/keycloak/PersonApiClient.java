package com.nomendi6.orgsec.keycloak;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.apache.http.HttpResponse;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.util.EntityUtils;
import org.jboss.logging.Logger;

import java.io.IOException;

/**
 * HTTP client for fetching Person data from application API.
 */
public class PersonApiClient {

    private static final Logger log = Logger.getLogger(PersonApiClient.class);

    private final String apiUrl;
    private final String authType;
    private final String authToken;
    private final int timeoutSeconds;
    private final ObjectMapper objectMapper;

    public PersonApiClient(String apiUrl, String authType, String authToken, int timeoutSeconds) {
        this.apiUrl = apiUrl;
        this.authType = authType;
        this.authToken = authToken;
        this.timeoutSeconds = timeoutSeconds;
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Fetch Person data from application API.
     *
     * @param userId the Keycloak user ID (UUID)
     * @return PersonDTO or null if not found
     */
    public PersonDTO fetchPerson(String userId) {
        String url = apiUrl + "/" + userId;
        log.debugf("Fetching person from API: %s", url);

        RequestConfig config = RequestConfig.custom()
                .setConnectTimeout(timeoutSeconds * 1000)
                .setSocketTimeout(timeoutSeconds * 1000)
                .build();

        try (CloseableHttpClient httpClient = HttpClients.custom()
                .setDefaultRequestConfig(config)
                .build()) {

            HttpGet request = new HttpGet(url);

            // Add authentication
            addAuthentication(request);

            HttpResponse response = httpClient.execute(request);
            int statusCode = response.getStatusLine().getStatusCode();

            if (statusCode == 200) {
                String responseBody = EntityUtils.toString(response.getEntity());
                PersonDTO person = objectMapper.readValue(responseBody, PersonDTO.class);
                log.infof("Successfully fetched person for userId: %s", userId);
                return person;

            } else if (statusCode == 404) {
                log.warnf("Person not found for userId: %s", userId);
                return null;

            } else if (statusCode == 401 || statusCode == 403) {
                log.errorf("Authentication error fetching person: %d", statusCode);
                throw new RuntimeException("Authentication error: " + statusCode);

            } else {
                log.errorf("Error fetching person: HTTP %d", statusCode);
                // Retry once for 5xx errors
                if (statusCode >= 500) {
                    return retryFetch(url);
                }
                return null;
            }

        } catch (IOException e) {
            log.errorf(e, "Failed to fetch person from API: %s", url);
            return null;
        }
    }

    /**
     * Retry fetch once for server errors.
     */
    private PersonDTO retryFetch(String url) {
        log.debug("Retrying fetch...");

        RequestConfig config = RequestConfig.custom()
                .setConnectTimeout(timeoutSeconds * 1000)
                .setSocketTimeout(timeoutSeconds * 1000)
                .build();

        try (CloseableHttpClient httpClient = HttpClients.custom()
                .setDefaultRequestConfig(config)
                .build()) {

            HttpGet request = new HttpGet(url);
            addAuthentication(request);

            HttpResponse response = httpClient.execute(request);
            int statusCode = response.getStatusLine().getStatusCode();

            if (statusCode == 200) {
                String responseBody = EntityUtils.toString(response.getEntity());
                return objectMapper.readValue(responseBody, PersonDTO.class);
            }

            log.warnf("Retry failed with status: %d", statusCode);
            return null;

        } catch (IOException e) {
            log.errorf(e, "Retry failed: %s", url);
            return null;
        }
    }

    /**
     * Add authentication header to request.
     */
    private void addAuthentication(HttpGet request) {
        if (authType == null || authToken == null || authToken.isEmpty()) {
            return;
        }

        switch (authType.toLowerCase()) {
            case "bearer":
                request.setHeader("Authorization", "Bearer " + authToken);
                break;
            case "api-key":
                request.setHeader("X-API-Key", authToken);
                break;
            case "basic":
                request.setHeader("Authorization", "Basic " + authToken);
                break;
            default:
                log.warnf("Unknown auth type: %s", authType);
        }
    }
}
