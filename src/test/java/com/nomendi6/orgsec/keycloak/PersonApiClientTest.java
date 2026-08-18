package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PersonApiClientTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void fetchesPersonWithBearerToken() throws IOException {
        AtomicReference<String> authorization = new AtomicReference<>();
        startServer(exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            respond(exchange, 200, """
                    {"id":42,"name":"Example","relatedUserId":"user-42","memberships":[]}
                    """);
        });

        PersonDTO person = new PersonApiClient(apiUrl(), "bearer", "token-123", 2).fetchPerson("user-42");

        assertNotNull(person);
        assertEquals(42L, person.getId());
        assertEquals("Bearer token-123", authorization.get());
    }

    @Test
    void base64EncodesRawBasicCredentials() throws IOException {
        AtomicReference<String> authorization = new AtomicReference<>();
        startServer(exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            respond(exchange, 200, "{\"id\":42}");
        });

        new PersonApiClient(apiUrl(), "basic", "mapper:secret", 2).fetchPerson("user-42");

        String encoded = Base64.getEncoder().encodeToString("mapper:secret".getBytes(StandardCharsets.UTF_8));
        assertEquals("Basic " + encoded, authorization.get());
    }

    @Test
    void returnsNullForMissingPersonAndRejectsForbiddenCallback() throws IOException {
        startServer(exchange -> respond(exchange, 404, ""));
        assertNull(new PersonApiClient(apiUrl(), "bearer", "token", 2).fetchPerson("missing"));
        server.stop(0);

        startServer(exchange -> respond(exchange, 403, ""));
        PersonApiClient forbiddenClient = new PersonApiClient(apiUrl(), "bearer", "bad-token", 2);
        assertThrows(IllegalStateException.class, () -> forbiddenClient.fetchPerson("user-42"));
    }

    @Test
    void distinguishesPersonNotFoundFromContractBreaking404() throws IOException {
        startServer(exchange -> respond(exchange, 404, "{\"code\":\"PERSON_NOT_FOUND\"}"));
        PersonFetchOutcome found = new PersonApiClient(apiUrl(), "bearer", "token", 2)
                .fetchPersonOutcome("missing");
        assertEquals(PersonFetchOutcome.Kind.PERSON_NOT_FOUND, found.kind());
        server.stop(0);

        startServer(exchange -> respond(exchange, 404, "{}"));
        PersonFetchOutcome invalid = new PersonApiClient(apiUrl(), "bearer", "token", 2)
                .fetchPersonOutcome("missing");
        assertEquals(PersonFetchOutcome.Kind.RESPONSE_INVALID, invalid.kind());
        assertEquals(OrgSecDiagnostic.PERSON_RESPONSE_INVALID, PersonApiClient.diagnosticFor(invalid).orElseThrow());
    }

    @Test
    void rejectsOversizeOrNonJsonSuccess() throws IOException {
        startServer(exchange -> {
            byte[] body = new byte[PersonApiClient.MAX_BODY_BYTES + 1];
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        assertEquals(
                PersonFetchOutcome.Kind.RESPONSE_INVALID,
                new PersonApiClient(apiUrl(), "bearer", "token", 2).fetchPersonOutcome("user-42").kind()
        );
        server.stop(0);

        startServer(exchange -> {
            byte[] bytes = "{\"id\":42}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        assertEquals(
                PersonFetchOutcome.Kind.RESPONSE_INVALID,
                new PersonApiClient(apiUrl(), "bearer", "token", 2).fetchPersonOutcome("user-42").kind()
        );
    }

    @Test
    void retriesOneServerFailure() throws IOException {
        AtomicInteger requests = new AtomicInteger();
        startServer(exchange -> {
            if (requests.incrementAndGet() == 1) {
                respond(exchange, 503, "");
            } else {
                respond(exchange, 200, "{\"id\":42}");
            }
        });

        PersonDTO person = new PersonApiClient(apiUrl(), null, null, 2).fetchPerson("user-42");

        assertNotNull(person);
        assertEquals(2, requests.get());
    }

    @Test
    void sharesOneHttpTransportAcrossMapperInvocations() throws NoSuchFieldException {
        Field field = PersonApiClient.class.getDeclaredField("HTTP_CLIENT");

        assertEquals(HttpClient.class, field.getType());
        assertEquals(true, Modifier.isStatic(field.getModifiers()));
        assertEquals(true, Modifier.isFinal(field.getModifiers()));
    }

    private void startServer(com.sun.net.httpserver.HttpHandler handler) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/api/orgsec/person/by-user", handler);
        server.start();
    }

    private String apiUrl() {
        return "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort()
                + "/api/orgsec/person/by-user";
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
