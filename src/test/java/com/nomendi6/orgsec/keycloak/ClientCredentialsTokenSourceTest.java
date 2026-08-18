package com.nomendi6.orgsec.keycloak;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClientCredentialsTokenSourceTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void usesClientSecretBasicAndCachesTheToken() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        AtomicReference<String> authorization = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();
        startServer("/realms/app/protocol/openid-connect/token", exchange -> {
            requests.incrementAndGet();
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            respond(exchange, 200, """
                    {"access_token":"cc-token","token_type":"Bearer","expires_in":3600}
                    """);
        });

        ClientCredentialsTokenSource source = new ClientCredentialsTokenSource(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        );
        String first = source.getAccessToken(tokenUrl(), "orgsec-person-api-callback", "p@ss:word", null, Duration.ofSeconds(2));
        String second = source.getAccessToken(tokenUrl(), "orgsec-person-api-callback", "p@ss:word", null, Duration.ofSeconds(2));

        assertEquals("cc-token", first);
        assertEquals("cc-token", second);
        assertEquals(1, requests.get());
        assertEquals("grant_type=client_credentials", body.get());
        String expected = ClientCredentialsTokenSource.clientSecretBasic("orgsec-person-api-callback", "p@ss:word");
        assertEquals("Basic " + expected, authorization.get());
        String decoded = new String(Base64.getDecoder().decode(expected), StandardCharsets.UTF_8);
        int split = decoded.indexOf(':');
        assertEquals("orgsec-person-api-callback", URLDecoder.decode(decoded.substring(0, split), StandardCharsets.UTF_8));
        assertEquals("p@ss:word", URLDecoder.decode(decoded.substring(split + 1), StandardCharsets.UTF_8));
    }

    @Test
    void singleFlightAcquiresOnceForParallelCallers() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        CountDownLatch started = new CountDownLatch(1);
        startServer("/realms/app/protocol/openid-connect/token", exchange -> {
            started.countDown();
            requests.incrementAndGet();
            try {
                Thread.sleep(80);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            respond(exchange, 200, """
                    {"access_token":"shared","token_type":"Bearer","expires_in":120}
                    """);
        });

        ClientCredentialsTokenSource source = new ClientCredentialsTokenSource(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        );
        ExecutorService pool = Executors.newFixedThreadPool(32);
        CountDownLatch done = new CountDownLatch(32);
        AtomicInteger successes = new AtomicInteger();
        for (int i = 0; i < 32; i++) {
            pool.submit(() -> {
                try {
                    assertEquals("shared", source.getAccessToken(
                            tokenUrl(), "callback", "secret", null, Duration.ofSeconds(3)));
                    successes.incrementAndGet();
                } finally {
                    done.countDown();
                }
            });
        }
        assertTrue(done.await(5, TimeUnit.SECONDS));
        pool.shutdownNow();
        assertEquals(32, successes.get());
        assertEquals(1, requests.get());
        started.await(1, TimeUnit.SECONDS);
    }

    @Test
    void rejectsQueryFragmentAndCredentialErrors() throws Exception {
        assertThrows(AuthConfigException.class, () ->
                ClientCredentialsTokenSource.validateTokenUrl("https://kc.example/realms/app/protocol/openid-connect/token?x=1"));
        assertThrows(AuthConfigException.class, () ->
                ClientCredentialsTokenSource.validateTokenUrl("https://kc.example/realms/app/protocol/openid-connect/token#frag"));
        assertThrows(AuthConfigException.class, () ->
                ClientCredentialsTokenSource.validateTokenUrl("https://user:pass@kc.example/realms/app/protocol/openid-connect/token"));

        startServer("/realms/app/protocol/openid-connect/token", exchange -> respond(exchange, 401, "{\"error\":\"invalid_client\"}"));
        ClientCredentialsTokenSource source = new ClientCredentialsTokenSource(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        );
        TokenAcquireException rejected = assertThrows(TokenAcquireException.class, () ->
                source.getAccessToken(tokenUrl(), "callback", "bad", null, Duration.ofSeconds(2)));
        assertEquals(TokenAcquireException.Kind.CREDENTIAL_REJECTED, rejected.kind());
        assertEquals(OrgSecDiagnostic.CALLBACK_AUTH_FAILED, rejected.diagnostic());
    }

    @Test
    void retriesTransientTokenEndpointOnce() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        startServer("/realms/app/protocol/openid-connect/token", exchange -> {
            if (requests.incrementAndGet() == 1) {
                respond(exchange, 503, "{\"error\":\"temporarily_unavailable\"}");
            } else {
                respond(exchange, 200, """
                        {"access_token":"after-retry","token_type":"Bearer","expires_in":60}
                        """);
            }
        });
        ClientCredentialsTokenSource source = new ClientCredentialsTokenSource(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        );

        assertEquals("after-retry", source.getAccessToken(tokenUrl(), "callback", "secret", null, Duration.ofSeconds(2)));
        assertEquals(2, requests.get());
    }

    @Test
    void rejectsOversizedAccessToken() throws Exception {
        String huge = "t".repeat(OrgSecMapperLimits.CALLBACK_ACCESS_TOKEN_BYTES + 1);
        startServer("/realms/app/protocol/openid-connect/token", exchange -> respond(exchange, 200,
                "{\"access_token\":\"" + huge + "\",\"token_type\":\"Bearer\",\"expires_in\":60}"));
        ClientCredentialsTokenSource source = new ClientCredentialsTokenSource(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        );
        TokenAcquireException ex = assertThrows(TokenAcquireException.class, () ->
                source.getAccessToken(tokenUrl(), "callback", "secret", null, Duration.ofSeconds(2)));
        assertEquals(TokenAcquireException.Kind.INVALID_RESPONSE, ex.kind());
        assertEquals(OrgSecDiagnostic.TOKEN_RESPONSE_INVALID, ex.diagnostic());
    }

    private void startServer(String path, com.sun.net.httpserver.HttpHandler handler) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext(path, handler);
        server.start();
    }

    private String tokenUrl() {
        return "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort()
                + "/realms/app/protocol/openid-connect/token";
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
