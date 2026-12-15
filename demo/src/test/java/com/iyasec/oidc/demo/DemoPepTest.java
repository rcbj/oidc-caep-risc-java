// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.demo;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iyasec.oidc.Codec;
import com.iyasec.oidc.Config;
import com.iyasec.oidc.IdToken;
import com.iyasec.oidc.Jsons;
import com.iyasec.oidc.RelyingParty;
import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.pep.Pep;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The demo's two PEP pages, signed in through {@code /login} and
 * {@code /callback} against a stub provider. The PDP serves
 * {@code demo_pep_policy.json}: {@code read} on an order needs an {@code acr},
 * and {@code read} on {@code attribute-protected} needs directory
 * {@code attr1=abc123}. The heading names the username, not {@code sub}.
 */
class DemoPepTest {
    private static final String ALLOWED = "oidc-demo-user";
    private static final String DENIED = "oidc-demo-denied";
    private static final String NO_ATTR1 = "oidc-demo-no-attr1";
    private static final String ACR = "urn:example:mfa";
    private static final String CLIENT = "oidc-caep-risc-java-demo";
    private static final String SECRET = "demo-secret";

    @Test
    void theAllowedUserGetsBothPagesAndWritingAnOrderIsRefused() throws Exception {
        try (Fixture demo = Fixture.start()) {
            String cookie = demo.signIn(ALLOWED, ACR);
            demo.waitForPolicy();
            Page page = demo.call("GET", "/attribute-protected", cookie);
            assertEquals(200, page.status, page.body);
            assertEquals("Allowed", page.heading());
            assertTrue(page.body.contains("The PEP permitted it"), page.body);
            assertTrue(page.body.contains("href=\"/attribute-protected\"") && page.body.contains("href=\"/orders/42\""), page.body);

            Page order = demo.call("GET", "/orders/42", cookie);
            assertEquals(200, order.status, order.body);
            assertEquals("Order 42", order.heading());
            assertTrue(order.body.contains("The PEP permitted <code>read</code>"), order.body);

            Page write = demo.call("POST", "/orders/42", cookie);
            assertEquals(403, write.status, write.body);
            assertEquals("Not allowed", write.heading());
            assertTrue(write.body.contains("The PEP denied <code>write</code> on order 42"), write.body);

            RelyingParty rp = demo.reference();
            RelyingParty.Login login = loginOf(ALLOWED, ACR);
            assertSameDecision(page, rp.decide(login, Access.of("read", "attribute-protected", "attr1")), "GET /attribute-protected");
            assertSameDecision(order, rp.decide(login, Access.of("read", "order", "42")), "GET /orders/42");
            assertSameDecision(write, rp.decide(login, Access.of("write", "order", "42")), "POST /orders/42");
            assertTrue(demo.pdp.pipQueries.get() > 0, "attr1 came from the PIP");
            Map<String, Object> status = Jsons.map(Jsons.read(demo.call("GET", "/live-status", cookie).body));
            assertEquals(ALLOWED, status.get("subject"), "the username, not the subject");
            assertFalse(String.valueOf(status.get("subject")).startsWith("sub-"));
        }
    }

    @Test
    void aUserWhoseAttr1IsNotAbc123OrAbsentIsRefusedTheAttributePage() throws Exception {
        try (Fixture demo = Fixture.start()) {
            demo.signIn(DENIED, ACR);
            demo.waitForPolicy();
            RelyingParty rp = demo.reference();
            for (String user : List.of(DENIED, NO_ATTR1)) {
                String cookie = demo.signIn(user, ACR);
                Page page = demo.call("GET", "/attribute-protected", cookie);
                assertEquals(403, page.status, user + ": " + page.body);
                assertEquals("Not allowed", page.heading(), user);
                assertTrue(page.body.contains("The PEP denied it"), user + ": " + page.body);
                RelyingParty.Login login = loginOf(user, ACR);
                Decision decision = rp.decide(login, Access.of("read", "attribute-protected", "attr1"));
                assertEquals(Decision.Kind.DENY, decision.kind(), user + ": " + decision.why());
                assertSameDecision(page, decision, user);
                Page order = demo.call("GET", "/orders/42", cookie);
                assertEquals(200, order.status, user + ": " + order.body);
                assertSameDecision(order, rp.decide(login, Access.of("read", "order", "42")), user);
                Page write = demo.call("POST", "/orders/42", cookie);
                assertEquals(403, write.status, user + ": " + write.body);
                assertEquals("Not allowed", write.heading());
            }
        }
    }

    @Test
    void aSignInWithoutAnAcrCannotReadAnOrder() throws Exception {
        try (Fixture demo = Fixture.start()) {
            String cookie = demo.signIn(ALLOWED, null);
            demo.waitForPolicy();
            Page order = demo.call("GET", "/orders/42", cookie);
            assertEquals(403, order.status, order.body);
            assertEquals("Not allowed", order.heading());
            assertTrue(order.body.contains("The PEP denied <code>read</code> on order 42"), order.body);
            RelyingParty rp = demo.reference();
            RelyingParty.Login login = loginOf(ALLOWED, null);
            assertSameDecision(order, rp.decide(login, Access.of("read", "order", "42")), "GET /orders/42 without acr");
            Page page = demo.call("GET", "/attribute-protected", cookie);
            assertEquals(200, page.status, page.body);
            assertSameDecision(page, rp.decide(login, Access.of("read", "attribute-protected", "attr1")), "GET /attribute-protected without acr");
        }
    }

    @Test
    void signedOutIs401OnBothPages() throws Exception {
        try (Fixture demo = Fixture.start()) {
            for (String[] request : new String[][] {{"GET", "/attribute-protected"}, {"GET", "/orders/42"}, {"POST", "/orders/42"}}) {
                Page page = demo.call(request[0], request[1], null);
                assertEquals(401, page.status, request[0] + " " + request[1] + ": " + page.body);
                assertEquals("Sign in first", page.heading());
                Page stale = demo.call(request[0], request[1], "oidc_caep_risc_java_sid=not-a-session");
                assertEquals(401, stale.status, request[0] + " " + request[1] + " with an unknown session");
            }
            String cookie = demo.signIn(ALLOWED, ACR);
            demo.waitForPolicy();
            assertEquals(200, demo.call("GET", "/attribute-protected", cookie).status);
            Page out = demo.call("POST", "/logout", cookie);
            assertEquals(303, out.status);
            for (String path : List.of("/attribute-protected", "/orders/42")) {
                assertEquals(401, demo.call("GET", path, cookie).status, path + " after sign-out");
            }
        }
    }

    /** The sign-in the page decided: the username claim is the directory user, and {@code sub} is not. */
    private static RelyingParty.Login loginOf(String user, String acr) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "sub-" + user);
        claims.put("username", user);
        claims.put("preferred_username", user);
        if (acr != null) claims.put("acr", acr);
        RelyingParty.Login login = new RelyingParty.Login();
        login.subject = "sub-" + user;
        login.preferredUsername = user;
        login.claims = claims;
        return login;
    }

    private static void assertSameDecision(Page page, Decision decision, String what) {
        assertEquals(decision.httpStatus(), page.status, what + ": " + decision.why());
        String heading = page.heading();
        if (decision.isPermit()) assertTrue("Allowed".equals(heading) || heading.startsWith("Order "), what + ": " + heading);
        else assertEquals("Not allowed", heading, what);
    }

    private static final class Page {
        final int status;
        final Map<String, List<String>> headers;
        final String body;

        Page(int status, Map<String, List<String>> headers, String body) {
            this.status = status;
            this.headers = headers;
            this.body = body;
        }

        String header(String name) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(name) && !entry.getValue().isEmpty()) return entry.getValue().get(0);
            }
            return "";
        }

        String cookie(String name) {
            List<String> values = List.of();
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase("set-cookie")) values = entry.getValue();
            }
            String prefix = name + "=";
            for (String value : values) {
                String first = value.split(";", 2)[0].trim();
                if (first.startsWith(prefix)) return first.substring(prefix.length());
            }
            return "";
        }

        String heading() {
            int start = body.indexOf("<h1>");
            int end = start < 0 ? -1 : body.indexOf("</h1>", start);
            return start < 0 || end < 0 ? "" : body.substring(start + 4, end);
        }
    }

    private static final class Fixture implements AutoCloseable {
        final String origin;
        final Path config;
        final Pdp pdp;
        private final DemoProcess server;
        private final Provider provider;
        private final List<RelyingParty> parties = new ArrayList<>();
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();

        private Fixture(String origin, Path config, DemoProcess server, Provider provider, Pdp pdp) {
            this.origin = origin;
            this.config = config;
            this.server = server;
            this.provider = provider;
            this.pdp = pdp;
        }

        static Fixture start() throws Exception {
            Provider provider = Provider.start();
            Pdp pdp = Pdp.start();
            int port;
            try (ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
                port = socket.getLocalPort();
            }
            String origin = "http://127.0.0.1:" + port;
            Path dir = Files.createTempDirectory("oidc-demo-pep-");
            Path key = dir.resolve("pep-key.pem");
            Files.writeString(key, pemOf(ec()));
            Path config = dir.resolve("oidc.json");
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("metadataUrl", provider.origin + "/.well-known/openid-configuration");
            doc.put("clientId", CLIENT);
            doc.put("clientSecret", SECRET);
            doc.put("redirectUri", origin + "/callback");
            doc.put("postLogoutRedirectUri", origin + "/");
            doc.put("scopes", "openid profile email");
            doc.put("tokenEndpointAuthMethod", "client_secret_basic");
            doc.put("allowInsecure", true);
            doc.put("par", "never");
            doc.put("dpop", "never");
            doc.put("signals", false);
            Map<String, Object> pep = new LinkedHashMap<>();
            pep.put("name", "pep-az-demo-local");
            pep.put("mode", "local");
            pep.put("assertionKey", key.toAbsolutePath().toString());
            pep.put("pdpUrl", pdp.origin);
            pep.put("application", CLIENT);
            pep.put("pollIntervalMs", 1000);
            pep.put("heartbeatIntervalMs", 10000);
            pep.put("signals", false);
            doc.put("pep", pep);
            Files.writeString(config, Jsons.write(doc));
            DemoProcess server = DemoProcess.start(config, port);
            return new Fixture(origin, config, server, provider, pdp);
        }

        String signIn(String user, String acr) throws Exception {
            provider.signInAs(user, acr);
            Page login = call("GET", "/login", null);
            assertEquals(302, login.status, login.body);
            String txn = login.cookie("oidc_caep_risc_java_txn");
            assertFalse(txn.isEmpty(), "/login set the transaction cookie");
            Page back = fetch("GET", login.header("location"), null);
            assertEquals(302, back.status, "the provider sent the browser back: " + back.body);
            URI callback = URI.create(back.header("location"));
            String query = callback.getRawQuery() == null ? "" : "?" + callback.getRawQuery();
            Page done = call("GET", callback.getRawPath() + query, "oidc_caep_risc_java_txn=" + txn);
            assertEquals(303, done.status, "the sign-in completed: " + done.body);
            String session = done.cookie("oidc_caep_risc_java_sid");
            assertFalse(session.isEmpty(), "the session cookie is set");
            String cookie = "oidc_caep_risc_java_sid=" + session;
            Page home = call("GET", "/", cookie);
            assertEquals("Signed in as " + user, home.heading(), home.body);
            assertFalse(home.body.contains("Signed in as sub-"), home.body);
            assertTrue(home.body.contains("role=\"tablist\""), home.body);
            assertTrue(home.body.contains(">Identity</a>") && home.body.contains("CAEP &amp; RISC events") && home.body.contains(">Policy enforcement</a>"), home.body);
            return cookie;
        }

        void waitForPolicy() throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
            String last = "";
            while (System.nanoTime() < deadline) {
                Page page = call("GET", "/live-status", null);
                last = page.body;
                Map<String, Object> body = Jsons.map(Jsons.read(page.body));
                Map<String, Object> pep = body == null ? null : Jsons.map(body.get("pep"));
                if (pep != null && pep.get("holdsPolicy") == Boolean.TRUE) return;
                Thread.sleep(200);
            }
            throw new AssertionError("the demo's PEP never held its policy: " + last);
        }

        RelyingParty reference() throws Exception {
            RelyingParty rp = RelyingParty.create(Config.readConfigFile(config.toString()));
            parties.add(rp);
            long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
            while (System.nanoTime() < deadline) {
                if (rp.pep() != null && rp.pep().status().holdsPolicy) return rp;
                Thread.sleep(200);
            }
            throw new AssertionError("the reference PEP never held its policy: " + (rp.pep() == null ? "none" : rp.pep().status().lastError));
        }

        Page call(String method, String path, String cookie) throws Exception {
            return fetch(method, origin + path, cookie);
        }

        private Page fetch(String method, String url, String cookie) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30)).header("accept", "text/html,application/json");
            if (cookie != null) builder.header("cookie", cookie);
            HttpRequest request = "POST".equals(method) ? builder.POST(HttpRequest.BodyPublishers.noBody()).build() : builder.GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Page(response.statusCode(), response.headers().map(), response.body());
        }

        @Override
        public void close() {
            server.close();
            for (RelyingParty party : parties) {
                Pep pep = party.pep();
                if (pep == null) continue;
                try {
                    pep.stop();
                } catch (RuntimeException ignored) {
                    // The test is finished either way.
                }
                try {
                    pep.close();
                } catch (RuntimeException ignored) {
                    // The test is finished either way.
                }
            }
            provider.close();
            pdp.close();
        }
    }

    /** A stub OpenID provider. The next sign-in is whoever {@link #signInAs} names, with or without an acr. */
    private static final class Provider {
        final String origin;
        private final HttpServer server;
        private final ExecutorService pool;
        private final RSAPrivateKey privateKey;
        private final Map<String, Object> jwk;
        private volatile String user = ALLOWED;
        private volatile String acr = ACR;
        private final Map<String, Map<String, String>> codes = new LinkedHashMap<>();

        private Provider(String origin, HttpServer server, ExecutorService pool, RSAPrivateKey privateKey, Map<String, Object> jwk) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
            this.privateKey = privateKey;
            this.jwk = jwk;
        }

        static Provider start() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            var keys = generator.generateKeyPair();
            RSAPublicKey publicKey = (RSAPublicKey) keys.getPublic();
            Map<String, Object> jwk = new LinkedHashMap<>();
            jwk.put("kty", "RSA");
            jwk.put("n", b64(publicKey.getModulus()));
            jwk.put("e", b64(publicKey.getPublicExponent()));
            jwk.put("kid", "op");
            jwk.put("alg", "RS256");
            jwk.put("use", "sig");
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable, "demo-op");
                thread.setDaemon(true);
                return thread;
            });
            server.setExecutor(pool);
            Provider provider = new Provider("http://127.0.0.1:" + server.getAddress().getPort(), server, pool, (RSAPrivateKey) keys.getPrivate(), jwk);
            server.createContext("/", provider::handle);
            server.start();
            return provider;
        }

        void signInAs(String user, String acr) {
            this.user = user;
            this.acr = acr;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                byte[] raw = exchange.getRequestBody().readAllBytes();
                String text = new String(raw, StandardCharsets.UTF_8);
                String path = exchange.getRequestURI().getPath();
                String method = exchange.getRequestMethod();
                if ("GET".equals(method) && "/.well-known/openid-configuration".equals(path)) {
                    json(exchange, 200, metadata());
                    return;
                }
                if ("GET".equals(method) && "/jwks".equals(path)) {
                    json(exchange, 200, Map.of("keys", List.of(jwk)));
                    return;
                }
                if ("GET".equals(method) && "/userinfo".equals(path)) {
                    String header = exchange.getRequestHeaders().getFirst("authorization");
                    String token = header == null || !header.startsWith("Bearer ") ? "" : header.substring(7).trim();
                    json(exchange, token.isEmpty() ? 401 : 200, token.isEmpty() ? Map.of("error", "invalid_token") : userinfo());
                    return;
                }
                if ("GET".equals(method) && "/authorize".equals(path)) {
                    Map<String, String> params = form(exchange.getRequestURI().getRawQuery());
                    String redirect = params.getOrDefault("redirect_uri", "");
                    String state = params.getOrDefault("state", "");
                    String code = Long.toHexString(System.nanoTime());
                    Map<String, String> row = new LinkedHashMap<>();
                    row.put("nonce", params.getOrDefault("nonce", ""));
                    row.put("challenge", params.getOrDefault("code_challenge", ""));
                    row.put("redirect", redirect);
                    row.put("user", user);
                    if (acr != null) row.put("acr", acr);
                    codes.put(code, row);
                    String location = redirect + "?code=" + URLEncoder.encode(code, StandardCharsets.UTF_8)
                            + "&state=" + URLEncoder.encode(state, StandardCharsets.UTF_8)
                            + "&iss=" + URLEncoder.encode(origin, StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("location", location);
                    exchange.sendResponseHeaders(302, -1);
                    exchange.close();
                    return;
                }
                if ("POST".equals(method) && "/token".equals(path)) {
                    String header = exchange.getRequestHeaders().getFirst("authorization");
                    String expected = "Basic " + Base64.getEncoder().encodeToString((CLIENT + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
                    if (!expected.equals(header)) {
                        json(exchange, 401, Map.of("error", "invalid_client"));
                        return;
                    }
                    Map<String, String> params = form(text);
                    Map<String, String> row = codes.remove(params.getOrDefault("code", ""));
                    if (row == null || !row.get("redirect").equals(params.get("redirect_uri"))) {
                        json(exchange, 400, Map.of("error", "invalid_grant"));
                        return;
                    }
                    String verifier = params.getOrDefault("code_verifier", "");
                    String got = Codec.b64UrlEncode(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.UTF_8)));
                    if (!got.equals(row.get("challenge"))) {
                        json(exchange, 400, Map.of("error", "invalid_grant"));
                        return;
                    }
                    json(exchange, 200, tokenFor(row));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found"));
            } catch (Exception err) {
                byte[] body = String.valueOf(err).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(500, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            }
        }

        private Map<String, Object> metadata() {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("issuer", origin);
            doc.put("authorization_endpoint", origin + "/authorize");
            doc.put("token_endpoint", origin + "/token");
            doc.put("jwks_uri", origin + "/jwks");
            doc.put("userinfo_endpoint", origin + "/userinfo");
            doc.put("response_types_supported", List.of("code"));
            doc.put("subject_types_supported", List.of("public"));
            doc.put("id_token_signing_alg_values_supported", List.of("RS256"));
            doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic"));
            doc.put("code_challenge_methods_supported", List.of("S256"));
            doc.put("authorization_response_iss_parameter_supported", true);
            return doc;
        }

        private Map<String, Object> userinfo() {
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("sub", "sub-" + user);
            claims.put("username", user);
            claims.put("preferred_username", user);
            if (acr != null) claims.put("acr", acr);
            return claims;
        }

        private Map<String, Object> tokenFor(Map<String, String> row) throws Exception {
            String access = Long.toHexString(System.nanoTime());
            String person = row.get("user");
            long now = System.currentTimeMillis() / 1000;
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("iss", origin);
            payload.put("sub", "sub-" + person);
            payload.put("aud", CLIENT);
            payload.put("exp", now + 300);
            payload.put("iat", now);
            payload.put("nonce", row.get("nonce"));
            payload.put("username", person);
            payload.put("preferred_username", person);
            payload.put("email", person + "@example.com");
            if (row.get("acr") != null) payload.put("acr", row.get("acr"));
            payload.put("at_hash", IdToken.hashClaim(access, "RS256"));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("access_token", access);
            out.put("token_type", "Bearer");
            out.put("expires_in", 300);
            out.put("id_token", jwt(payload));
            return out;
        }

        private String jwt(Map<String, Object> payload) throws Exception {
            String header = Codec.b64UrlEncode(Jsons.write(Map.of("alg", "RS256", "kid", "op", "typ", "JWT")).getBytes(StandardCharsets.UTF_8));
            String body = Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update((header + "." + body).getBytes(StandardCharsets.US_ASCII));
            return header + "." + body + "." + Codec.b64UrlEncode(signature.sign());
        }
    }

    /** The stub PDP {@code AuthzenTest} uses, serving the demo application's stored policy. */
    private static final class Pdp {
        final String origin;
        final AtomicInteger pipQueries = new AtomicInteger();
        private final HttpServer server;
        private final ExecutorService pool;
        private final JsonNode table;

        private Pdp(String origin, HttpServer server, ExecutorService pool, JsonNode table) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
            this.table = table;
        }

        static Pdp start() throws Exception {
            JsonNode table = Jsons.MAPPER.readTree(Files.readString(Path.of("library/src/test/resources/demo_pep_policy.json")));
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable, "demo-pdp");
                thread.setDaemon(true);
                return thread;
            });
            server.setExecutor(pool);
            Pdp pdp = new Pdp("http://127.0.0.1:" + server.getAddress().getPort(), server, pool, table);
            server.createContext("/", pdp::handle);
            server.start();
            return pdp;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                byte[] raw = exchange.getRequestBody().readAllBytes();
                String method = exchange.getRequestMethod();
                String path = exchange.getRequestURI().getPath();
                String body = new String(raw, StandardCharsets.UTF_8);
                if ("POST".equals(method) && "/oauth2/token".equals(path)) {
                    ObjectNode token = Jsons.MAPPER.createObjectNode();
                    token.put("access_token", "pep-token");
                    token.put("token_type", "DPoP");
                    token.put("expires_in", 300);
                    jsonNode(exchange, 200, token);
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/register".equals(path)) {
                    jsonNode(exchange, 201, Jsons.MAPPER.createObjectNode().put("registered", true));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/heartbeat".equals(path)) {
                    ObjectNode beat = Jsons.MAPPER.createObjectNode();
                    beat.put("acknowledged", true);
                    beat.put("current", true);
                    jsonNode(exchange, 200, beat);
                    return;
                }
                if ("POST".equals(method) && "/admin-api/pep-audit".equals(path)) {
                    jsonNode(exchange, 200, Jsons.MAPPER.createObjectNode().put("acknowledged", 0));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/authzen-catalogue".equals(path)) {
                    jsonNode(exchange, 200, catalogue(table));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/policies".equals(path)) {
                    String name = queryParam(exchange, "pep");
                    String app = name.startsWith("pep-az-") ? name.substring("pep-az-".length()) : name;
                    if (app.endsWith("-local")) app = app.substring(0, app.length() - "-local".length());
                    jsonNode(exchange, 200, policies(table, app));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pip".equals(path)) {
                    pipQueries.incrementAndGet();
                    byte[] bytes = pipAnswer(table, body).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/xml");
                    exchange.sendResponseHeaders(200, bytes.length);
                    exchange.getResponseBody().write(bytes);
                    return;
                }
                jsonNode(exchange, 404, Jsons.MAPPER.createObjectNode().put("error", "not_found"));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) {
                    jsonNode(exchange, 500, Jsons.MAPPER.createObjectNode().put("error", "server_error"));
                }
            } finally {
                exchange.close();
            }
        }
    }

    private static ObjectNode catalogue(JsonNode table) {
        ObjectNode body = Jsons.MAPPER.createObjectNode();
        body.put("syncToken", "c1");
        body.set("rows", table.get("catalogue").deepCopy());
        ArrayNode fga = body.putArray("fgaApplications");
        table.get("applications").fields().forEachRemaining(entry -> {
            if (entry.getValue().path("fga").asBoolean(false)) fga.add(entry.getValue().path("identifier").asText());
        });
        body.putObject("settings").put("obligationsProfile", true);
        return body;
    }

    private static ObjectNode policies(JsonNode table, String app) {
        ObjectNode body = Jsons.MAPPER.createObjectNode();
        body.put("syncToken", "p-" + app);
        ArrayNode rows = body.putArray("policies");
        for (JsonNode policy : table.get("policies")) {
            if (app.equals(policy.path("app").asText())) rows.add(policyRow(policy));
        }
        body.putArray("withheld");
        body.put("note", "");
        return body;
    }

    private static ObjectNode policyRow(JsonNode policy) {
        String document = xacmlOf(policy);
        int at = document.indexOf("<Policy");
        String root = at < 0 ? document : document.substring(at);
        boolean set = root.startsWith("<PolicySet");
        int end = root.indexOf('>');
        String head = end < 0 ? root : root.substring(0, end);
        ObjectNode row = Jsons.MAPPER.createObjectNode();
        row.put("name", policy.path("name").asText());
        row.put("policyId", attributeIn(head, set ? "PolicySetId" : "PolicyId"));
        row.put("kind", set ? "PolicySet" : "Policy");
        String version = attributeIn(head, "Version");
        row.put("version", version == null ? "1.0" : version);
        row.put("isRoot", policy.path("root").asBoolean(false));
        row.put("description", "");
        row.put("document", document);
        return row;
    }

    private static String pipAnswer(JsonNode table, String query) {
        String subject = pipSubject(query);
        JsonNode user = null;
        for (JsonNode candidate : table.get("users")) {
            if (subject.equals(candidate.path("username").asText())) {
                user = candidate;
                break;
            }
        }
        Map<String, StringBuilder> byCategory = new TreeMap<>();
        String[] pieces = query.split("<AttributeDesignator", -1);
        for (int i = 1; i < pieces.length; i++) {
            String piece = pieces[i];
            int slash = piece.indexOf("/>");
            String tag = slash < 0 ? piece : piece.substring(0, slash);
            String category = attributeIn(tag, "Category");
            String id = attributeIn(tag, "AttributeId");
            String dataType = attributeIn(tag, "DataType");
            if (category == null || id == null || dataType == null || user == null) continue;
            JsonNode attribute = user.path("attributes").get(id);
            if (attribute == null || !attribute.isTextual()) continue;
            byCategory.computeIfAbsent(category, key -> new StringBuilder()).append("<Attribute AttributeId=\"").append(id)
                    .append("\" IncludeInResult=\"false\"><AttributeValue DataType=\"").append(dataType).append("\">")
                    .append(attribute.asText()).append("</AttributeValue></Attribute>");
        }
        String xacml = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
        StringBuilder out = new StringBuilder("<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\">");
        for (Map.Entry<String, StringBuilder> entry : byCategory.entrySet()) {
            out.append("<Attributes xmlns=\"").append(xacml).append("\" Category=\"").append(entry.getKey()).append("\">")
                    .append(entry.getValue()).append("</Attributes>");
        }
        return out.append("</PIPResponse>").toString();
    }

    private static String pipSubject(String query) {
        int at = query.indexOf("subject:subject-id");
        if (at < 0) return "";
        int value = query.indexOf("<AttributeValue", at);
        if (value < 0) return "";
        int start = query.indexOf('>', value);
        int end = start < 0 ? -1 : query.indexOf("</AttributeValue>", start + 1);
        return start < 0 || end < 0 ? "" : query.substring(start + 1, end);
    }

    private static String attributeIn(String tag, String name) {
        String key = name + "=\"";
        int start = tag.indexOf(key);
        if (start < 0) return null;
        start += key.length();
        int end = tag.indexOf('"', start);
        if (end < 0) return null;
        return tag.substring(start, end).replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&");
    }

    private static String xacmlOf(JsonNode policy) {
        StringBuilder out = new StringBuilder();
        for (JsonNode line : policy.path("xacml")) {
            if (!line.isTextual()) continue;
            if (!out.isEmpty()) out.append('\n');
            out.append(line.asText());
        }
        return out.toString();
    }

    private static String queryParam(HttpExchange exchange, String name) {
        String raw = exchange.getRequestURI().getRawQuery();
        if (raw == null) return "";
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            String key = URLDecoder.decode(eq < 0 ? part : part.substring(0, eq), StandardCharsets.UTF_8);
            if (name.equals(key)) return eq < 0 ? "" : URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
        }
        return "";
    }

    private static void json(HttpExchange exchange, int status, Object body) throws IOException {
        byte[] bytes = Jsons.write(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static void jsonNode(HttpExchange exchange, int status, ObjectNode body) throws IOException {
        byte[] bytes = Jsons.MAPPER.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private static Map<String, String> form(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return out;
        for (String part : text.split("&")) {
            int at = part.indexOf('=');
            String key = URLDecoder.decode(at < 0 ? part : part.substring(0, at), StandardCharsets.UTF_8);
            String value = URLDecoder.decode(at < 0 ? "" : part.substring(at + 1), StandardCharsets.UTF_8);
            out.put(key, value);
        }
        return out;
    }

    private static String b64(java.math.BigInteger number) {
        byte[] raw = number.toByteArray();
        if (raw[0] == 0) raw = java.util.Arrays.copyOfRange(raw, 1, raw.length);
        return Codec.b64UrlEncode(raw);
    }

    private static byte[] ec() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair().getPrivate().getEncoded();
    }

    private static String pemOf(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
    }
}
