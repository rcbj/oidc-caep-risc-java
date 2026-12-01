// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.demo;

import com.iyasec.oidc.Codec;
import com.iyasec.oidc.IdToken;
import com.iyasec.oidc.Jsons;
import com.iyasec.oidc.ssf.Events;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The demo in its own process, against a stub provider and a stub PDP.
 * Signed-out pages are 401. A verification event is a log row. The orders
 * policy then moves the PEP from 0 to 3 decisions (2 allowed, 1 refused),
 * and the other user is refused only the attribute page.
 */
class DemoFlowTest {
    private static final String ALLOWED = "oidc-demo-user";
    private static final String DENIED = "oidc-demo-denied";
    private static final String CLIENT = "oidc-caep-risc-java-demo";
    private static final String SECRET = "demo-secret";
    private static final String PEP = "pep-oidc-java";
    private static final String VERIFICATION = Events.EVENT.get("verification");

    @Test
    void demoFlowMatchesThePolicy() throws Exception {
        try (Fixture demo = Fixture.start()) {
            for (String path : List.of("/attribute-protected", "/orders/42")) {
                Page signedOut = demo.call("GET", path, null);
                assertEquals(401, signedOut.status, signedOut.body);
                assertTrue(signedOut.body.contains("<h1>Sign in first</h1>"), signedOut.body);
            }
            String allowed = demo.signIn(ALLOWED);
            demo.waitReady();
            Page home = demo.call("GET", "/", allowed);
            assertEquals(200, home.status, home.body);
            assertTrue(home.body.contains("<h1>Signed in as " + ALLOWED + "</h1>"), home.body);
            assertTrue(home.body.contains("role=\"tablist\""), home.body);
            assertTrue(home.body.contains(">Identity<"), home.body);
            assertTrue(home.body.contains("CAEP &amp; RISC events"), home.body);
            assertTrue(home.body.contains(">Policy enforcement<"), home.body);

            Page events = demo.call("GET", "/?tab=events", allowed);
            assertEquals(200, events.status, events.body);
            assertTrue(events.body.contains("Request verification event"), events.body);
            assertTrue(events.body.contains("No CAEP or RISC event yet."), events.body);
            assertEquals(0, countOf(events.body, "class=\"log-item\""), events.body);
            requireCounts(demo.call("GET", "/?tab=pep", allowed).body, 0, 0, 0);

            Page asked = demo.call("POST", "/signals/verify", allowed);
            assertEquals(303, asked.status, asked.body);
            assertTrue(asked.header("location").contains("verify=sent"), asked.header("location"));
            String reported = demo.waitForVerification(allowed);
            assertEquals(1, countOf(reported, "class=\"log-item\""), reported);
            assertTrue(reported.contains(VERIFICATION), reported);

            Page attribute = demo.call("GET", "/attribute-protected", allowed);
            assertEquals(200, attribute.status, attribute.body);
            assertTrue(attribute.body.contains("<h1>Allowed</h1>"), attribute.body);
            assertTrue(attribute.body.contains("your <code>attr1</code> is <code>abc123</code>"), attribute.body);
            Page order = demo.call("GET", "/orders/42", allowed);
            assertEquals(200, order.status, order.body);
            assertTrue(order.body.contains("<h1>Order 42</h1>"), order.body);
            assertTrue(order.body.contains("The PEP permitted <code>read</code>."), order.body);
            Page write = demo.call("POST", "/orders/42", allowed);
            assertEquals(403, write.status, write.body);
            assertTrue(write.body.contains("<h1>Not allowed</h1>"), write.body);
            requireCounts(demo.call("GET", "/?tab=pep", allowed).body, 3, 2, 1);

            String denied = demo.signIn(DENIED);
            Page deniedHome = demo.call("GET", "/", denied);
            assertEquals(200, deniedHome.status, deniedHome.body);
            assertTrue(deniedHome.body.contains("<h1>Signed in as " + DENIED + "</h1>"), deniedHome.body);
            assertTrue(deniedHome.body.contains(">Policy enforcement<"), deniedHome.body);
            requireCounts(demo.call("GET", "/?tab=pep", denied).body, 3, 2, 1);

            Page deniedAttribute = demo.call("GET", "/attribute-protected", denied);
            assertEquals(403, deniedAttribute.status, deniedAttribute.body);
            assertTrue(deniedAttribute.body.contains("<h1>Not allowed</h1>"), deniedAttribute.body);
            Page deniedOrder = demo.call("GET", "/orders/42", denied);
            assertEquals(200, deniedOrder.status, deniedOrder.body);
            assertTrue(deniedOrder.body.contains("<h1>Order 42</h1>"), deniedOrder.body);
            assertTrue(deniedOrder.body.contains("The PEP permitted <code>read</code>."), deniedOrder.body);
            Page deniedWrite = demo.call("POST", "/orders/42", denied);
            assertEquals(403, deniedWrite.status, deniedWrite.body);
            assertTrue(deniedWrite.body.contains("<h1>Not allowed</h1>"), deniedWrite.body);
            requireCounts(demo.call("GET", "/?tab=pep", denied).body, 6, 3, 3);
        }
    }

    private static void requireCounts(String body, int decisions, int allowed, int refused) {
        for (String part : List.of(
                "<th>decisions</th><td>" + decisions + "</td>",
                "<th>allowed</th><td>" + allowed + "</td>",
                "<th>refused</th><td>" + refused + "</td>",
                "<th>holdsPolicy</th><td>true</td>",
                "<th>policyCount</th><td>1</td>",
                "<th>name</th><td>" + PEP + "</td>")) {
            assertTrue(body.contains(part), "missing " + part + " in " + body);
        }
        assertNoLastError(body);
    }

    /** An empty lastError row is absent or blank. A set error fails the flow. */
    private static void assertNoLastError(String body) {
        String needle = "<th>lastError</th><td>";
        int at = body.indexOf(needle);
        if (at < 0) return;
        int end = body.indexOf("</td>", at);
        String value = end < 0 ? body.substring(at) : body.substring(at + needle.length(), end);
        assertTrue(value.isEmpty(), "lastError " + value);
    }

    private static int countOf(String body, String needle) {
        int count = 0;
        int from = 0;
        while (true) {
            int at = body.indexOf(needle, from);
            if (at < 0) return count;
            count++;
            from = at + needle.length();
        }
    }

    private static final class Fixture implements AutoCloseable {
        final String origin;
        final Pdp pdp;
        private final DemoProcess server;
        private final Provider provider;
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();

        private Fixture(String origin, DemoProcess server, Provider provider, Pdp pdp) {
            this.origin = origin;
            this.server = server;
            this.provider = provider;
            this.pdp = pdp;
        }

        static Fixture start() throws Exception {
            Provider provider = Provider.start();
            Pdp pdp = Pdp.start();
            int port = DemoProcess.freePort();
            String origin = "http://127.0.0.1:" + port;
            Path dir = Files.createTempDirectory("oidc-demo-flow-");
            Path key = dir.resolve("pep-key.pem");
            Files.writeString(key, pemOf(ec()));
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
            Map<String, Object> ssf = new LinkedHashMap<>();
            ssf.put("transmitter", provider.origin);
            ssf.put("pollIntervalMs", 50);
            ssf.put("addSubjects", false);
            doc.put("ssf", ssf);
            Map<String, Object> pep = new LinkedHashMap<>();
            pep.put("name", PEP);
            pep.put("mode", "local");
            pep.put("assertionKey", key.toAbsolutePath().toString());
            pep.put("pdpUrl", pdp.origin);
            pep.put("application", CLIENT);
            pep.put("pollIntervalMs", 60000);
            pep.put("heartbeatIntervalMs", 60000);
            pep.put("signals", false);
            doc.put("pep", pep);
            Path config = dir.resolve("oidc.json");
            Files.writeString(config, Jsons.write(doc));
            return new Fixture(origin, DemoProcess.start(config, port), provider, pdp);
        }

        String signIn(String user) throws Exception {
            provider.signInAs(user);
            Page login = call("GET", "/login", null);
            assertEquals(302, login.status, login.body);
            String txn = login.cookie("oidc_txn");
            assertFalse(txn.isEmpty(), "/login set the transaction cookie");
            Page back = fetch("GET", login.header("location"), null);
            assertEquals(302, back.status, back.body);
            URI callback = URI.create(back.header("location"));
            String query = callback.getRawQuery() == null ? "" : "?" + callback.getRawQuery();
            Page done = call("GET", callback.getRawPath() + query, "oidc_txn=" + txn);
            assertEquals(303, done.status, done.body);
            String session = done.cookie("oidc_session");
            assertFalse(session.isEmpty(), "the session cookie is set");
            return "oidc_session=" + session;
        }

        void waitReady() throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            String last = "";
            while (System.nanoTime() < deadline) {
                Page page = call("GET", "/live-status", null);
                last = page.body;
                Map<String, Object> body = Jsons.map(Jsons.read(page.body));
                Map<String, Object> pep = body == null ? null : Jsons.map(body.get("pep"));
                String receiver = body == null || body.get("receiver") == null ? "" : String.valueOf(body.get("receiver"));
                Object error = pep == null ? null : pep.get("lastError");
                if (error != null && !String.valueOf(error).isBlank()) {
                    throw new AssertionError("pep lastError: " + error + " calls " + pdp.rejected);
                }
                if (receiver.startsWith("not running")) throw new AssertionError(receiver);
                if (pep != null && pep.get("holdsPolicy") == Boolean.TRUE && receiver.contains("polling")) return;
                Thread.sleep(50);
            }
            throw new AssertionError("the demo never held the policy with a polling receiver: " + last + " calls " + pdp.rejected);
        }

        String waitForVerification(String cookie) throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            String last = "";
            while (System.nanoTime() < deadline) {
                Page page = call("GET", "/?tab=events", cookie);
                last = page.body;
                int rows = countOf(last, "class=\"log-item\"");
                if (rows > 1) throw new AssertionError("more than one log row: " + last);
                if (rows == 1 && last.contains(VERIFICATION)) return last;
                Thread.sleep(50);
            }
            throw new AssertionError("the verification event was not reported as a log row: " + last);
        }

        Page call(String method, String path, String cookie) throws Exception {
            return fetch(method, origin + path, cookie);
        }

        private Page fetch(String method, String url, String cookie) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30));
            if (cookie != null) builder.header("cookie", cookie);
            HttpRequest request = "POST".equals(method) ? builder.POST(HttpRequest.BodyPublishers.noBody()).build() : builder.GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Page(response.statusCode(), response.headers().map(), response.body());
        }

        @Override
        public void close() {
            server.close();
            provider.close();
            pdp.close();
        }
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
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (!entry.getKey().equalsIgnoreCase("set-cookie")) continue;
                for (String raw : entry.getValue()) {
                    String pair = raw.split(";", 2)[0];
                    int eq = pair.indexOf('=');
                    if (eq > 0 && name.equals(pair.substring(0, eq).trim())) return pair.substring(eq + 1).trim();
                }
            }
            return "";
        }
    }

    /** Stub OpenID provider and Shared Signals transmitter on one origin. */
    private static final class Provider {
        final String origin;
        private final HttpServer server;
        private final ExecutorService pool;
        private final RSAPrivateKey opKey;
        private final RSAPrivateKey setKey;
        private final Map<String, Object> opJwk;
        private final Map<String, Object> setJwk;
        private volatile String user = ALLOWED;
        private final Map<String, Map<String, String>> codes = new ConcurrentHashMap<>();
        private final Map<String, String> sets = new ConcurrentHashMap<>();
        private final List<String> order = new CopyOnWriteArrayList<>();

        private Provider(String origin, HttpServer server, ExecutorService pool, RSAPrivateKey opKey, RSAPrivateKey setKey, Map<String, Object> opJwk, Map<String, Object> setJwk) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
            this.opKey = opKey;
            this.setKey = setKey;
            this.opJwk = opJwk;
            this.setJwk = setJwk;
        }

        static Provider start() throws Exception {
            var op = rsa();
            var set = rsa();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = daemon("oidc-demo-flow-op");
            server.setExecutor(pool);
            Provider provider = new Provider("http://127.0.0.1:" + server.getAddress().getPort(), server, pool,
                    (RSAPrivateKey) op.getPrivate(), (RSAPrivateKey) set.getPrivate(), jwk((RSAPublicKey) op.getPublic(), "op"), jwk((RSAPublicKey) set.getPublic(), "k1"));
            server.createContext("/", provider::handle);
            server.start();
            return provider;
        }

        void signInAs(String user) {
            this.user = user;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String path = exchange.getRequestURI().getPath();
                String method = exchange.getRequestMethod();
                if (path.startsWith("/ssf") && !"Bearer app-token".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    json(exchange, 401, Map.of("error", "invalid_token"));
                    return;
                }
                if ("GET".equals(method) && "/.well-known/openid-configuration".equals(path)) {
                    json(exchange, 200, metadata());
                    return;
                }
                if ("GET".equals(method) && "/.well-known/ssf-configuration".equals(path)) {
                    json(exchange, 200, ssf());
                    return;
                }
                if ("GET".equals(method) && "/jwks".equals(path)) {
                    json(exchange, 200, Map.of("keys", List.of(opJwk, setJwk)));
                    return;
                }
                if ("GET".equals(method) && "/userinfo".equals(path)) {
                    String header = exchange.getRequestHeaders().getFirst("Authorization");
                    json(exchange, header != null && header.startsWith("Bearer ") ? 200 : 401, header != null && header.startsWith("Bearer ") ? userinfo() : Map.of("error", "invalid_token"));
                    return;
                }
                if ("GET".equals(method) && "/authorize".equals(path)) {
                    authorize(exchange);
                    return;
                }
                if ("POST".equals(method) && "/token".equals(path)) {
                    token(exchange, text);
                    return;
                }
                if ("/ssf/stream".equals(path) && "GET".equals(method)) {
                    json(exchange, 200, List.of());
                    return;
                }
                if ("/ssf/stream".equals(path) && "POST".equals(method)) {
                    stream(exchange, text, 201);
                    return;
                }
                if ("/ssf/stream".equals(path) && "PATCH".equals(method)) {
                    stream(exchange, text, 200);
                    return;
                }
                if ("/ssf/verify".equals(path) && "POST".equals(method)) {
                    enqueue(text);
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }
                if (path.startsWith("/ssf/poll/") && "POST".equals(method)) {
                    json(exchange, 200, poll(text));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found"));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) json(exchange, 500, Map.of("error", "server_error"));
            } finally {
                exchange.close();
            }
        }

        private void authorize(HttpExchange exchange) throws IOException {
            Map<String, String> params = form(exchange.getRequestURI().getRawQuery());
            String redirect = params.getOrDefault("redirect_uri", "");
            String code = Long.toHexString(System.nanoTime());
            Map<String, String> row = new LinkedHashMap<>();
            row.put("nonce", params.getOrDefault("nonce", ""));
            row.put("challenge", params.getOrDefault("code_challenge", ""));
            row.put("redirect", redirect);
            row.put("user", user);
            codes.put(code, row);
            String location = redirect + "?code=" + URLEncoder.encode(code, StandardCharsets.UTF_8)
                    + "&state=" + URLEncoder.encode(params.getOrDefault("state", ""), StandardCharsets.UTF_8)
                    + "&iss=" + URLEncoder.encode(origin, StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Location", location);
            exchange.sendResponseHeaders(302, -1);
        }

        private void token(HttpExchange exchange, String text) throws Exception {
            String expected = "Basic " + Base64.getEncoder().encodeToString((CLIENT + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
            if (!expected.equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                json(exchange, 401, Map.of("error", "invalid_client"));
                return;
            }
            Map<String, String> params = form(text);
            if ("client_credentials".equals(params.get("grant_type"))) {
                json(exchange, 200, Map.of("access_token", "app-token", "token_type", "Bearer", "expires_in", 3600));
                return;
            }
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
            payload.put("acr", "mfa");
            payload.put("at_hash", IdToken.hashClaim(access, "RS256"));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("access_token", access);
            out.put("token_type", "Bearer");
            out.put("expires_in", 300);
            out.put("id_token", jwt(payload, opKey, "op", "JWT"));
            return out;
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

        private Map<String, Object> ssf() {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("issuer", origin);
            doc.put("jwks_uri", origin + "/jwks");
            doc.put("configuration_endpoint", origin + "/ssf/stream");
            doc.put("verification_endpoint", origin + "/ssf/verify");
            doc.put("delivery_methods_supported", List.of("urn:ietf:rfc:8936"));
            return doc;
        }

        private Map<String, Object> userinfo() {
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("sub", "sub-" + user);
            claims.put("username", user);
            claims.put("preferred_username", user);
            claims.put("acr", "mfa");
            claims.put("email", user + "@example.com");
            return claims;
        }

        private void stream(HttpExchange exchange, String text, int status) throws IOException {
            Map<String, Object> doc = Jsons.map(Jsons.read(text));
            if (doc == null) doc = new LinkedHashMap<>();
            Object requested = doc.get("events_requested");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("stream_id", "ssf-demo");
            out.put("iss", origin);
            out.put("aud", CLIENT);
            out.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", origin + "/ssf/poll/ssf-demo"));
            out.put("events_requested", requested == null ? List.of() : requested);
            out.put("events_delivered", requested == null ? List.of() : requested);
            json(exchange, status, out);
        }

        private void enqueue(String text) throws Exception {
            Map<String, Object> doc = Jsons.map(Jsons.read(text));
            String state = doc == null || doc.get("state") == null ? "" : String.valueOf(doc.get("state"));
            byte[] raw = new byte[16];
            new java.security.SecureRandom().nextBytes(raw);
            StringBuilder jti = new StringBuilder();
            for (byte one : raw) jti.append(String.format("%02x", one));
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("iss", origin);
            payload.put("aud", CLIENT);
            payload.put("jti", jti.toString());
            payload.put("iat", System.currentTimeMillis() / 1000);
            payload.put("events", Map.of(VERIFICATION, Map.of("state", state)));
            sets.put(jti.toString(), jwt(payload, setKey, "k1", "secevent+jwt"));
            order.add(jti.toString());
        }

        private Map<String, Object> poll(String text) {
            Map<String, Object> doc = text == null || text.isBlank() ? Map.of() : Jsons.map(Jsons.read(text));
            Object ack = doc == null ? null : doc.get("ack");
            if (ack instanceof List<?> ids) for (Object id : ids) sets.remove(String.valueOf(id));
            Map<String, String> ready = new LinkedHashMap<>();
            for (String jti : order) {
                String token = sets.get(jti);
                if (token != null) ready.put(jti, token);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sets", ready);
            out.put("moreAvailable", false);
            return out;
        }

        private String jwt(Map<String, Object> payload, RSAPrivateKey key, String kid, String typ) throws Exception {
            String header = Codec.b64UrlEncode(Jsons.write(Map.of("alg", "RS256", "kid", kid, "typ", typ)).getBytes(StandardCharsets.UTF_8));
            String body = Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update((header + "." + body).getBytes(StandardCharsets.US_ASCII));
            return header + "." + body + "." + Codec.b64UrlEncode(signature.sign());
        }
    }

    /** The local PEP's PDP: a DPoP token, the orders policy, the catalogue, the PIP, and audit. */
    private static final class Pdp {
        final String origin;
        final List<String> rejected = new CopyOnWriteArrayList<>();
        private final HttpServer server;
        private final ExecutorService pool;

        private Pdp(String origin, HttpServer server, ExecutorService pool) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
        }

        static Pdp start() throws Exception {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = daemon("oidc-demo-flow-pdp");
            server.setExecutor(pool);
            Pdp pdp = new Pdp("http://127.0.0.1:" + server.getAddress().getPort(), server, pool);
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
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String method = exchange.getRequestMethod();
                String path = exchange.getRequestURI().getPath();
                if ("POST".equals(method) && "/oauth2/token".equals(path)) {
                    json(exchange, 200, Map.of("access_token", "tok-xacml:pep", "token_type", "DPoP", "expires_in", 300));
                    return;
                }
                String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                String proof = exchange.getRequestHeaders().getFirst("DPoP");
                if (authorization == null || !authorization.startsWith("DPoP ") || proof == null || proof.isEmpty()) {
                    rejected.add(method + " " + path + " " + new ArrayList<>(exchange.getRequestHeaders().keySet()));
                    json(exchange, 401, Map.of("error", "invalid_token"));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/register".equals(path)) {
                    json(exchange, 201, Map.of("registered", true, "name", PEP, "created", true));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/heartbeat".equals(path)) {
                    json(exchange, 200, Map.of("acknowledged", true, "name", PEP, "syncToken", "p1", "current", true));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/policies".equals(path)) {
                    if (noneMatch(exchange, "p1")) {
                        exchange.getResponseHeaders().set("ETag", "\"p1\"");
                        exchange.sendResponseHeaders(304, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("ETag", "\"p1\"");
                    json(exchange, 200, Map.of("syncToken", "p1", "root", "orders", "policies", List.of(ordersPolicy()), "withheld", List.of(), "note", ""));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/authzen-catalogue".equals(path)) {
                    if (noneMatch(exchange, "c1")) {
                        exchange.getResponseHeaders().set("ETag", "\"c1\"");
                        exchange.sendResponseHeaders(304, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("ETag", "\"c1\"");
                    json(exchange, 200, catalogue());
                    return;
                }
                if ("POST".equals(method) && "/xacml/pip".equals(path)) {
                    String value = text.contains(">" + ALLOWED + "<") ? "abc123" : "not-abc123";
                    byte[] body = pipAttr1(value).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/xml");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                    return;
                }
                if ("POST".equals(method) && "/admin-api/pep-audit".equals(path)) {
                    json(exchange, 200, Map.of("acknowledged", 1, "recorded", 1, "duplicates", 0, "ignored", 0, "recording", true));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found", "path", path));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) json(exchange, 500, Map.of("error", "server_error"));
            } finally {
                exchange.close();
            }
        }
    }

    private static boolean noneMatch(HttpExchange exchange, String tag) {
        String match = exchange.getRequestHeaders().getFirst("If-None-Match");
        return match != null && match.contains(tag);
    }

    private static Map<String, Object> catalogue() {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("enabled", true);
        settings.put("resolveSubjectTypes", List.of("user"));
        settings.put("batchEnabled", true);
        settings.put("maxEvaluations", 100);
        settings.put("maxBodyBytes", 65536);
        settings.put("returnReasons", false);
        settings.put("obligationsProfile", false);
        settings.put("tokenExchange", false);
        settings.put("tokenExchangeDetailTypes", List.of());
        settings.put("tokenExchangeTokenTypes", List.of());
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("syncToken", "c1");
        doc.put("realm", "demo");
        doc.put("rows", List.of(Map.of("object", "subject", "property", "acr", "attributeId", "urn:example:acr")));
        doc.put("leftOut", 0);
        doc.put("settings", settings);
        doc.put("note", "");
        return doc;
    }

    private static Map<String, Object> ordersPolicy() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("name", "orders");
        row.put("policyId", "urn:example:pepdemo-orders");
        row.put("kind", "Policy");
        row.put("version", "1.0");
        row.put("combiningAlgId", "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable");
        row.put("isRoot", true);
        row.put("description", "");
        row.put("document", ordersDocument());
        return row;
    }

    private static String ordersDocument() {
        String ns = "xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"";
        String xs = "http://www.w3.org/2001/XMLSchema#string";
        String action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
        String resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
        String subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
        String match = "urn:oasis:names:tc:xacml:1.0:function:string-equal";
        String readOrder = "<Rule RuleId=\"readOrder\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
                + equals(match, xs, action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
                + equals(match, xs, resource, "urn:sts:xacml:authzen:resource-type", "order")
                + "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-bag-size\"><AttributeDesignator Category=\""
                + subject + "\" AttributeId=\"urn:example:acr\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Apply><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue></Apply></Condition></Rule>";
        String readAttr = "<Rule RuleId=\"readAttributeProtected\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
                + equals(match, xs, action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
                + equals(match, xs, resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected")
                + "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\""
                + xs + "\">abc123</AttributeValue><AttributeDesignator Category=\"" + subject + "\" AttributeId=\"urn:sts:xacml:attribute:attr1\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Apply></Condition></Rule>";
        return "<Policy " + ns + " PolicyId=\"urn:example:pepdemo-orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\"><Target/>"
                + readOrder + readAttr + "<Rule RuleId=\"otherwise\" Effect=\"Deny\"/></Policy>";
    }

    private static String equals(String match, String xs, String category, String id, String value) {
        return "<Match MatchId=\"" + match + "\"><AttributeValue DataType=\"" + xs + "\">" + value + "</AttributeValue><AttributeDesignator Category=\""
                + category + "\" AttributeId=\"" + id + "\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Match>";
    }

    private static String pipAttr1(String value) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">"
                + value + "</AttributeValue></Attribute></Attributes></PIPResponse>";
    }

    private static void json(HttpExchange exchange, int status, Object body) throws IOException {
        byte[] bytes = Jsons.write(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private static Map<String, String> form(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return out;
        for (String part : text.split("&")) {
            int at = part.indexOf('=');
            out.put(URLDecoder.decode(at < 0 ? part : part.substring(0, at), StandardCharsets.UTF_8), URLDecoder.decode(at < 0 ? "" : part.substring(at + 1), StandardCharsets.UTF_8));
        }
        return out;
    }

    private static java.security.KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static Map<String, Object> jwk(RSAPublicKey publicKey, String kid) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("n", b64(publicKey.getModulus()));
        jwk.put("e", b64(publicKey.getPublicExponent()));
        jwk.put("kid", kid);
        jwk.put("alg", "RS256");
        jwk.put("use", "sig");
        return jwk;
    }

    private static String b64(BigInteger number) {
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

    private static ExecutorService daemon(String name) {
        return Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, name);
            thread.setDaemon(true);
            return thread;
        });
    }
}
