// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.demo;

import com.iyasec.oidc.Codec;
import com.iyasec.oidc.IdToken;
import com.iyasec.oidc.Jsons;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The demo served in-process to several browsers at once, each with its own
 * cookies, against a stub provider that signs each browser in as its own
 * person (named by a cookie the browser sends to the provider).
 */
class ConcurrencyDemoTest {
    private static final String CLIENT = "oidc-caep-risc-java-demo";
    private static final String SECRET = "demo-secret";
    private static final int USERS = 8;

    @Test
    void concurrencySeveralBrowsersEachSeeOnlyTheirOwnSession() throws Exception {
        ExecutorService pool = Executors.newCachedThreadPool();
        Provider provider = Provider.start();
        DemoProcess demo = null;
        try {
            int port = DemoProcess.freePort();
            String origin = "http://127.0.0.1:" + port;
            demo = DemoProcess.start(config(provider, origin), port);
            Browser[] browsers = new Browser[USERS];
            for (int i = 0; i < USERS; i++) browsers[i] = new Browser(origin, provider, "person-" + i);

            // Finding 12: eight first requests at once build one relying party.
            provider.discoveryDelayMs = 150;
            List<Callable<Integer>> first = new ArrayList<>();
            for (Browser browser : browsers) first.add(() -> browser.get("/login").status);
            for (int status : together(pool, first)) assertEquals(302, status);
            assertEquals(1, provider.discoveries.get(), "the demo built one relying party for eight first requests");
            provider.discoveryDelayMs = 0;

            // Eight people sign in at once; each sees only themselves.
            List<Callable<String>> signIns = new ArrayList<>();
            for (Browser browser : browsers) signIns.add(browser::signIn);
            together(pool, signIns);
            List<Callable<String>> homes = new ArrayList<>();
            for (Browser browser : browsers) {
                homes.add(() -> {
                    Page home = browser.get("/");
                    Page status = browser.get("/live-status");
                    Map<String, Object> live = Jsons.map(Jsons.read(status.body));
                    String tabs = home.body.contains("role=\"tablist\"")
                            && home.body.contains(">Identity</a>")
                            && home.body.contains("CAEP &amp; RISC events")
                            && home.body.contains(">Policy enforcement</a>") ? "" : " missing-tabs";
                    return home.heading() + tabs + "|" + live.get("subject");
                });
            }
            List<String> seen = together(pool, homes);
            for (int i = 0; i < USERS; i++) {
                assertEquals("Signed in as person-" + i + "|person-" + i, seen.get(i), "browser " + i + " sees another person's session");
            }

            // One signs out; the others stay signed in.
            assertEquals(303, browsers[0].post("/logout").status);
            browsers[0].session = "";
            assertFalse(browsers[0].get("/").heading().startsWith("Signed in"));
            List<Callable<String>> after = new ArrayList<>();
            for (int i = 1; i < USERS; i++) {
                Browser browser = browsers[i];
                after.add(() -> browser.get("/").heading());
            }
            List<String> still = together(pool, after);
            for (int i = 1; i < USERS; i++) assertEquals("Signed in as person-" + i, still.get(i - 1));

            // The requests are served in parallel, not one at a time: seven
            // sign-ins whose token request each waits 300 ms.
            provider.tokenDelayMs = 300;
            List<Callable<String>> slow = new ArrayList<>();
            for (int i = 1; i < USERS; i++) slow.add(browsers[i]::signIn);
            long started = System.nanoTime();
            together(pool, slow);
            long ms = (System.nanoTime() - started) / 1_000_000;
            assertTrue(ms < 300L * (USERS - 1) / 2, "seven sign-ins that each wait 300 ms took " + ms + " ms");
            for (int i = 1; i < USERS; i++) assertEquals("Signed in as person-" + i, browsers[i].get("/").heading());
        } finally {
            if (demo != null) demo.close();
            provider.close();
            pool.shutdownNow();
        }
    }

    /**
     * Two sign-ins that finish at once in one brand-new browser (the
     * provider's page answered twice for one /login, so two codes carry the
     * same state): the browser ends with ONE session. The second callback is
     * refused before its code is exchanged, so it leaves no session behind.
     * And a sign-in in a browser that already has a session ends the old one.
     */
    @Test
    void concurrencyTwoSignInsFinishingAtOnceInOneBrowserLeaveOneSession() throws Exception {
        ExecutorService pool = Executors.newCachedThreadPool();
        Provider provider = Provider.start();
        DemoProcess demo = null;
        try {
            int port = DemoProcess.freePort();
            String origin = "http://127.0.0.1:" + port;
            demo = DemoProcess.start(config(provider, origin), port);
            for (int round = 0; round < 5; round++) {
                Browser browser = new Browser(origin, provider, "twice-" + round);
                Page login = browser.get("/login");
                assertEquals(302, login.status, login.body);
                String txn = login.cookie("oidc_caep_risc_java_txn");
                String first = browser.authorize(login.header("location"));
                String second = browser.authorize(login.header("location"));
                int tokensBefore = provider.tokenRequests.get();
                List<Callable<Page>> callbacks = new ArrayList<>();
                for (String callback : List.of(first, second)) callbacks.add(() -> browser.callback(callback, txn));
                List<Page> done = together(pool, callbacks);
                List<String> sessions = new ArrayList<>();
                int refused = 0;
                for (Page page : done) {
                    if (page.status == 303 && !page.cookie("oidc_caep_risc_java_sid").isEmpty()) sessions.add(page.cookie("oidc_caep_risc_java_sid"));
                    else if (page.status == 400) refused++;
                }
                assertEquals(1, sessions.size(), "round " + round + ": one browser, one session (" + done.get(0).status + ", " + done.get(1).status + ")");
                assertEquals(1, refused, "round " + round + ": the second callback is refused");
                assertEquals(1, provider.tokenRequests.get() - tokensBefore, "round " + round + ": only one code was exchanged");
                browser.session = sessions.get(0);
                assertEquals("Signed in as twice-" + round, browser.get("/").heading());

                // Signing in again in the same browser replaces the session.
                String old = browser.session;
                browser.signIn();
                assertTrue(!old.equals(browser.session), "a new session");
                assertEquals("Signed in as twice-" + round, browser.get("/").heading());
                String kept = browser.session;
                browser.session = old;
                assertFalse(browser.get("/").heading().startsWith("Signed in"), "round " + round + ": the replaced session was ended");
                browser.session = kept;
            }
        } finally {
            if (demo != null) demo.close();
            provider.close();
            pool.shutdownNow();
        }
    }

    static Path config(Provider provider, String origin) throws Exception {
        Path dir = Files.createTempDirectory("oidc-demo-concurrency-");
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
        Files.writeString(config, Jsons.write(doc));
        return config;
    }

    static <T> List<T> together(ExecutorService pool, List<Callable<T>> tasks) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(tasks.size());
        List<Future<T>> futures = new ArrayList<>();
        for (Callable<T> task : tasks) {
            futures.add(pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return task.call();
            }));
        }
        List<T> out = new ArrayList<>();
        for (Future<T> future : futures) out.add(future.get(60, TimeUnit.SECONDS));
        return out;
    }

    /** One browser: its own cookie for the demo, and its own person at the provider. */
    private static final class Browser {
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();
        private final String origin;
        private final Provider provider;
        private final String person;
        volatile String session = "";

        Browser(String origin, Provider provider, String person) {
            this.origin = origin;
            this.provider = provider;
            this.person = person;
        }

        String signIn() throws Exception {
            Page login = get("/login");
            assertEquals(302, login.status, login.body);
            String txn = login.cookie("oidc_caep_risc_java_txn");
            Page done = callback(authorize(login.header("location")), txn);
            assertEquals(303, done.status, done.body);
            session = done.cookie("oidc_caep_risc_java_sid");
            assertFalse(session.isEmpty());
            return session;
        }

        /** The provider's page: where it sends the browser back to. */
        String authorize(String url) throws Exception {
            Page back = fetch("GET", url, "who=" + person);
            assertEquals(302, back.status, back.body);
            return back.header("location");
        }

        /** The callback, with the cookies a browser sends there: the transaction and any session. */
        Page callback(String location, String txn) throws Exception {
            URI callback = URI.create(location);
            String cookies = "oidc_caep_risc_java_txn=" + txn + (session.isEmpty() ? "" : "; oidc_caep_risc_java_sid=" + session);
            return fetch("GET", origin + callback.getRawPath() + "?" + callback.getRawQuery(), cookies);
        }

        Page get(String path) throws Exception {
            return fetch("GET", origin + path, session.isEmpty() ? null : "oidc_caep_risc_java_sid=" + session);
        }

        Page post(String path) throws Exception {
            return fetch("POST", origin + path, session.isEmpty() ? null : "oidc_caep_risc_java_sid=" + session);
        }

        private Page fetch(String method, String url, String cookie) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30));
            if (cookie != null) builder.header("cookie", cookie);
            HttpRequest request = "POST".equals(method) ? builder.POST(HttpRequest.BodyPublishers.noBody()).build() : builder.GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Page(response.statusCode(), response.headers().map(), response.body());
        }
    }

    private record Page(int status, Map<String, List<String>> headers, String body) {
        String header(String name) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(name) && !entry.getValue().isEmpty()) return entry.getValue().get(0);
            }
            return "";
        }

        String cookie(String name) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (!entry.getKey().equalsIgnoreCase("set-cookie")) continue;
                for (String value : entry.getValue()) {
                    String first = value.split(";", 2)[0].trim();
                    if (first.startsWith(name + "=")) return first.substring(name.length() + 1);
                }
            }
            return "";
        }

        String heading() {
            int start = body.indexOf("<h1>");
            int end = start < 0 ? -1 : body.indexOf("</h1>", start);
            return start < 0 || end < 0 ? "" : body.substring(start + 4, end);
        }
    }

    /** A provider that signs each browser in as the person its {@code who} cookie names. */
    private static final class Provider {
        final String origin;
        final AtomicInteger discoveries = new AtomicInteger();
        final AtomicInteger tokenRequests = new AtomicInteger();
        volatile long discoveryDelayMs;
        volatile long tokenDelayMs;
        private final HttpServer server;
        private final ExecutorService pool;
        private final KeyPair keys;
        private final Map<String, Object> jwk;
        private final AtomicLong serial = new AtomicLong();
        private final Map<String, Map<String, String>> codes = new ConcurrentHashMap<>();
        private final Map<String, String> people = new ConcurrentHashMap<>();

        private Provider(HttpServer server, ExecutorService pool, KeyPair keys) {
            this.server = server;
            this.pool = pool;
            this.keys = keys;
            this.origin = "http://127.0.0.1:" + server.getAddress().getPort();
            RSAPublicKey key = (RSAPublicKey) keys.getPublic();
            Map<String, Object> jwk = new LinkedHashMap<>();
            jwk.put("kty", "RSA");
            jwk.put("n", b64(key.getModulus()));
            jwk.put("e", b64(key.getPublicExponent()));
            jwk.put("kid", "op");
            jwk.put("alg", "RS256");
            jwk.put("use", "sig");
            this.jwk = jwk;
        }

        static Provider start() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable, "concurrency-op");
                thread.setDaemon(true);
                return thread;
            });
            server.setExecutor(pool);
            Provider provider = new Provider(server, pool, generator.generateKeyPair());
            server.createContext("/", provider::handle);
            server.start();
            return provider;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) {
            try {
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String path = exchange.getRequestURI().getPath();
                if ("/.well-known/openid-configuration".equals(path)) {
                    discoveries.incrementAndGet();
                    if (discoveryDelayMs > 0) Thread.sleep(discoveryDelayMs);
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
                    json(exchange, 200, doc);
                    return;
                }
                if ("/jwks".equals(path)) {
                    json(exchange, 200, Map.of("keys", List.of(jwk)));
                    return;
                }
                if ("/userinfo".equals(path)) {
                    String header = exchange.getRequestHeaders().getFirst("authorization");
                    String token = header == null || !header.startsWith("Bearer ") ? "" : header.substring(7).trim();
                    String person = people.get(token);
                    if (person == null) {
                        json(exchange, 401, Map.of("error", "invalid_token"));
                        return;
                    }
                    json(exchange, 200, Map.of("sub", "sub-" + person, "username", person, "preferred_username", person));
                    return;
                }
                if ("/authorize".equals(path)) {
                    Map<String, String> params = form(exchange.getRequestURI().getRawQuery());
                    String cookie = exchange.getRequestHeaders().getFirst("cookie");
                    String person = cookie != null && cookie.startsWith("who=") ? cookie.substring(4) : "nobody";
                    String code = "code-" + serial.incrementAndGet();
                    Map<String, String> row = new LinkedHashMap<>();
                    row.put("nonce", params.getOrDefault("nonce", ""));
                    row.put("challenge", params.getOrDefault("code_challenge", ""));
                    row.put("redirect", params.getOrDefault("redirect_uri", ""));
                    row.put("person", person);
                    codes.put(code, row);
                    String location = params.getOrDefault("redirect_uri", "") + "?code=" + URLEncoder.encode(code, StandardCharsets.UTF_8)
                            + "&state=" + URLEncoder.encode(params.getOrDefault("state", ""), StandardCharsets.UTF_8)
                            + "&iss=" + URLEncoder.encode(origin, StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("location", location);
                    exchange.sendResponseHeaders(302, -1);
                    exchange.close();
                    return;
                }
                if ("/token".equals(path) && "POST".equals(exchange.getRequestMethod())) {
                    tokenRequests.incrementAndGet();
                    if (tokenDelayMs > 0) Thread.sleep(tokenDelayMs);
                    String expected = "Basic " + Base64.getEncoder().encodeToString((CLIENT + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
                    if (!expected.equals(exchange.getRequestHeaders().getFirst("authorization"))) {
                        json(exchange, 401, Map.of("error", "invalid_client"));
                        return;
                    }
                    Map<String, String> params = form(text);
                    Map<String, String> row = codes.remove(params.getOrDefault("code", ""));
                    String verifier = params.getOrDefault("code_verifier", "");
                    String got = Codec.b64UrlEncode(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.UTF_8)));
                    if (row == null || !row.get("redirect").equals(params.get("redirect_uri")) || !got.equals(row.get("challenge"))) {
                        json(exchange, 400, Map.of("error", "invalid_grant"));
                        return;
                    }
                    String person = row.get("person");
                    String access = "at-" + serial.incrementAndGet();
                    people.put(access, person);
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
                    payload.put("at_hash", IdToken.hashClaim(access, "RS256"));
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("access_token", access);
                    out.put("token_type", "Bearer");
                    out.put("expires_in", 300);
                    out.put("id_token", jwt(payload));
                    json(exchange, 200, out);
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found"));
            } catch (Exception err) {
                try {
                    json(exchange, 500, Map.of("error", String.valueOf(err)));
                } catch (Exception ignored) {
                    // The client sees a closed connection.
                }
            }
        }

        private String jwt(Map<String, Object> payload) throws Exception {
            String header = Codec.b64UrlEncode(Jsons.write(Map.of("alg", "RS256", "kid", "op", "typ", "JWT")).getBytes(StandardCharsets.UTF_8));
            String body = Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(keys.getPrivate());
            signature.update((header + "." + body).getBytes(StandardCharsets.US_ASCII));
            return header + "." + body + "." + Codec.b64UrlEncode(signature.sign());
        }

        private static void json(HttpExchange exchange, int status, Object body) throws Exception {
            byte[] bytes = Jsons.write(body).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("content-type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        }

        private static Map<String, String> form(String raw) {
            Map<String, String> out = new LinkedHashMap<>();
            if (raw == null || raw.isEmpty()) return out;
            for (String part : raw.split("&")) {
                int at = part.indexOf('=');
                out.put(URLDecoder.decode(at < 0 ? part : part.substring(0, at), StandardCharsets.UTF_8),
                        URLDecoder.decode(at < 0 ? "" : part.substring(at + 1), StandardCharsets.UTF_8));
            }
            return out;
        }

        private static String b64(BigInteger number) {
            byte[] raw = number.toByteArray();
            if (raw.length > 1 && raw[0] == 0) raw = java.util.Arrays.copyOfRange(raw, 1, raw.length);
            return Codec.b64UrlEncode(raw);
        }
    }
}
