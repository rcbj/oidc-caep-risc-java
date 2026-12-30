// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.SecEvent;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Every document is parsed at most Jsons.MAX_DEPTH deep, and a deeper one is
 * refused with an exception, on a thread with a small stack.
 */
class JsonDepthTest {
    private static final int SMALL_STACK = 256 * 1024;

    /** A JSON object nested {@code depth} deep in all, opened and closed. */
    static String nested(int depth) {
        return "{\"typ\":\"JWT\",\"alg\":\"RS256\",\"a\":" + "[".repeat(depth - 1) + "]".repeat(depth - 1) + "}";
    }

    /** The same, never closed. */
    static String open(int depth) {
        return "{\"typ\":\"JWT\",\"alg\":\"RS256\",\"a\":" + "[".repeat(depth - 1);
    }

    static String b64(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    /** Runs the call on a thread with a small stack; returns what it threw, or null. */
    static Throwable onSmallStack(Runnable call) throws InterruptedException {
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        Thread thread = new Thread(null, () -> {
            try {
                call.run();
            } catch (Throwable err) {
                thrown.set(err);
            }
        }, "json-depth", SMALL_STACK);
        thread.start();
        thread.join(60_000);
        return thrown.get();
    }

    static void refused(String what, Runnable call, Class<? extends Throwable> kind) throws InterruptedException {
        Throwable err = onSmallStack(call);
        assertNotNull(err, what + " was accepted");
        if (err instanceof StackOverflowError) fail(what + " overflowed the stack");
        assertTrue(kind.isInstance(err), what + ": " + err);
    }

    static boolean saysTooDeep(Throwable err) {
        for (Throwable at = err; at != null; at = at.getCause()) {
            if (String.valueOf(at.getMessage()).contains("nesting depth")) return true;
        }
        return false;
    }

    @Test
    void aDocumentIsReadToTheMaximumDepthAndNoDeeper() throws InterruptedException {
        assertEquals(64, Jsons.MAX_DEPTH);
        assertEquals(null, onSmallStack(() -> Jsons.read(nested(Jsons.MAX_DEPTH))));
        for (Supplier<String> text : List.<Supplier<String>>of(() -> nested(Jsons.MAX_DEPTH + 1), () -> open(50_000), () -> nested(50_000))) {
            Throwable err = onSmallStack(() -> Jsons.read(text.get()));
            assertTrue(err instanceof IllegalArgumentException, String.valueOf(err));
            assertTrue(saysTooDeep(err), String.valueOf(err));
        }
    }

    @Test
    void anIdTokenNestedTooDeepIsRefused() throws InterruptedException {
        Map<String, Object> checks = new LinkedHashMap<>();
        checks.put("algorithms", List.of("RS256"));
        checks.put("issuer", "https://idp.example");
        checks.put("clientId", "app");
        checks.put("jwks", List.of());
        String header = "{\"typ\":\"JWT\",\"alg\":\"RS256\"}";
        String payload = "{\"iss\":\"https://idp.example\",\"aud\":\"app\",\"sub\":\"s\"}";
        for (String deep : List.of(open(50_000), nested(50_000), nested(Jsons.MAX_DEPTH + 1))) {
            refused("an ID token header", () -> IdToken.validate(b64(deep) + "." + b64(payload) + ".AAAA", checks), OidcError.class);
            refused("an ID token payload", () -> IdToken.validate(b64(header) + "." + b64(deep) + ".AAAA", checks), OidcError.class);
            Throwable err = onSmallStack(() -> IdToken.validate(b64(deep) + "." + b64(payload) + ".AAAA", checks));
            assertTrue(saysTooDeep(err), String.valueOf(err));
        }
    }

    @Test
    void aSetNestedTooDeepIsRefused() throws InterruptedException {
        String header = "{\"typ\":\"secevent+jwt\",\"alg\":\"RS256\",\"kid\":\"k\"}";
        String payload = "{\"iss\":\"https://idp.example\",\"jti\":\"j\",\"events\":{}}";
        for (String deep : List.of(open(50_000), nested(50_000), nested(Jsons.MAX_DEPTH + 1))) {
            refused("a SET header", () -> SecEvent.verifyCompactJws(b64(deep) + "." + b64(payload) + ".AAAA", List.of()), OidcError.class);
            refused("a SET payload", () -> SecEvent.verifyCompactJws(b64(header) + "." + b64(deep) + ".AAAA", List.of()), OidcError.class);
        }
    }

    @Test
    void aProviderAnswerNestedTooDeepIsRefused() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String[] body = new String[1];
        server.createContext("/", exchange -> {
            byte[] bytes = body[0].getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("content-type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/.well-known/openid-configuration";
            for (String deep : List.of(open(50_000), nested(50_000), nested(Jsons.MAX_DEPTH + 1))) {
                body[0] = deep;
                Throwable err = onSmallStack(() -> Discovery.discoverProvider(url, Map.of()));
                assertTrue(err instanceof OidcError, String.valueOf(err));
                assertEquals("discovery", ((OidcError) err).code);
                assertTrue(saysTooDeep(err), String.valueOf(err));
                // The Shared Signals transmitter's configuration, read the same way.
                String base = "http://127.0.0.1:" + server.getAddress().getPort();
                Throwable refused = onSmallStack(() -> com.iyasec.oidc.ssf.SignalsReceiver.builder(base, (ids, event) -> {})
                        .log(SignalsReceiverTest.quiet()).build().start());
                assertTrue(refused instanceof OidcError, String.valueOf(refused));
                assertEquals("ssf", ((OidcError) refused).code);
            }
        } finally {
            server.stop(0);
        }
    }
}
