// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.Events;
import com.iyasec.oidc.ssf.SecEvent;
import com.iyasec.oidc.ssf.SignalsReceiver;
import com.iyasec.pep.EventStream;
import com.iyasec.pep.Pep;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Shared Signals receiver against a stub transmitter. */
class SignalsReceiverTest {
    static KeyPair signing;
    static KeyPair other;
    static Map<String, Object> jwk;
    static HttpServer server;
    static Transmitter stub;

    @BeforeAll
    static void up() throws Exception {
        signing = rsa();
        other = rsa();
        jwk = jwk((RSAPublicKey) signing.getPublic(), "k1");
        stub = new Transmitter();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", SignalsReceiverTest::handle);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        stub.base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterAll
    static void down() {
        if (server != null) server.stop(0);
    }

    @Test
    void verifiesASetAgainstTheJwks() throws Exception {
        Map<String, Object> verified = SecEvent.verifyCompactJws(jws(Map.of("a", 1), signing, null), List.of(jwk));
        assertEquals(1, ((Number) Jsons.map(verified.get("payload")).get("a")).intValue());
        OidcError mismatch = assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(jws(Map.of("a", 1), other, null), List.of(jwk)));
        assertTrue(mismatch.getMessage().contains("does not verify"));
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "RS256");
        header.put("kid", "nope");
        OidcError kid = assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(jws(Map.of("a", 1), signing, header), List.of(jwk)));
        assertTrue(kid.getMessage().contains("kid nope"));
        OidcError none = assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(jws(Map.of("a", 1), signing, Map.of("alg", "none")), List.of(jwk)));
        assertTrue(none.getMessage().contains("does not verify"));
    }

    @Test
    void readsSubjectForms() {
        assertEquals("https://schemas.openid.net/secevent/caep/event-type/session-revoked", Events.EVENT.get("sessionRevoked"));
        assertEquals("https://schemas.openid.net/secevent/risc/event-type/credential-compromise", Events.EVENT.get("credentialCompromise"));
        Map<String, Object> complex = new LinkedHashMap<>();
        complex.put("format", "complex");
        complex.put("user", Map.of("format", "iss_sub", "iss", "https://i", "sub", "urn:uuid:a"));
        complex.put("session", Map.of("format", "opaque", "id", "S1"));
        assertEquals(Map.of("person", "urn:uuid:a", "idpSession", "S1"), Events.subjectOf(complex, "https://i"));
        assertEquals(Map.of(), Events.subjectOf(Map.of("format", "iss_sub", "iss", "https://other", "sub", "urn:uuid:a"), "https://i"));
        assertEquals(Map.of("email", "A@x.com"), Events.subjectOf(Map.of("format", "email", "email", "A@x.com"), "https://i"));
    }

    @Test
    void pollsAndEndsOnlyTheNamedSession() throws Exception {
        List<List<String>> ended = new ArrayList<>();
        List<Map<String, Object>> seen = new ArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> ended.add(new ArrayList<>(ids)))
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .pollIntervalMs(60_000)
                .log(new SignalsReceiver.Log() {
                    public void info(String message) {}
                    public void warn(String message) {}
                    public void error(String message) {}
                })
                .build();
        receiver.on("*", seen::add);
        receiver.start();
        receiver.stop();
        assertEquals(1, stub.created);
        assertEquals("Bearer app-token", stub.authorization);
        assertEquals("s1", receiver.stream().get("stream_id"));
        receiver.track(session("L-a1", "alice", "IDP-A1"));
        receiver.track(session("L-a2", "alice", "IDP-A2"));
        receiver.track(session("L-b1", "bob", "IDP-B1"));
        String revoked = deliver(Events.EVENT.get("sessionRevoked"), complex("alice", "IDP-A1"), null, signing, null, null);
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("credential_type", "password");
        deliver(Events.EVENT.get("credentialChange"), Map.of("format", "iss_sub", "iss", stub.base, "sub", "urn:uuid:bob"), extra, signing, null, null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-a1")), ended);
        assertEquals(2, seen.size());
        assertEquals(Boolean.TRUE, seen.get(0).get("ended"));
        assertEquals(Events.EVENT.get("credentialChange"), seen.get(1).get("type"));
        assertEquals(Boolean.FALSE, seen.get(1).get("ended"));
        receiver.pollOnce();
        List<String> acked = new ArrayList<>(stub.acked);
        List<String> expected = new ArrayList<>();
        expected.add(revoked);
        for (String item : acked) if (!item.equals(revoked)) expected.add(item);
        assertEquals(expected, acked);
        String bad = deliver(Events.EVENT.get("accountDisabled"), Map.of("format", "email", "email", "alice@example.com"), null, other, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        @SuppressWarnings("unchecked")
        Map<String, Object> problem = (Map<String, Object>) stub.errs.get(bad);
        assertEquals("invalid_key", problem.get("err"));
        receiver.verify("abc");
        receiver.stop();
    }

    @Test
    void sendsEveryTransmitterCallThroughTheTransport() throws Exception {
        List<String> sent = new CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .transport((method, url, headers, body) -> {
                    sent.add(method + " " + url.substring(stub.base.length()));
                    Map<String, String> withToken = new LinkedHashMap<>(headers);
                    withToken.put("authorization", "Bearer app-token");
                    return Http.send(url, method, withToken, body, Map.of(), "ssf");
                })
                .pollIntervalMs(60_000)
                .log(new SignalsReceiver.Log() {
                    public void info(String message) {}
                    public void warn(String message) {}
                    public void error(String message) {}
                })
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.verify("t");
        assertTrue(sent.contains("GET /.well-known/ssf-configuration"), String.valueOf(sent));
        assertTrue(sent.contains("GET /jwks"), String.valueOf(sent));
        assertTrue(sent.contains("GET /ssf/stream"), String.valueOf(sent));
        assertTrue(sent.stream().anyMatch(line -> line.startsWith("POST /ssf/poll/")), String.valueOf(sent));
        assertTrue(sent.contains("POST /ssf/verify"), String.valueOf(sent));
    }

    @Test
    void addSubjectFollowsAPersonAndRemoveSubjectWaitsForTheLastSignIn() throws Exception {
        int before = stub.subjectCalls.size();
        List<String> errors = new ArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .pollIntervalMs(60_000)
                .onError(errors::add)
                .log(quiet())
                .build();
        assertFalse(receiver.eventsRequested().contains(Pep.POLICIES_CHANGED_EVENT));
        receiver.track(session("L-a1", "carol", "S1"));
        receiver.track(session("L-a2", "carol", "S2"));
        receiver.start();
        long adds = stub.subjectCalls.stream().skip(before).filter(call -> "/ssf/subjects:add".equals(call.get("path"))).count();
        assertEquals(1, adds);
        receiver.untrack("L-a1");
        long removes = stub.subjectCalls.stream().skip(before).filter(call -> "/ssf/subjects:remove".equals(call.get("path"))).count();
        assertEquals(0, removes);
        receiver.untrack("L-a2");
        removes = stub.subjectCalls.stream().skip(before).filter(call -> "/ssf/subjects:remove".equals(call.get("path"))).count();
        assertEquals(1, removes);
        assertTrue(errors.isEmpty());
        receiver.stop();
    }

    @Test
    void aRefusedSubjectCallDoesNotFailSignIn() {
        int saved = stub.subjectStatus;
        stub.subjectStatus = 403;
        List<String> errors = new ArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .pollIntervalMs(60_000)
                .onError(errors::add)
                .log(quiet())
                .build();
        try {
            receiver.start();
            receiver.track(session("L-no", "dana", "S9"));
            assertFalse(errors.isEmpty());
        } finally {
            stub.subjectStatus = saved;
            receiver.stop();
        }
    }

    @Test
    void aReusedStreamGainsTheMissingEvent() {
        Map<String, Object> delivery = new LinkedHashMap<>();
        delivery.put("method", "urn:ietf:rfc:8936");
        delivery.put("endpoint_url", stub.base + "/ssf/poll/old");
        Map<String, Object> stream = new LinkedHashMap<>();
        stream.put("stream_id", "old");
        stream.put("iss", stub.base);
        stream.put("aud", "my-app");
        stream.put("delivery", delivery);
        stream.put("events_requested", List.of("urn:example:one"));
        stream.put("events_delivered", List.of("urn:example:one"));
        stub.streams.add(0, stream);
        int patches = stub.patches.size();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .eventsRequested(List.of("urn:example:one", "urn:example:two"))
                .pollIntervalMs(60_000)
                .log(quiet())
                .build();
        try {
            receiver.start();
            assertTrue(stub.patches.size() > patches);
            assertTrue(String.valueOf(stub.streams.get(0).get("events_requested")).contains("urn:example:two"));
        } finally {
            receiver.stop();
            stub.streams.removeIf(item -> "old".equals(item.get("stream_id")));
        }
    }

    /** A transport to the stub that adds the app token and lets a test fail or hold the poll. */
    static final class FaultyPolls implements SignalsReceiver.Transport {
        final AtomicInteger polls = new AtomicInteger();
        final AtomicInteger answered = new AtomicInteger();
        volatile Throwable fail;
        volatile CountDownLatch hold;
        final CountDownLatch entered = new CountDownLatch(1);

        @Override
        public Http.Result send(String method, String url, Map<String, String> headers, byte[] body) {
            boolean poll = url.contains("/ssf/poll/");
            if (poll) {
                polls.incrementAndGet();
                CountDownLatch latch = hold;
                if (latch != null) {
                    entered.countDown();
                    try {
                        latch.await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException err) {
                        Thread.currentThread().interrupt();
                    }
                }
                Throwable failure = fail;
                if (failure != null) throw SignalsReceiverTest.<RuntimeException>sneaky(failure);
            }
            Map<String, String> withToken = new LinkedHashMap<>(headers);
            withToken.put("authorization", "Bearer app-token");
            Http.Result result = Http.send(url, method, withToken, body, Map.of(), "ssf");
            if (poll) answered.incrementAndGet();
            return result;
        }
    }

    @SuppressWarnings("unchecked")
    static <T extends Throwable> T sneaky(Throwable err) throws T {
        throw (T) err;
    }

    /** Waits until the thread is parked, which in pollOnce() is only the join on the in-flight poll. */
    private static void waitParked(Thread thread) throws InterruptedException {
        waitFor(() -> thread.getState() == Thread.State.WAITING, "a caller parked on the poll");
    }

    private static void waitFor(BooleanSupplier condition, String what) throws InterruptedException {
        long end = System.currentTimeMillis() + 15_000;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > end) throw new AssertionError("timed out waiting for " + what);
            Thread.sleep(20);
        }
    }

    /** Takes what a test delivered out of the shared stub, so no other test sees it. */
    private static void forget(List<String> jtis) {
        synchronized (stub.queue) {
            jtis.forEach(stub.queue::remove);
        }
        stub.acked.removeAll(jtis);
        jtis.forEach(stub.errs::remove);
    }

    /** A relying party whose PEP takes the receiver's event-stream state; its PDP is unreachable. */
    private static RelyingParty withPep() throws Exception {
        Path file = Files.createTempFile("oidc-ssf-pep-", ".pem");
        file.toFile().deleteOnExit();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        Files.writeString(file, "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(generator.generateKeyPair().getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
        Map<String, Object> pep = new LinkedHashMap<>();
        pep.put("name", "pep-ssf");
        pep.put("mode", "central");
        pep.put("permitCacheMs", 1000);
        pep.put("assertionKey", file.toString());
        pep.put("pdpUrl", "http://127.0.0.1:9");
        pep.put("timeoutMs", 500);
        pep.put("signals", false);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", "https://idp.example");
        metadata.put("authorization_endpoint", "https://idp.example/oauth2/authorize");
        metadata.put("token_endpoint", "https://idp.example/oauth2/token");
        metadata.put("jwks_uri", "https://idp.example/jwks");
        metadata.put("id_token_signing_alg_values_supported", List.of("RS256"));
        metadata.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic"));
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("issuer", "https://idp.example");
        doc.put("metadata", metadata);
        doc.put("clientId", "app");
        doc.put("clientSecret", "secret");
        doc.put("tokenEndpointAuthMethod", "client_secret_basic");
        doc.put("redirectUri", "https://app.example/callback");
        doc.put("dpop", "never");
        doc.put("pep", pep);
        return RelyingParty.create(doc);
    }

    private static EventStream streamOf(RelyingParty party) {
        return party.pep().status().eventStream;
    }

    @Test
    void everyCallerWaitingOnAPollGetsItsError() throws Exception {
        AssertionError injected = new AssertionError("injected");
        for (Throwable err : waitersGet(injected)) assertSame(injected, err);
    }

    @Test
    void aCheckedExceptionThrownSneakilyStillReachesEveryWaiter() throws Exception {
        java.io.IOException injected = new java.io.IOException("injected");
        for (Throwable err : waitersGet(injected)) {
            assertTrue(err instanceof OidcError, String.valueOf(err));
            assertSame(injected, err.getCause());
        }
    }

    @Test
    void aPollIntervalBelowTheMinimumIsRefused() {
        for (long interval : new long[] {0, -1, Long.MIN_VALUE}) {
            OidcError err = assertThrows(OidcError.class,
                    () -> SignalsReceiver.builder(stub.base, (ids, event) -> {}).pollIntervalMs(interval));
            assertEquals("config", err.code);
            assertEquals("pollIntervalMs is " + interval + "; it must be at least 1", err.getMessage());
        }
        SignalsReceiver.builder(stub.base, (ids, event) -> {}).pollIntervalMs(SignalsReceiver.MIN_POLL_INTERVAL_MS);
    }

    /** Two callers wait on one held poll that then throws; returns what each caller got. */
    private static List<Throwable> waitersGet(Throwable failure) throws Exception {
        FaultyPolls transport = new FaultyPolls();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .transport(transport).pollIntervalMs(60_000).log(quiet()).build();
        receiver.start();
        receiver.stop();
        transport.fail = failure;
        CountDownLatch release = new CountDownLatch(1);
        transport.hold = release;
        int before = transport.polls.get();
        List<Throwable> got = new CopyOnWriteArrayList<>();
        List<Object> returned = new CopyOnWriteArrayList<>();
        Runnable call = () -> {
            try {
                returned.add(receiver.pollOnce());
            } catch (Throwable err) {
                got.add(err);
            }
        };
        Thread first = new Thread(call, "waiter-1");
        Thread second = new Thread(call, "waiter-2");
        try {
            first.start();
            assertTrue(transport.entered.await(10, TimeUnit.SECONDS));
            waitParked(first);
            second.start();
            waitParked(second);
        } finally {
            release.countDown();
        }
        first.join(10_000);
        second.join(10_000);
        assertFalse(first.isAlive() || second.isAlive(), "a caller still waits on the poll");
        assertEquals(List.of(), returned, "a caller got an answer from a failed poll");
        assertEquals(2, got.size(), String.valueOf(got));
        assertEquals(before + 1, transport.polls.get(), "both callers waited on the one poll");
        return got;
    }

    @Test
    void thePollLoopKeepsPollingAfterAnError() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        List<String> seen = new CopyOnWriteArrayList<>();
        List<String> mine = new CopyOnWriteArrayList<>();
        RelyingParty party = withPep();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .relyingParty(party).transport(transport).pollIntervalMs(25).log(quiet()).build();
        receiver.on("*", event -> seen.add(String.valueOf(event.get("jti"))));
        transport.fail = new AssertionError("injected");
        try {
            receiver.start();
            int from = transport.polls.get();
            waitFor(() -> transport.polls.get() >= from + 2, "two failed polls");
            assertTrue(receiver.isRunning());
            assertEquals(EventStream.DOWN, streamOf(party), "a failed poll reports the stream down");
            mine.add(deliver(Events.EVENT.get("credentialChange"),
                    Map.of("format", "iss_sub", "iss", stub.base, "sub", "urn:uuid:erin"), null, signing, null, null));
            transport.fail = null;
            waitFor(() -> seen.contains(mine.get(0)), "the SET after the errors");
            waitFor(() -> streamOf(party) != EventStream.DOWN, "the stream reported up again");
            assertTrue(receiver.isRunning());
        } finally {
            receiver.stop();
            party.pep().close();
            forget(mine);
        }
    }

    @Test
    void anErrorFromAHandlerLeavesTheSetAcknowledgedAndTheOtherHandlersCalled() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        List<String> seen = new CopyOnWriteArrayList<>();
        List<String> mine = new ArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .transport(transport).pollIntervalMs(60_000).log(quiet()).build();
        receiver.on("*", event -> {
            throw new AssertionError("a handler's error");
        });
        receiver.on("*", event -> seen.add(String.valueOf(event.get("jti"))));
        try {
            receiver.start();
            receiver.stop();
            String jti = deliver(Events.EVENT.get("credentialChange"),
                    Map.of("format", "iss_sub", "iss", stub.base, "sub", "urn:uuid:frank"), null, signing, null, null);
            mine.add(jti);
            assertFalse(receiver.pollOnce());
            assertTrue(seen.contains(jti));
            // A poll that fails in the transport keeps the acknowledgement for the next one.
            transport.fail = new java.io.UncheckedIOException(new java.io.IOException("injected"));
            assertThrows(java.io.UncheckedIOException.class, receiver::pollOnce);
            assertFalse(stub.acked.contains(jti));
            transport.fail = null;
            receiver.pollOnce();
            assertTrue(stub.acked.contains(jti));
            assertFalse(stub.errs.containsKey(jti), "an acknowledged SET is not also reported as an error");
            synchronized (stub.queue) {
                assertFalse(stub.queue.containsKey(jti));
            }
        } finally {
            forget(mine);
        }
    }

    /** Replaces the receiver's thread maker (a package-private seam of SignalsReceiver). */
    private static void threads(SignalsReceiver receiver, java.util.function.BiFunction<Runnable, String, Thread> maker) throws Exception {
        java.lang.reflect.Field field = SignalsReceiver.class.getDeclaredField("threads");
        field.setAccessible(true);
        field.set(receiver, maker);
    }

    @Test
    void aMaxEventsBelowOneIsRefused() {
        for (int max : new int[] {0, -1, Integer.MIN_VALUE}) {
            OidcError err = assertThrows(OidcError.class,
                    () -> SignalsReceiver.builder(stub.base, (ids, event) -> {}).maxEvents(max));
            assertEquals("config", err.code);
            assertEquals("maxEvents is " + max + "; it must be at least 1", err.getMessage());
        }
        SignalsReceiver.builder(stub.base, (ids, event) -> {}).maxEvents(1);
    }

    @Test
    void aPollThreadThatCannotBeCreatedForAVirtualMachineErrorStopsTheReceiver() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        RelyingParty party = withPep();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .relyingParty(party).transport(transport).pollIntervalMs(60_000).log(quiet()).build();
        OutOfMemoryError injected = new OutOfMemoryError("unable to create native thread: injected");
        try {
            receiver.start();
            waitFor(() -> transport.answered.get() >= 1, "the loop's first poll");
            assertTrue(receiver.isRunning());
            threads(receiver, (body, name) -> {
                if ("ssf-poll-once".equals(name)) throw injected;
                return new Thread(body, name);
            });
            Throwable got = assertThrows(OutOfMemoryError.class, receiver::pollOnce);
            assertStopped(receiver, party, injected, got);
            // No poll is left in flight: the next one runs and answers.
            threads(receiver, Thread::new);
            assertFalse(org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(java.time.Duration.ofSeconds(20), receiver::pollOnce));
        } finally {
            receiver.stop();
            party.pep().close();
        }
    }

    @Test
    void aPollThreadThatCannotBeCreatedFailsItsCallerAndLeavesNoPollInFlight() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .transport(transport).pollIntervalMs(60_000).log(quiet()).build();
        IllegalStateException injected = new IllegalStateException("injected");
        try {
            receiver.start();
            waitFor(() -> transport.answered.get() >= 1, "the loop's first poll");
            threads(receiver, (body, name) -> {
                if ("ssf-poll-once".equals(name)) throw injected;
                return new Thread(body, name);
            });
            assertSame(injected, assertThrows(IllegalStateException.class, receiver::pollOnce));
            assertTrue(receiver.isRunning(), "an ordinary failure does not stop the receiver");
            threads(receiver, Thread::new);
            assertFalse(org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(java.time.Duration.ofSeconds(20), receiver::pollOnce));
        } finally {
            receiver.stop();
        }
    }

    @Test
    void anInterruptedLoopStopsAndReportsTheStreamDown() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        RelyingParty party = withPep();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .relyingParty(party).transport(transport).pollIntervalMs(60_000).log(quiet()).build();
        List<Thread> loops = new CopyOnWriteArrayList<>();
        List<Boolean> interruptedAfter = new CopyOnWriteArrayList<>();
        threads(receiver, (body, name) -> {
            if (!"ssf-poll".equals(name)) return new Thread(body, name);
            Thread loop = new Thread(() -> {
                body.run();
                interruptedAfter.add(Thread.currentThread().isInterrupted());
            }, name);
            loops.add(loop);
            return loop;
        });
        try {
            receiver.start();
            waitFor(() -> transport.answered.get() >= 1, "the loop's first poll");
            Thread loop = loops.get(0);
            waitFor(() -> loop.getState() == Thread.State.TIMED_WAITING, "the loop's pause");
            assertTrue(receiver.isRunning());
            loop.interrupt();
            loop.join(10_000);
            assertFalse(loop.isAlive(), "the poll loop is still running");
            assertEquals(List.of(true), interruptedAfter, "the interrupt was not kept");
            assertFalse(receiver.isRunning(), "the receiver still runs");
            assertEquals(EventStream.DOWN, streamOf(party), "the stream is not reported down");
        } finally {
            receiver.stop();
            party.pep().close();
        }
    }

    /** Asserts a stopped receiver: not running, the stream down, the original error rethrown. */
    private static void assertStopped(SignalsReceiver receiver, RelyingParty party, Throwable injected, Throwable got) {
        assertSame(injected, got, "the original error is rethrown");
        assertFalse(receiver.isRunning(), "the receiver still runs");
        assertEquals(EventStream.DOWN, streamOf(party), "the stream is not reported down");
    }

    /** Starts a receiver whose loop meets the injected error; returns what ended the loop thread. */
    private static Throwable loopDies(SignalsReceiver receiver, Runnable trigger) throws Exception {
        Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        List<Throwable> killed = new CopyOnWriteArrayList<>();
        List<Thread> threads = new CopyOnWriteArrayList<>();
        Thread.setDefaultUncaughtExceptionHandler((thread, err) -> {
            if ("ssf-poll".equals(thread.getName())) {
                threads.add(thread);
                killed.add(err);
            }
        });
        try {
            receiver.start();
            trigger.run();
            waitFor(() -> !killed.isEmpty(), "the loop to stop");
            threads.get(0).join(10_000);
            assertFalse(threads.get(0).isAlive(), "the poll loop is still running");
            return killed.get(0);
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(previous);
        }
    }

    @Test
    void aVirtualMachineErrorInThePollStopsTheLoop() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        RelyingParty party = withPep();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .relyingParty(party).transport(transport).pollIntervalMs(25).log(quiet()).build();
        StackOverflowError injected = new StackOverflowError("injected");
        try {
            Throwable got = loopDies(receiver, () -> transport.fail = injected);
            assertStopped(receiver, party, injected, got);
            int after = transport.polls.get();
            assertSame(injected, assertThrows(StackOverflowError.class, receiver::pollOnce));
            assertEquals(after + 1, transport.polls.get(), "only the caller's poll ran");
        } finally {
            receiver.stop();
            party.pep().close();
        }
    }

    @Test
    void aVirtualMachineErrorFromAHandlerStopsTheLoop() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        RelyingParty party = withPep();
        StackOverflowError injected = new StackOverflowError("injected");
        List<String> mine = new CopyOnWriteArrayList<>();
        List<String> after = new CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .relyingParty(party).transport(transport).pollIntervalMs(25).log(quiet()).build();
        receiver.on("*", event -> {
            throw injected;
        });
        receiver.on("*", event -> after.add(String.valueOf(event.get("jti"))));
        try {
            Throwable got = loopDies(receiver, () -> {
                try {
                    mine.add(deliver(Events.EVENT.get("credentialChange"),
                            Map.of("format", "iss_sub", "iss", stub.base, "sub", "urn:uuid:gina"), null, signing, null, null));
                } catch (Exception err) {
                    throw new IllegalStateException(err);
                }
            });
            assertStopped(receiver, party, injected, got);
            assertEquals(List.of(), after, "the poll went on after a VirtualMachineError");
            assertFalse(stub.acked.contains(mine.get(0)), "the SET was acknowledged");
        } finally {
            receiver.stop();
            party.pep().close();
            forget(mine);
        }
    }

    @Test
    void aVirtualMachineErrorFromAHandlerReachesTheCallerOfPollOnce() throws Exception {
        FaultyPolls transport = new FaultyPolls();
        RelyingParty party = withPep();
        StackOverflowError injected = new StackOverflowError("injected");
        List<String> mine = new ArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(stub.base, (ids, event) -> {})
                .relyingParty(party).transport(transport).pollIntervalMs(60_000).log(quiet()).build();
        receiver.on("*", event -> {
            throw injected;
        });
        Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, err) -> {});
        try {
            receiver.start();
            // The loop's first poll has been answered with nothing; it now waits a minute.
            waitFor(() -> transport.answered.get() >= 1, "the loop's first poll");
            assertTrue(receiver.isRunning());
            mine.add(deliver(Events.EVENT.get("credentialChange"),
                    Map.of("format", "iss_sub", "iss", stub.base, "sub", "urn:uuid:hank"), null, signing, null, null));
            Throwable got = assertThrows(StackOverflowError.class, receiver::pollOnce);
            assertStopped(receiver, party, injected, got);
        } finally {
            receiver.stop();
            Thread.setDefaultUncaughtExceptionHandler(previous);
            party.pep().close();
            forget(mine);
        }
    }

    static SignalsReceiver.Log quiet() {
        return new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) {}
            public void error(String message) {}
        };
    }

    static Map<String, Object> session(String localId, String person, String sid) {
        Map<String, Object> session = new LinkedHashMap<>();
        session.put("localId", localId);
        session.put("person", "urn:uuid:" + person);
        session.put("email", person + "@example.com");
        session.put("idpSession", sid);
        return session;
    }

    static Map<String, Object> complex(String person, String sid) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("format", "complex");
        subject.put("user", Map.of("format", "iss_sub", "iss", stub.base, "sub", "urn:uuid:" + person));
        subject.put("session", Map.of("format", "opaque", "id", sid));
        return subject;
    }

    static String deliver(String eventType, Map<String, Object> subId, Map<String, Object> extra, KeyPair key, String aud, String iss) throws Exception {
        return deliverAt(eventType, subId, extra, key, aud, iss, System.currentTimeMillis() / 1000);
    }

    /** As {@link #deliver}, with the SET's {@code iat} in seconds. */
    static String deliverAt(String eventType, Map<String, Object> subId, Map<String, Object> extra, KeyPair key, String aud, String iss,
            long iat) throws Exception {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", iss == null ? stub.base : iss);
        payload.put("aud", aud == null ? "my-app" : aud);
        payload.put("jti", jti);
        payload.put("iat", iat);
        payload.put("sub_id", subId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("event_timestamp", 1);
        if (extra != null) body.putAll(extra);
        payload.put("events", Map.of(eventType, body));
        synchronized (stub.queue) {
            stub.queue.put(jti, jws(payload, key, null));
        }
        return jti;
    }

    static void handle(HttpExchange exchange) {
        try {
            byte[] raw = exchange.getRequestBody().readAllBytes();
            String text = new String(raw, StandardCharsets.UTF_8);
            stub.authorization = header(exchange, "authorization");
            String path = exchange.getRequestURI().getPath();
            if (!"Bearer app-token".equals(stub.authorization) && !"/.well-known/ssf-configuration".equals(path) && !path.startsWith("/jwks")) {
                json(exchange, 401, Map.of("error", "invalid_token"));
                return;
            }
            String base = stub.base;
            if ("/.well-known/ssf-configuration".equals(path)) {
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("issuer", base);
                doc.put("jwks_uri", base + "/jwks");
                doc.put("configuration_endpoint", base + "/ssf/stream");
                doc.put("verification_endpoint", base + "/ssf/verify");
                doc.put("add_subject_endpoint", base + "/ssf/subjects:add");
                doc.put("remove_subject_endpoint", base + "/ssf/subjects:remove");
                doc.put("delivery_methods_supported", List.of("urn:ietf:rfc:8936"));
                json(exchange, 200, doc);
                return;
            }
            if ("/jwks".equals(path)) {
                json(exchange, 200, Map.of("keys", List.of(jwk)));
                return;
            }
            if ("/ssf/stream".equals(path) && "GET".equals(exchange.getRequestMethod())) {
                json(exchange, 200, stub.streams);
                return;
            }
            if ("/ssf/subjects:add".equals(path) || "/ssf/subjects:remove".equals(path)) {
                Map<String, Object> call = new LinkedHashMap<>();
                call.put("path", path);
                call.put("body", text.isEmpty() ? Map.of() : Jsons.map(Jsons.read(text)));
                stub.subjectCalls.add(call);
                exchange.sendResponseHeaders(stub.subjectStatus, -1);
                exchange.close();
                return;
            }
            if ("/ssf/stream".equals(path) && "PATCH".equals(exchange.getRequestMethod())) {
                Map<String, Object> body = Jsons.map(Jsons.read(text));
                stub.patches.add(body);
                if (stub.patchStatus != 200 || stub.streams.isEmpty()) {
                    json(exchange, stub.patchStatus, Map.of("error", "invalid_request"));
                    return;
                }
                Map<String, Object> stream = stub.streams.get(0);
                if (String.valueOf(stream.get("stream_id")).equals(String.valueOf(body.get("stream_id")))) {
                    stream.put("events_requested", body.get("events_requested"));
                    stream.put("events_delivered", body.get("events_requested"));
                }
                json(exchange, 200, stream);
                return;
            }
            if ("/ssf/stream".equals(path) && "POST".equals(exchange.getRequestMethod())) {
                Map<String, Object> body = Jsons.map(Jsons.read(text));
                stub.created += 1;
                Map<String, Object> delivery = new LinkedHashMap<>();
                @SuppressWarnings("unchecked")
                Map<String, Object> asked = (Map<String, Object>) body.get("delivery");
                delivery.put("method", asked.get("method"));
                delivery.put("endpoint_url", base + "/ssf/poll/s" + stub.created);
                Map<String, Object> stream = new LinkedHashMap<>();
                stream.put("stream_id", "s" + stub.created);
                stream.put("iss", base);
                stream.put("aud", "my-app");
                stream.put("delivery", delivery);
                stream.put("events_requested", body.get("events_requested"));
                stream.put("events_delivered", body.get("events_requested"));
                stub.streams.add(stream);
                json(exchange, 201, stream);
                return;
            }
            if ("/ssf/verify".equals(path)) {
                exchange.getResponseHeaders().set("content-type", "application/json");
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if (path.startsWith("/ssf/poll/")) {
                Map<String, Object> body = text.isEmpty() ? Map.of() : Jsons.map(Jsons.read(text));
                if (body.get("ack") instanceof List<?> ack) {
                    for (Object jti : ack) {
                        stub.acked.add(String.valueOf(jti));
                        synchronized (stub.queue) { stub.queue.remove(String.valueOf(jti)); }
                    }
                }
                if (body.get("setErrs") instanceof Map<?, ?> errs) {
                    errs.forEach((key, value) -> stub.errs.put(String.valueOf(key), value));
                    for (Object key : errs.keySet()) synchronized (stub.queue) { stub.queue.remove(String.valueOf(key)); }
                }
                Map<String, Object> sets;
                synchronized (stub.queue) { sets = new LinkedHashMap<>(stub.queue); }
                json(exchange, 200, Map.of("sets", sets, "moreAvailable", stub.moreAvailable));
                return;
            }
            json(exchange, 404, Map.of("error", "not_found"));
        } catch (Exception err) {
            try {
                byte[] body = err.toString().getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(500, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            } catch (Exception ignored) {
                // The client sees a closed connection.
            }
        }
    }

    static String jws(Map<String, Object> payload, KeyPair key, Map<String, Object> header) throws Exception {
        Map<String, Object> actual = header == null ? new LinkedHashMap<>(Map.of("alg", "RS256", "kid", "k1", "typ", "secevent+jwt")) : new LinkedHashMap<>(header);
        if ("none".equals(actual.get("alg"))) {
            String h = Codec.b64UrlEncode(Jsons.write(actual).getBytes(StandardCharsets.UTF_8));
            String p = Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
            return h + "." + p + "." + Codec.b64UrlEncode(new byte[] {1});
        }
        String h = Codec.b64UrlEncode(Jsons.write(actual).getBytes(StandardCharsets.UTF_8));
        String p = Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key.getPrivate());
        signature.update((h + "." + p).getBytes(StandardCharsets.US_ASCII));
        return h + "." + p + "." + Codec.b64UrlEncode(signature.sign());
    }

    static void json(HttpExchange exchange, int status, Object body) throws Exception {
        byte[] raw = Jsons.write(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("content-type", "application/json");
        exchange.sendResponseHeaders(status, raw.length);
        exchange.getResponseBody().write(raw);
        exchange.close();
    }

    static String header(HttpExchange exchange, String name) {
        String value = exchange.getRequestHeaders().getFirst(name);
        return value == null ? "" : value;
    }

    static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    static Map<String, Object> jwk(RSAPublicKey key, String kid) {
        byte[] modulus = key.getModulus().toByteArray();
        if (modulus[0] == 0) modulus = java.util.Arrays.copyOfRange(modulus, 1, modulus.length);
        byte[] exponent = key.getPublicExponent().toByteArray();
        if (exponent[0] == 0) exponent = java.util.Arrays.copyOfRange(exponent, 1, exponent.length);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kty", "RSA");
        out.put("n", Codec.b64UrlEncode(modulus));
        out.put("e", Codec.b64UrlEncode(exponent));
        out.put("kid", kid);
        out.put("alg", "RS256");
        out.put("use", "sig");
        return out;
    }

    static final class Transmitter {
        volatile String base = "";
        volatile String authorization = "";
        volatile int created;
        /** What a poll answers as moreAvailable. */
        volatile boolean moreAvailable;
        final Map<String, String> queue = new LinkedHashMap<>();
        final List<String> acked = new CopyOnWriteArrayList<>();
        final Map<String, Object> errs = new java.util.concurrent.ConcurrentHashMap<>();
        final List<Map<String, Object>> streams = new ArrayList<>();
        final List<Map<String, Object>> subjectCalls = new CopyOnWriteArrayList<>();
        final List<Map<String, Object>> patches = new CopyOnWriteArrayList<>();
        volatile int subjectStatus = 204;
        volatile int patchStatus = 200;
    }
}
