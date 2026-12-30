// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.Events;
import com.iyasec.oidc.ssf.MemorySessionIndex;
import com.iyasec.oidc.ssf.SignalsReceiver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** docs/token-cache.md, against the stub provider of {@link RelyingPartyTest} and the stub transmitter of {@link SignalsReceiverTest}. */
class TokenCacheTest {
    @BeforeAll
    static void up() throws Exception {
        ConcurrencyRelyingPartyTest.up();
        SignalsReceiverTest.up();
    }

    @AfterAll
    static void down() {
        ConcurrencyRelyingPartyTest.down();
        SignalsReceiverTest.down();
    }

    @AfterEach
    void reset() {
        RelyingPartyTest.stub.reset();
    }

    /** A store an application might plug in: a map it can be inspected through. */
    static final class AppStore implements SessionStore {
        final Map<String, SessionTokens> map = new ConcurrentHashMap<>();

        public SessionTokens get(String slot) {
            return map.get(slot);
        }

        public void put(String slot, SessionTokens tokens) {
            map.put(slot, tokens);
        }

        public void remove(String slot) {
            map.remove(slot);
        }
    }

    static RelyingParty.Login signInAs(RelyingParty rp, String user, String sessionId) throws Exception {
        return ConcurrencyRelyingPartyTest.signInAs(rp, user, sessionId);
    }

    static CacheKeyProvider sharedKeys(String kid, byte seal, byte index) {
        byte[] key = new byte[32];
        byte[] idx = new byte[32];
        java.util.Arrays.fill(key, seal);
        java.util.Arrays.fill(idx, index);
        return CacheKeyProvider.of(Map.of(kid, key), kid, idx);
    }

    @Test
    void theDefaultStoreHoldsOnlySealedEntriesUnderHashedSlots() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        MemorySessionStore store = (MemorySessionStore) rp.sessionStore();
        RelyingParty.Login login = signInAs(rp, "sealed-user", "app-session-sealed");
        assertTrue(store.size() >= 1);
        assertNull(store.get("app-session-sealed"), "the raw session id is not a slot");
        String slot = CacheSeal.slot(null, SessionCache.NS_SESSION, "app-session-sealed");
        assertNull(store.get(slot), "a slot is keyed, not a plain hash, when there is a key");
        SessionTokens opened = rp.sessionTokens("app-session-sealed");
        assertEquals(login.accessToken, opened.accessToken());
        assertEquals(login.refreshToken, opened.refreshToken());
        assertTrue(opened.createdAt() > 0);
        assertTrue(opened.lastUsedAt() > 0);
        assertEquals(login.accessToken, rp.sessionAccessToken("app-session-sealed").accessToken);
        // Nothing the store holds carries a token in clear.
        RelyingParty other = RelyingParty.create(RelyingPartyTest.config());
        assertNull(other.sessionTokens("app-session-sealed"), "another relying party's random key opens nothing");
    }

    @Test
    void anAppStoreWithNoKeyKeepsWorkingUnsealedUnderHashedSlots() throws Exception {
        AppStore store = new AppStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store);
        RelyingParty.Login login = signInAs(rp, "plain-user", "plain-session");
        String slot = CacheSeal.slot(null, SessionCache.NS_SESSION, "plain-session");
        assertNotNull(store.map.get(slot), "SHA-256 slot with no provider");
        assertFalse(store.map.containsKey("plain-session"));
        assertEquals(login.accessToken, store.map.get(slot).accessToken(), "unsealed, as before");
        assertEquals(login.accessToken, rp.sessionAccessToken("plain-session").accessToken);
        rp.removeSession("plain-session");
        assertTrue(store.map.isEmpty(), "sign-out also empties the index entries: " + store.map.keySet());
    }

    @Test
    void anAppStoreWithAKeyIsSealedAndSharedAndRotates() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider v1 = sharedKeys("v1", (byte) 1, (byte) 9);
        RelyingParty a = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, v1);
        RelyingParty b = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, v1);
        RelyingParty.Login login = signInAs(a, "shared-user", "shared-session");
        for (SessionTokens held : store.map.values()) {
            assertTrue(held.isSealed());
            assertFalse(held.accessToken().contains(login.accessToken));
            assertFalse(held.accessToken().contains(login.refreshToken));
            assertFalse(held.accessToken().contains("shared-user"));
        }
        assertEquals(login.accessToken, b.sessionTokens("shared-session").accessToken(), "another process reads it");
        // Rotation: v2 writes, v1 still reads; the index key stays.
        byte[] k1 = new byte[32];
        byte[] k2 = new byte[32];
        byte[] idx = new byte[32];
        java.util.Arrays.fill(k1, (byte) 1);
        java.util.Arrays.fill(k2, (byte) 2);
        java.util.Arrays.fill(idx, (byte) 9);
        CacheKeyProvider v2 = CacheKeyProvider.of(Map.of("v1", k1, "v2", k2), "v2", idx);
        RelyingParty c = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, v2);
        assertEquals(login.accessToken, c.sessionTokens("shared-session").accessToken(), "an entry sealed under v1 opens");
        signInAs(c, "rotated-user", "rotated-session");
        assertNotNull(c.sessionTokens("rotated-session"));
        assertNull(a.sessionTokens("rotated-session"), "v1 alone cannot open a v2 entry, and it is no session");
        // A provider with another index key finds no slot at all.
        RelyingParty d = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("v1", (byte) 1, (byte) 8));
        assertNull(d.sessionTokens("shared-session"));
    }

    @Test
    void anEntryThatDoesNotOpenIsNoSessionAndIsRemoved() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider keys = sharedKeys("k", (byte) 3, (byte) 4);
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        signInAs(rp, "tamper-user", "tamper-session");
        String slot = CacheSeal.slot(keys, SessionCache.NS_SESSION, "tamper-session");
        SessionTokens sealed = store.map.get(slot);
        Map<String, Object> envelope = Jsons.map(Jsons.read(sealed.accessToken()));
        byte[] ct = Codec.b64UrlDecode(String.valueOf(envelope.get("ct")), "ct");
        ct[0] ^= 1;
        envelope.put("ct", Codec.b64UrlEncode(ct));
        store.map.put(slot, SessionTokens.sealed(Jsons.write(envelope)));
        assertNull(rp.sessionTokens("tamper-session"));
        assertNull(store.map.get(slot), "a changed entry is deleted");
        assertThrows(OidcError.class, () -> rp.sessionAccessToken("tamper-session"));

        // An envelope moved to another slot does not open there.
        signInAs(rp, "move-a", "move-a");
        signInAs(rp, "move-b", "move-b");
        String slotA = CacheSeal.slot(keys, SessionCache.NS_SESSION, "move-a");
        String slotB = CacheSeal.slot(keys, SessionCache.NS_SESSION, "move-b");
        store.map.put(slotB, store.map.get(slotA));
        assertNull(rp.sessionTokens("move-b"));

        // A plaintext entry written before the key was configured is no session.
        store.map.put(CacheSeal.slot(keys, SessionCache.NS_SESSION, "legacy"),
                new SessionTokens("legacy-user", "at", "Bearer", "rt", "it", 0, "openid"));
        assertNull(rp.sessionTokens("legacy"));
        assertNull(store.map.get(CacheSeal.slot(keys, SessionCache.NS_SESSION, "legacy")));
    }

    @Test
    void theLifetimesAreCheckedAtRead() throws Exception {
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        Map<String, Object> config = RelyingPartyTest.config();
        config.put("tokenCache", Map.of("idleTimeoutSec", 600, "absoluteLifetimeSec", 3600));
        RelyingParty rp = RelyingParty.create(config).cacheClock(clock::get);
        signInAs(rp, "idle-user", "idle");
        clock.addAndGet(599_000);
        assertNotNull(rp.sessionTokens("idle"), "used within the idle timeout");
        clock.addAndGet(599_000);
        assertNotNull(rp.sessionTokens("idle"), "the read above moved lastUsedAt");
        clock.addAndGet(601_000);
        assertNull(rp.sessionTokens("idle"), "idle for longer than the timeout");
        assertThrows(OidcError.class, () -> rp.sessionAccessToken("idle"));

        signInAs(rp, "absolute-user", "absolute");
        for (int i = 0; i < 7; i++) {
            clock.addAndGet(500_000);
            assertNotNull(rp.sessionTokens("absolute"), "step " + i);
        }
        clock.addAndGet(200_000);
        assertNull(rp.sessionTokens("absolute"), "older than the absolute lifetime, however busy");

        // A read within the minute does not write.
        signInAs(rp, "quiet-user", "quiet");
        SessionTokens first = rp.sessionTokens("quiet");
        clock.addAndGet(30_000);
        assertEquals(first.lastUsedAt(), rp.sessionTokens("quiet").lastUsedAt());
        clock.addAndGet(31_000);
        assertNotEquals(first.lastUsedAt(), rp.sessionTokens("quiet").lastUsedAt());
    }

    @Test
    void zeroTurnsALifetimeOffAndTheDefaultsAreADayAndThirtyDays() throws Exception {
        Map<String, Object> normalized = Config.normalize(RelyingPartyTest.config());
        assertEquals(Map.of("idleTimeoutSec", 86_400, "absoluteLifetimeSec", 2_592_000), normalized.get("tokenCache"));
        assertThrows(OidcError.class, () -> Config.normalize(RelyingPartyTest.with(RelyingPartyTest.config(), "tokenCache", Map.of("idle", 1))));
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        Map<String, Object> config = RelyingPartyTest.config();
        config.put("tokenCache", Map.of("idleTimeoutSec", 0, "absoluteLifetimeSec", 0));
        RelyingParty rp = RelyingParty.create(config).cacheClock(clock::get);
        signInAs(rp, "forever-user", "forever");
        clock.addAndGet(400L * 24 * 3600 * 1000);
        assertNotNull(rp.sessionTokens("forever"));
    }

    @Test
    void concurrentCallersShareOneRefresh() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        for (int round = 0; round < 5; round++) {
            RelyingPartyTest.stub.expiresIn = 20;
            String sid = "flight-" + round;
            signInAs(rp, "flight-user-" + round, sid);
            RelyingPartyTest.stub.expiresIn = 300;
            RelyingPartyTest.stub.tokenDelayMs = 0;
            CountDownLatch arrived = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            RelyingPartyTest.stub.refreshArrived = arrived;
            RelyingPartyTest.stub.refreshRelease = release;
            int before = RelyingPartyTest.stub.refreshHits.get();
            List<Callable<String>> tasks = new ArrayList<>();
            for (int i = 0; i < 12; i++) tasks.add(() -> rp.sessionAccessToken(sid).accessToken);
            List<Future<String>> futures = new ArrayList<>();
            for (Callable<String> task : tasks) futures.add(ConcurrencyRelyingPartyTest.pool.submit(task));
            assertTrue(arrived.await(10, TimeUnit.SECONDS));
            Thread.sleep(100);
            RelyingPartyTest.stub.refreshArrived = null;
            release.countDown();
            String first = null;
            for (Future<String> future : futures) {
                String token = future.get(30, TimeUnit.SECONDS);
                if (first == null) first = token;
                assertEquals(first, token, "round " + round + ": every caller got the one refresh's token");
            }
            assertEquals(first, rp.sessionTokens(sid).accessToken());
            assertEquals(1, RelyingPartyTest.stub.refreshHits.get() - before, "one refresh request for twelve callers");
        }
    }

    @Test
    void aRevocationDuringARefreshIsNotUndoneAcrossTwoProcesses() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider keys = sharedKeys("k", (byte) 5, (byte) 6);
        RelyingParty a = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        RelyingParty b = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        for (int round = 0; round < 5; round++) {
            RelyingPartyTest.stub.expiresIn = 20;
            String sid = "race-" + round;
            signInAs(a, "racer-" + round, sid);
            CountDownLatch arrived = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            RelyingPartyTest.stub.refreshArrived = arrived;
            RelyingPartyTest.stub.refreshRelease = release;
            Future<Object> refresh = ConcurrencyRelyingPartyTest.pool.submit(() -> {
                try {
                    return a.sessionAccessToken(sid);
                } catch (OidcError ended) {
                    return ended;
                }
            });
            assertTrue(arrived.await(10, TimeUnit.SECONDS));
            RelyingPartyTest.stub.refreshArrived = null;
            assertEquals(1, b.revokeCachedSessions("racer-" + round, null, null), "process b revokes it");
            release.countDown();
            assertTrue(refresh.get(30, TimeUnit.SECONDS) instanceof OidcError, "the refresh reports the session ended");
            assertNull(a.sessionTokens(sid), "round " + round + ": the revoked session came back");
            assertNull(b.sessionTokens(sid));
        }
    }

    @Test
    void invalidGrantAfterAnotherProcessRotatedUsesItsTokens() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider keys = sharedKeys("k", (byte) 7, (byte) 8);
        RelyingParty a = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        RelyingParty b = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        RelyingPartyTest.stub.expiresIn = 20;
        signInAs(a, "rotating-user", "rotating");
        String oldRefresh = a.sessionTokens("rotating").refreshToken();
        // Process a has read the entry and is about to refresh; process b
        // refreshes first, and the provider then refuses a's old token.
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        RelyingPartyTest.stub.refreshArrived = arrived;
        RelyingPartyTest.stub.refreshRelease = release;
        Future<RelyingParty.Credentials> fromA = ConcurrencyRelyingPartyTest.pool.submit(() -> a.sessionAccessToken("rotating"));
        assertTrue(arrived.await(10, TimeUnit.SECONDS));
        RelyingPartyTest.stub.refreshArrived = null;
        RelyingPartyTest.stub.expiresIn = 300;
        RelyingParty.Credentials rotated;
        try {
            rotated = b.sessionAccessToken("rotating");
            RelyingPartyTest.stub.refresh.remove(oldRefresh);
        } finally {
            release.countDown();
        }
        RelyingParty.Credentials seenByA = fromA.get(30, TimeUnit.SECONDS);
        assertEquals(rotated.accessToken, seenByA.accessToken, "a used the tokens b wrote");
        assertEquals(rotated.accessToken, a.sessionTokens("rotating").accessToken());
    }

    @Test
    void invalidGrantWithNoRotationSignsOut() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        RelyingPartyTest.stub.expiresIn = 20;
        signInAs(rp, "reused-user", "reused");
        RelyingPartyTest.stub.refresh.clear();
        OidcError refused = assertThrows(OidcError.class, () -> rp.sessionAccessToken("reused"));
        assertEquals("invalid_grant", refused.oauthError);
        assertNull(rp.sessionTokens("reused"));
        SessionCache cache = rp.sessionCache();
        assertEquals(List.of(), cache.indexed(SessionCache.NS_SUBJECT, "reused-user"), "unlisted from its subject");
        assertEquals(List.of(), cache.indexed(SessionCache.NS_SID, "sid-reused-user"), "and from its sid");
        assertEquals(List.of(), cache.indexed(SessionCache.NS_EMAIL, "reused-user@example.com"), "and from its email");
    }

    /** Each revoking event removes exactly the sessions it names, in a store two processes share. */
    @Test
    void sharedSignalsRemoveExactlyTheNamedSessionsAcrossTwoProcesses() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        Map<String, Map<String, Object>> cases = new LinkedHashMap<>();
        cases.put("sessionRevoked-by-sid", Map.of("type", Events.EVENT.get("sessionRevoked"), "subject",
                complex("alice", "sid-alice"), "gone", List.of("alice-1")));
        for (String name : List.of("credentialChange", "tokenClaimsChange", "sessionsRevoked", "accountDisabled",
                "accountPurged", "credentialCompromise", "identifierChanged")) {
            cases.put(name, Map.of("type", Events.EVENT.get(name), "subject",
                    Map.of("format", "iss_sub", "iss", issuer, "sub", "alice"), "gone", List.of("alice-1", "alice-2")));
        }
        cases.put("sessionRevoked-by-subject", Map.of("type", Events.EVENT.get("sessionRevoked"), "subject",
                Map.of("format", "iss_sub", "iss", issuer, "sub", "alice"), "gone", List.of("alice-1", "alice-2")));
        cases.put("accountDisabled-by-email", Map.of("type", Events.EVENT.get("accountDisabled"), "subject",
                Map.of("format", "email", "email", "Alice@Example.com"), "gone", List.of("alice-1")));
        cases.put("assuranceLevelChange-keeps", Map.of("type", Events.EVENT.get("assuranceLevelChange"), "subject",
                Map.of("format", "iss_sub", "iss", issuer, "sub", "alice"), "gone", List.of()));
        for (Map.Entry<String, Map<String, Object>> one : cases.entrySet()) {
            AppStore store = new AppStore();
            CacheKeyProvider keys = sharedKeys("k", (byte) 11, (byte) 12);
            RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
            RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
            signInAs(web, "alice", "alice-1");
            // The second sign-in of alice has another provider session: the
            // stub names it after the hint, so sign in under a second hint
            // and give the entry alice's subject through storeSession.
            SessionTokens second = web.sessionTokens("alice-1");
            web.storeSession("alice-2", new SessionTokens("alice", second.accessToken(), second.tokenType(),
                    second.refreshToken(), second.idToken(), second.expiresAt(), second.scope()));
            signInAs(web, "bob", "bob-1");
            SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                    .headers(() -> Map.of("authorization", "Bearer app-token"))
                    .relyingParty(worker)
                    .pollIntervalMs(60_000)
                    .log(SignalsReceiverTest.quiet())
                    .build();
            receiver.start();
            receiver.stop();
            @SuppressWarnings("unchecked")
            Map<String, Object> subject = (Map<String, Object>) one.getValue().get("subject");
            SignalsReceiverTest.deliver(String.valueOf(one.getValue().get("type")), subject, null, SignalsReceiverTest.signing, null, null);
            receiver.pollOnce();
            @SuppressWarnings("unchecked")
            List<String> gone = (List<String>) one.getValue().get("gone");
            for (String session : List.of("alice-1", "alice-2", "bob-1")) {
                boolean expectedGone = gone.contains(session);
                assertEquals(expectedGone, web.sessionTokens(session) == null, one.getKey() + ": " + session);
            }
            receiver.pollOnce();
            receiver.stop();
        }
    }

    @Test
    void withNoReceiverNothingIsRevoked() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        signInAs(rp, "carol", "carol-1");
        assertNotNull(rp.sessionTokens("carol-1"));
        Map<String, Object> off = RelyingPartyTest.config();
        off.put("signals", false);
        RelyingParty quiet = RelyingParty.create(off);
        signInAs(quiet, "dave", "dave-1");
        assertEquals(1, ((MemorySessionStore) quiet.sessionStore()).size(), "signals off: no index entries");
        assertEquals(0, quiet.revokeCachedSessions("dave", null, null));
        assertNotNull(quiet.sessionTokens("dave-1"));
    }

    @Test
    void nothingPrintsATokenOrAKey() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        RelyingParty.Transaction request = rp.authorize();
        RelyingParty.Login login = rp.complete(RelyingPartyTest.query(RelyingPartyTest.manual(request.url).location()), request, "printed");
        RelyingParty.Credentials token = rp.sessionAccessToken("printed");
        SessionTokens tokens = rp.sessionTokens("printed");
        CacheKeyProvider keys = CacheKeyProvider.random();
        String key = java.util.HexFormat.of().formatHex(keys.current().key().getEncoded());
        String index = Codec.b64UrlEncode(keys.indexKey().getEncoded());
        List<String> printed = List.of(String.valueOf(login), String.valueOf(token), String.valueOf(tokens),
                String.valueOf(request), String.valueOf(keys), String.valueOf(keys.current()), String.valueOf(rp),
                String.valueOf(rp.sessionStore()));
        for (String text : printed) {
            assertFalse(text.contains(login.accessToken), text);
            assertFalse(text.contains(login.refreshToken), text);
            assertFalse(text.contains(login.idToken), text);
            assertFalse(text.contains(request.codeVerifier), text);
            assertFalse(text.contains(request.nonce), text);
            assertFalse(text.contains(request.state), text);
            assertFalse(text.contains(RelyingPartyTest.SECRET), text);
            assertFalse(text.toLowerCase().contains(key), text);
            assertFalse(text.contains(index), text);
            assertFalse(text.contains("printed"), "the session handle: " + text);
        }
        assertTrue(String.valueOf(tokens).contains("<redacted>"));
    }

    @Test
    void theEnvelopeIsTheDocumentedFormat() {
        CacheKeyProvider keys = sharedKeys("kid-1", (byte) 1, (byte) 2);
        byte[] plain = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        String envelope = CacheSeal.seal(keys, "ns", "slot", plain);
        Map<String, Object> parsed = Jsons.map(Jsons.read(envelope));
        assertEquals(List.of("v", "kid", "nonce", "ct"), new ArrayList<>(parsed.keySet()));
        assertEquals(1, parsed.get("v"));
        assertEquals("kid-1", parsed.get("kid"));
        assertEquals(12, Codec.b64UrlDecode(String.valueOf(parsed.get("nonce")), "nonce").length);
        assertEquals(plain.length + 16, Codec.b64UrlDecode(String.valueOf(parsed.get("ct")), "ct").length);
        assertEquals("{\"a\":1}", new String(CacheSeal.open(keys, "ns", "slot", envelope), StandardCharsets.UTF_8));
        assertNull(CacheSeal.open(keys, "other-ns", "slot", envelope));
        assertNull(CacheSeal.open(keys, "ns", "other-slot", envelope));
        assertNotEquals(envelope, CacheSeal.seal(keys, "ns", "slot", plain), "a fresh nonce per write");
        assertNotEquals(CacheSeal.slot(keys, "a", "x"), CacheSeal.slot(keys, "b", "x"));
        assertThrows(OidcError.class, () -> CacheKeyProvider.of(Map.of("k", new byte[16]), "k", new byte[32]));
    }

    /** A sign-in marker is in the clear and bound into the AAD: it cannot be changed, stripped or added. */
    @Test
    void theSignInMarkerCannotBeChangedStrippedOrAdded() {
        CacheKeyProvider keys = sharedKeys("kid-1", (byte) 1, (byte) 2);
        byte[] plain = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        String marked = CacheSeal.seal(keys, "ns", "slot", plain, "m-1");
        Map<String, Object> parsed = Jsons.map(Jsons.read(marked));
        assertEquals(List.of("v", "kid", "g", "nonce", "ct"), new ArrayList<>(parsed.keySet()));
        assertEquals("m-1", CacheSeal.marker(marked));
        assertNotNull(CacheSeal.open(keys, "ns", "slot", marked));
        Map<String, Object> changed = new LinkedHashMap<>(parsed);
        changed.put("g", "m-2");
        assertNull(CacheSeal.open(keys, "ns", "slot", Jsons.write(changed)), "changed");
        Map<String, Object> stripped = new LinkedHashMap<>(parsed);
        stripped.remove("g");
        assertNull(CacheSeal.open(keys, "ns", "slot", Jsons.write(stripped)), "stripped");
        Map<String, Object> added = new LinkedHashMap<>(Jsons.map(Jsons.read(CacheSeal.seal(keys, "ns", "slot", plain))));
        added.put("g", "m-1");
        assertNull(CacheSeal.open(keys, "ns", "slot", Jsons.write(added)), "added");
    }

    static byte[] filled(byte value) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, value);
        return out;
    }

    /** A rolling rotation: a process that does not hold the new kid yet keeps the entries it cannot open. */
    @Test
    void aProcessWithoutTheNewKidKeepsTheEntries() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty ahead = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty late = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        RelyingParty.Login login = signInAs(ahead, "rolling-user", "rolling");
        Map<String, SessionTokens> before = new LinkedHashMap<>(store.map);
        assertNull(late.sessionTokens("rolling"), "not readable here yet");
        assertThrows(OidcError.class, () -> late.sessionAccessToken("rolling"));
        // A sign-in here would have to list the session in index entries it
        // cannot open: it is refused, retryably, and nothing is half-written.
        OidcError refused = assertThrows(OidcError.class, () -> signInAs(late, "rolling-user", "other-session"));
        assertEquals("session", refused.code);
        assertEquals(before, new LinkedHashMap<>(store.map), "nothing was deleted, overwritten or left unlisted");
        assertNull(late.sessionTokens("other-session"));
        assertEquals(login.accessToken, ahead.sessionTokens("rolling").accessToken(), "the process with the key still reads it");
        // Another person's sign-in, whose lists it can write, goes through.
        signInAs(late, "fresh-user", "fresh-session");
        assertNotNull(late.sessionTokens("fresh-session"));
    }

    /** A key provider that fails (a KMS that did not answer) deletes nothing. */
    @Test
    void aProviderThatThrowsDeletesNothing() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider good = sharedKeys("k", (byte) 21, (byte) 22);
        java.util.concurrent.atomic.AtomicBoolean down = new java.util.concurrent.atomic.AtomicBoolean();
        CacheKeyProvider flaky = new CacheKeyProvider() {
            public CacheKey current() {
                return good.current();
            }

            public javax.crypto.SecretKey byId(String kid) {
                if (down.get()) throw new IllegalStateException("the KMS did not answer");
                return good.byId(kid);
            }

            public javax.crypto.SecretKey indexKey() {
                return good.indexKey();
            }
        };
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, flaky);
        RelyingParty.Login login = signInAs(rp, "flaky-user", "flaky");
        Map<String, SessionTokens> before = new LinkedHashMap<>(store.map);
        down.set(true);
        assertNull(rp.sessionTokens("flaky"));
        assertThrows(OidcError.class, () -> rp.sessionAccessToken("flaky"));
        assertEquals(before, store.map, "a provider failure deletes nothing");
        down.set(false);
        assertEquals(login.accessToken, rp.sessionTokens("flaky").accessToken(), "readable again once the provider answers");
    }

    /** An unsealed entry with no times (an earlier version's) is stamped at its first read and then expires. */
    @Test
    void anUnsealedEntryWithoutTimesIsStampedAndExpires() throws Exception {
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        AppStore store = new AppStore();
        Map<String, Object> config = RelyingPartyTest.config();
        config.put("tokenCache", Map.of("idleTimeoutSec", 600, "absoluteLifetimeSec", 3600));
        RelyingParty rp = RelyingParty.create(config).sessionStore(store).cacheClock(clock::get);
        String slot = CacheSeal.slot(null, SessionCache.NS_SESSION, "legacy-plain");
        store.map.put(slot, new SessionTokens("legacy-user", "at", "Bearer", "rt", null, 0, "openid"));
        assertNotNull(rp.sessionTokens("legacy-plain"));
        SessionTokens stamped = store.map.get(slot);
        assertEquals(-clock.get(), stamped.createdAt(), "stamped at the first read, its sign-in time recorded as not known");
        assertEquals(clock.get(), stamped.lastUsedAt());
        clock.addAndGet(601_000);
        assertNull(rp.sessionTokens("legacy-plain"), "and then idle-expired like any other");
        assertNull(store.map.get(slot));
    }

    /** A revocation this process cannot carry out yet is left for redelivery, neither acknowledged nor refused. */
    @Test
    void aRevocationThatCannotBeReadIsRedelivered() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "erin", "erin-1");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(worker)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "erin"), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertFalse(SignalsReceiverTest.stub.acked.contains(jti), "not acknowledged");
        assertFalse(SignalsReceiverTest.stub.errs.containsKey(jti), "not refused either");
        assertNotNull(web.sessionTokens("erin-1"), "nothing could be removed here");
        // A process that holds the key carries it out from the redelivery.
        SignalsReceiver able = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(web)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        able.start();
        able.stop();
        able.pollOnce();
        able.pollOnce();
        assertNull(web.sessionTokens("erin-1"), "the redelivered event removed it");
        assertTrue(SignalsReceiverTest.stub.acked.contains(jti));
    }

    @Test
    void endOnNamesAreRequestedAndTheDefaultListIsUnchanged() {
        String issuer = SignalsReceiverTest.stub.base;
        SignalsReceiver plain = SignalsReceiver.builder(issuer, (ids, event) -> {}).log(SignalsReceiverTest.quiet()).build();
        assertEquals(Events.DEFAULT_EVENTS_REQUESTED, plain.eventsRequested());
        SignalsReceiver opted = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .endOn(List.of(Events.EVENT.get("sessionRevoked"), Events.EVENT.get("identifierChanged")))
                .log(SignalsReceiverTest.quiet())
                .build();
        assertTrue(opted.eventsRequested().contains(Events.EVENT.get("identifierChanged")));
        assertTrue(opted.eventsRequested().containsAll(Events.DEFAULT_EVENTS_REQUESTED));
    }

    /** An application store whose put of one slot fails, as a store that is down would. */
    static final class FailingStore implements SessionStore {
        final Map<String, SessionTokens> map = new ConcurrentHashMap<>();
        volatile String failPutFor;

        public SessionTokens get(String slot) {
            if (slot.equals(failGetFor)) throw new IllegalStateException("the store is down");
            return map.get(slot);
        }

        public void put(String slot, SessionTokens tokens) {
            if (slot.equals(failPutFor)) throw new IllegalStateException("the store is down");
            map.put(slot, tokens);
        }

        public void remove(String slot) {
            if (slot.equals(failRemoveFor)) throw new IllegalStateException("the store is down");
            map.remove(slot);
        }

        volatile String failRemoveFor;
        /** A slot whose reads fail, and one whose conditional writes always lose. */
        volatile String failGetFor;
        volatile String loseCasFor;

        /** A slot whose reads start failing once it has been removed. */
        volatile String failGetOnceRemoved;

        @Override
        public boolean compareAndSet(String slot, SessionTokens expected, SessionTokens next) {
            if (slot.equals(loseCasFor)) return false;
            boolean done = SessionStore.super.compareAndSet(slot, expected, next);
            if (done && next == null && slot.equals(failGetOnceRemoved)) failGetFor = slot;
            return done;
        }
    }

    /** A sign-in that fails to write takes back only what it listed: the session it would have replaced stays listed. */
    @Test
    void aFailedReplacementKeepsTheExistingSessionListed() throws Exception {
        FailingStore store = new FailingStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("k", (byte) 31, (byte) 32));
        signInAs(rp, "roll-user", "same");
        store.failPutFor = rp.sessionCache().sessionSlot("same");
        assertThrows(Exception.class, () -> signInAs(rp, "roll-user", "same"));
        store.failPutFor = null;
        assertNotNull(rp.sessionTokens("same"), "the earlier session is still stored");
        assertEquals(1, rp.revokeCachedSessions("roll-user", null, null), "and still listed, so a revocation reaches it");
        assertNull(rp.sessionTokens("same"));
    }

    /** A list over its bound signs out the session it drops, so no session stays in the store unlisted. */
    @Test
    void evictionFromAFullListSignsOut() {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        int count = SessionCache.MAX_INDEXED + 1;
        for (int i = 0; i < count; i++) {
            rp.storeSession("many-" + i, new SessionTokens("many", "at-" + i, "Bearer", null, null, 0, "openid"));
        }
        assertNull(rp.sessionTokens("many-0"), "the session dropped from the full list is signed out");
        assertNotNull(rp.sessionTokens("many-" + (count - 1)));
        assertEquals(count - 1, rp.revokeCachedSessions("many", null, null));
        for (int i = 0; i < count; i++) assertNull(rp.sessionTokens("many-" + i), "every session reached: many-" + i);
    }

    /** A listed slot with no session is kept for a grace period, then pruned; an expired session is unlisted at read. */
    @Test
    void deadSlotsArePrunedAfterTheGraceAndExpiredSessionsAreUnlisted() {
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        AppStore store = new AppStore();
        Map<String, Object> config = RelyingPartyTest.config();
        config.put("tokenCache", Map.of("idleTimeoutSec", 600, "absoluteLifetimeSec", 3600));
        RelyingParty rp = RelyingParty.create(config).sessionStore(store, sharedKeys("k", (byte) 41, (byte) 42)).cacheClock(clock::get);
        SessionCache cache = rp.sessionCache();
        rp.storeSession("dead", new SessionTokens("pruned", "at", "Bearer", null, null, 0, "openid"));
        store.map.remove(cache.sessionSlot("dead"));
        rp.storeSession("young", new SessionTokens("pruned", "at", "Bearer", null, null, 0, "openid"));
        assertEquals(2, cache.indexed(SessionCache.NS_SUBJECT, "pruned").size(), "inside the grace the dead slot stays");
        clock.addAndGet(SessionCache.PRUNE_GRACE_MS + 1);
        rp.storeSession("later", new SessionTokens("pruned", "at", "Bearer", null, null, 0, "openid"));
        assertEquals(List.of(cache.sessionSlot("young"), cache.sessionSlot("later")),
                cache.indexed(SessionCache.NS_SUBJECT, "pruned"));

        rp.storeSession("idle", new SessionTokens("expiring", "at", "Bearer", null, null, 0, "openid"));
        clock.addAndGet(601_000);
        assertNull(rp.sessionTokens("idle"));
        assertEquals(List.of(), cache.indexed(SessionCache.NS_SUBJECT, "expiring"), "an expired session is unlisted at read");
    }

    /** A sign-in again under a listed session rewrites the list, so the list lives as long as the newest session in it. */
    @Test
    void aSignInAgainRenewsTheListItIsIn() {
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        Map<String, Object> config = RelyingPartyTest.config();
        config.put("tokenCache", Map.of("idleTimeoutSec", 3600, "absoluteLifetimeSec", 3600));
        RelyingParty rp = RelyingParty.create(config).cacheClock(clock::get);
        rp.storeSession("again", new SessionTokens("renewed", "at-1", "Bearer", null, null, 0, "openid"));
        clock.addAndGet(3_000_000);
        rp.storeSession("again", new SessionTokens("renewed", "at-2", "Bearer", null, null, 0, "openid"));
        clock.addAndGet(1_000_000);
        assertNotNull(rp.sessionTokens("again"), "the session signed in again is 1000 s old");
        assertEquals(1, rp.revokeCachedSessions("renewed", null, null), "and its list still reaches it");
    }

    /** Every list write is distinct, sealed or not, so a compare-and-set against an older read cannot match it. */
    @Test
    void everyListWriteCarriesAFreshRevision() {
        AppStore store = new AppStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store).cacheClock(() -> 1_000_000L);
        SessionCache cache = rp.sessionCache();
        String list = CacheSeal.slot(null, SessionCache.NS_SUBJECT, "rev-user");
        rp.storeSession("rev", new SessionTokens("rev-user", "at", "Bearer", null, null, 0, "openid"));
        SessionTokens first = store.map.get(list);
        cache.index(SessionCache.NS_SUBJECT, "rev-user", cache.sessionSlot("rev"));
        SessionTokens second = store.map.get(list);
        assertNotNull(first);
        assertNotEquals(first, second, "the same list at the same instant is still a different value");
        assertEquals(List.of(cache.sessionSlot("rev")), cache.indexed(SessionCache.NS_SUBJECT, "rev-user"));
    }

    /** A full email list drops its oldest slot without signing it out. */
    @Test
    void evictionFromAnEmailListDoesNotSignOut() {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        SessionCache cache = rp.sessionCache();
        int count = SessionCache.MAX_INDEXED + 1;
        for (int i = 0; i < count; i++) {
            rp.storeSession("mail-" + i, new SessionTokens("owner-" + i, "at", "Bearer", null, null, 0, "openid"));
            cache.index(SessionCache.NS_EMAIL, "shared@example.com", cache.sessionSlot("mail-" + i));
        }
        assertNotNull(rp.sessionTokens("mail-0"), "dropped from the email list only");
        assertEquals(1, rp.revokeCachedSessions("owner-0", null, null), "and still reached through its subject");
    }

    /** A full sid list signs out the session it drops: a session-revoked naming only the sid must reach every session listed. */
    @Test
    void evictionFromASidListSignsOut() {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        SessionCache cache = rp.sessionCache();
        int count = SessionCache.MAX_INDEXED + 1;
        for (int i = 0; i < count; i++) {
            rp.storeSession("sid-" + i, new SessionTokens("sid-owner-" + i, "at", "Bearer", null, null, 0, "openid"));
            cache.index(SessionCache.NS_SID, "shared-sid", cache.sessionSlot("sid-" + i));
        }
        assertNull(rp.sessionTokens("sid-0"), "dropped from the sid list means signed out");
        assertEquals(count - 1, rp.revokeCachedSessions(null, "shared-sid", null));
    }

    /** An email the provider did not verify is not listed, so a revocation by that email does not reach the session. */
    @Test
    void anUnverifiedEmailIsNotListed() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        signInAs(rp, "unverified-ann", "unverified-1");
        signInAs(rp, "verified-bea", "verified-1");
        assertEquals(List.of(), rp.sessionCache().indexed(SessionCache.NS_EMAIL, "unverified-ann@example.com"));
        assertEquals(0, rp.revokeCachedSessions(null, null, "unverified-ann@example.com"));
        assertNotNull(rp.sessionTokens("unverified-1"));
        assertEquals(1, rp.revokeCachedSessions(null, null, "verified-bea@example.com"));
    }

    /** A provider whose keys can be switched, as a process that receives the new key later. */
    static final class Switchable implements CacheKeyProvider {
        final CacheKeyProvider before;
        final CacheKeyProvider after;
        volatile boolean switched;

        Switchable(CacheKeyProvider before, CacheKeyProvider after) {
            this.before = before;
            this.after = after;
        }

        CacheKeyProvider now() {
            return switched ? after : before;
        }

        public CacheKey current() {
            return now().current();
        }

        public javax.crypto.SecretKey byId(String kid) {
            return now().byId(kid);
        }

        public javax.crypto.SecretKey indexKey() {
            return now().indexKey();
        }
    }

    /** A revocation whose SET was refused at the redelivery limit is kept and applied once it can be. */
    @Test
    void aRevocationRefusedAtTheLimitIsAppliedLater() throws Exception {
        AtomicLong receiverClock = new AtomicLong(System.currentTimeMillis());
        String issuer = SignalsReceiverTest.stub.base;
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        Switchable keys = new Switchable(behind, rotated);
        AtomicLong webClock = new AtomicLong(System.currentTimeMillis());
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated).cacheClock(webClock::get);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        signInAs(web, "gina", "gina-1");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(worker)
                .clock(receiverClock::get)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "gina"), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiverClock.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(SignalsReceiverTest.stub.errs.containsKey(jti), "the SET was refused at the limit");
        assertEquals(1, receiver.retriesPending());
        receiver.pollOnce();
        assertNotNull(web.sessionTokens("gina-1"), "still not applicable here");
        // Gina signs in again after the event, beyond the allowed skew: the
        // late revocation must not reach that session.
        webClock.addAndGet((SignalsReceiver.DEFAULT_REVOCATION_SKEW_SEC + 60) * 1000);
        signInAs(web, "gina", "gina-2");
        keys.switched = true;
        receiver.pollOnce();
        assertEquals(0, receiver.retriesPending());
        assertNull(web.sessionTokens("gina-1"), "the kept revocation removed it once the key arrived");
        assertNotNull(web.sessionTokens("gina-2"), "a session created after the SET's iat stays");
    }

    /** A session whose sign-in time is not known is reached by a late revocation whatever its bound; a known later one is not. */
    @Test
    void aSessionOfUnknownSignInTimeIsRemovedByALateRevocation() {
        AppStore store = new AppStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("k", (byte) 51, (byte) 52));
        rp.storeSession("handed-over", new SessionTokens("late-user", "at", "Bearer", null, null, 0, "openid"));
        long future = System.currentTimeMillis() + 3_600_000;
        rp.storeSession("dated", new SessionTokens("late-user", "at", "Bearer", null, null, 0, "openid", future, future));
        assertTrue(rp.sessionTokens("handed-over").createdAt() < 0, "an application's session without a time is recorded as not known");
        assertEquals(1, rp.revokeCachedSessions("late-user", null, null, 1L), "only the unknown one goes for a bound in the past");
        assertNull(rp.sessionTokens("handed-over"));
        assertNotNull(rp.sessionTokens("dated"));
    }

    /** A refresh is not a sign-in: a revocation applied late still removes a session refreshed after the event. */
    @Test
    void aSessionRefreshedAfterTheEventIsStillRemovedByALateRevocation() throws Exception {
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).cacheClock(clock::get);
        RelyingPartyTest.stub.expiresIn = 20;
        signInAs(rp, "refreshed-user", "refreshed-1");
        long eventAt = clock.get();
        clock.addAndGet(600_000);
        int hits = RelyingPartyTest.stub.refreshHits.get();
        assertNotNull(rp.sessionAccessToken("refreshed-1"));
        assertTrue(RelyingPartyTest.stub.refreshHits.get() > hits, "the session was refreshed");
        assertTrue(rp.sessionTokens("refreshed-1").createdAt() <= eventAt, "and kept its sign-in time");
        assertEquals(1, rp.revokeCachedSessions("refreshed-user", null, null, eventAt));
        assertNull(rp.sessionTokens("refreshed-1"));
    }

    /** One session that cannot be removed now does not keep a revocation from the person's other session. */
    @Test
    void aRevocationGoesOnPastASessionItCannotRemoveAndFailsOnce() throws Exception {
        FailingStore store = new FailingStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("k", (byte) 61, (byte) 62));
        signInAs(rp, "pair-user", "pair-1");
        signInAs(rp, "pair-user", "pair-2");
        store.failRemoveFor = rp.sessionCache().sessionSlot("pair-1");
        OidcError refused = assertThrows(OidcError.class, () -> rp.revokeCachedSessions("pair-user", null, null));
        assertEquals("session", refused.code);
        assertNull(rp.sessionTokens("pair-2"), "the other session went in the same pass");
        assertNotNull(rp.sessionTokens("pair-1"));
        store.failRemoveFor = null;
        assertEquals(1, rp.revokeCachedSessions("pair-user", null, null), "and the one left is still listed for the retry");
        assertNull(rp.sessionTokens("pair-1"));
    }

    /** A SET ending two sessions, one of which cannot be removed now: onEndSessions hears of each once, and the redelivery finishes. */
    @Test
    void aSetEndingTwoSessionsReportsEachOnceWhenOneRemovalFails() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        FailingStore store = new FailingStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("k", (byte) 63, (byte) 64));
        signInAs(rp, "urn:uuid:pia", "pia-1");
        signInAs(rp, "urn:uuid:pia", "pia-2");
        List<String> ended = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> ended.addAll(ids))
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(rp)
                .endOn(List.of(Events.EVENT.get("credentialChange")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(SignalsReceiverTest.session("pia-1", "pia", "IDP-P1"));
        receiver.track(SignalsReceiverTest.session("pia-2", "pia", "IDP-P2"));
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        store.failRemoveFor = rp.sessionCache().sessionSlot("pia-1");
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "urn:uuid:pia"), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        assertNull(rp.sessionTokens("pia-2"), "the session that could be removed was");
        assertNotNull(rp.sessionTokens("pia-1"));
        assertFalse(SignalsReceiverTest.stub.acked.contains(jti), "left for redelivery");
        store.failRemoveFor = null;
        receiver.pollOnce();
        receiver.pollOnce();
        assertNull(rp.sessionTokens("pia-1"), "the redelivery removed the rest");
        assertTrue(SignalsReceiverTest.stub.acked.contains(jti));
        assertEquals(2, ended.size(), "each session reported once: " + ended);
        assertEquals(java.util.Set.of("pia-1", "pia-2"), java.util.Set.copyOf(ended));
    }

    /** onEndSessions is told before any removal; when it throws, the removals still run and the SET is acknowledged. */
    @Test
    void aThrowingOnEndSessionsStillRemovesTheSessionsAndAcknowledges() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        signInAs(rp, "urn:uuid:quin", "quin-1");
        signInAs(rp, "urn:uuid:quin", "quin-2");
        List<String> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {
                    told.addAll(ids);
                    assertNotNull(rp.sessionTokens(ids.get(0)), "told before any removal");
                    throw new IllegalStateException("the application's callback failed");
                })
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(rp)
                .endOn(List.of(Events.EVENT.get("credentialChange")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(SignalsReceiverTest.session("quin-1", "quin", "IDP-Q1"));
        receiver.track(SignalsReceiverTest.session("quin-2", "quin", "IDP-Q2"));
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "urn:uuid:quin"), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(java.util.Set.of("quin-1", "quin-2"), java.util.Set.copyOf(told));
        assertNull(rp.sessionTokens("quin-1"), "removed although the callback threw");
        assertNull(rp.sessionTokens("quin-2"));
        assertTrue(SignalsReceiverTest.stub.acked.contains(jti), "and acknowledged");
        assertFalse(SignalsReceiverTest.stub.errs.containsKey(jti));
    }

    /**
     * The one rule for a session this process cannot open: inside the bound
     * it is kept and the revocation fails; past it, only the sign-in
     * captured at the first failure goes (a touch keeps its marker), and a
     * newer sign-in in the same place is kept.
     */
    @Test
    void anUnopenableSessionIsKeptInsideTheBoundAndOnlyTheCapturedSignInGoesAfterIt() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        AtomicLong webClock = new AtomicLong(System.currentTimeMillis());
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated).cacheClock(webClock::get);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        // kim-1 is sealed under v2, which the worker lacks; kim-2's sign-in
        // seals kim's lists under v1 again, so the worker can read them.
        signInAs(web, "kim~1", "kim-1");
        signInAs(mid, "kim~2", "kim-2");
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        OidcError refused = assertThrows(OidcError.class,
                () -> worker.revokeCachedSessions("kim", null, null, Long.MAX_VALUE, null, captured));
        assertEquals("session", refused.code);
        assertNull(web.sessionTokens("kim-2"), "what can be opened goes");
        assertNotNull(web.sessionTokens("kim-1"), "inside the bound, what cannot be opened is kept");
        assertEquals(1, captured.size(), "and captured");
        // A touch seals it again with a fresh nonce; its marker stays.
        webClock.addAndGet(SessionCache.TOUCH_MS + 1_000);
        assertNotNull(web.sessionTokens("kim-1"));
        assertEquals(1, worker.revokeCachedSessions("kim", null, null, Long.MAX_VALUE, captured, null),
                "past the bound, the captured sign-in goes");
        assertNull(web.sessionTokens("kim-1"));

        // The same again, and then kim signs in anew in the same place.
        signInAs(web, "lou~1", "lou-1");
        signInAs(mid, "lou~2", "lou-2");
        RelyingParty.UnreadableSessions first = new RelyingParty.UnreadableSessions();
        assertThrows(OidcError.class, () -> worker.revokeCachedSessions("lou", null, null, Long.MAX_VALUE, null, first));
        long bound = System.currentTimeMillis() - 1;
        signInAs(web, "lou~1", "lou-1");
        signInAs(mid, "lou~3", "lou-3");
        assertEquals(0, worker.revokeCachedSessions("lou", null, null, bound, first, null),
                "a newer sign-in is kept, and so is one after the bound");
        assertNotNull(web.sessionTokens("lou-1"));
        assertNotNull(web.sessionTokens("lou-3"));
    }

    /**
     * When the person's list could not be read at the first failure,
     * nothing was captured: past the bound the revocation waits until a
     * listing can be read, that listing becomes the capture, and a session
     * listed after it is kept.
     */
    @Test
    void aCaptureTakenWhileTheListCouldNotBeReadIsTakenFromTheFirstListingThatCan() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "nia~1", "nia-1");
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        assertThrows(OidcError.class, () -> worker.revokeCachedSessions("nia", null, null, Long.MAX_VALUE, null, captured));
        assertEquals(0, captured.size(), "the list could not be read: nothing captured");
        assertFalse(captured.listed());
        assertThrows(OidcError.class, () -> worker.revokeCachedSessions("nia", null, null, Long.MAX_VALUE, captured, null),
                "past the bound it waits while the list cannot be read");
        assertNotNull(web.sessionTokens("nia-1"));
        long bound = System.currentTimeMillis() - 1;
        // nia-2's sign-in seals the list under v1 again.
        signInAs(mid, "nia~2", "nia-2");
        assertEquals(1, worker.revokeCachedSessions("nia", null, null, bound, captured, null),
                "the first listing that can be read becomes the capture");
        assertTrue(captured.listed());
        assertNull(web.sessionTokens("nia-1"));
        assertNotNull(web.sessionTokens("nia-2"), "signed in after the bound");
        signInAs(web, "nia~3", "nia-3");
        signInAs(mid, "nia~4", "nia-4");
        assertEquals(0, worker.revokeCachedSessions("nia", null, null, bound, captured, null),
                "listed after the capture: a newer sign-in, kept, and no failure");
        assertNotNull(web.sessionTokens("nia-3"));
        assertNotNull(web.sessionTokens("nia-4"));
    }

    /** For an event naming only a provider session, one owner's unreadable list keeps the capture incomplete. */
    @Test
    void aCaptureOverTwoOwnersIsCompleteOnlyWhenEveryOwnersListWasRead() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        // ana and bo share the provider session S, readable here; bo then
        // signs in elsewhere under v2, which seals bo's list where the
        // worker cannot read it.
        signInAs(mid, "ana^S", "ana-1");
        signInAs(mid, "bo^S", "bo-1");
        signInAs(web, "bo^U", "bo-2");
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class,
                () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), Long.MAX_VALUE, captured, null));
        assertFalse(captured.listed(), "bo's list could not be read: the capture is not complete");
        assertNull(web.sessionTokens("ana-1"));
        assertNull(web.sessionTokens("bo-1"));
        assertNotNull(web.sessionTokens("bo-2"), "not deleted unread");
        // bo's next sign-in here seals the list under v1 again.
        signInAs(mid, "bo^V", "bo-3");
        assertThrows(OidcError.class,
                () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("bo"), Long.MAX_VALUE, captured, null),
                "the attempt that completes the capture still has an unread session to wait for");
        assertTrue(captured.listed(), "every listing read: complete");
        assertNotNull(web.sessionTokens("bo-2"), "the attempt that completes the capture deletes nothing unread");
        assertThrows(OidcError.class,
                () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("bo"), Long.MAX_VALUE, captured, null),
                "pending while what it held cannot be opened");
        assertNull(web.sessionTokens("bo-2"), "captured at the first attempt that read every listing");
        assertTrue(captured.ownersUnresolved(), "its bytes are kept");
        RelyingParty healed = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        healed.revokeCachedSessionsOfOwners("sid-S", List.of("bo"), Long.MAX_VALUE, captured, null);
        assertFalse(captured.ownersUnresolved(), "settled once it can be opened");
    }

    /**
     * An owner that cannot be found (its session in the provider session
     * cannot be opened here) does not keep the capture from completing:
     * the slot is captured from the provider session's listing, the
     * completing attempt deletes nothing unread, and the next try removes
     * it. An owner who signs in again between the two tries keeps that
     * sign-in.
     */
    @Test
    void anOwnerThatCannotBeFoundIsCapturedFromTheProviderSessionsListing() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        // cy's session in S cannot be opened by the worker, so cy cannot be
        // found as an owner; dee's can, and seals S's list under v1.
        signInAs(web, "cy^S", "cy-1");
        signInAs(mid, "dee^S", "dee-1");
        long bound = System.currentTimeMillis();
        Thread.sleep(5);
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("dee"), bound, captured, null));
        assertNull(web.sessionTokens("dee-1"), "what can be opened goes");
        assertTrue(captured.listed(), "the provider session's listing was read: the capture is complete");
        assertEquals(1, captured.size(), "with cy's session in it");
        assertNotNull(web.sessionTokens("cy-1"), "the completing attempt deletes nothing unread");
        // dee signs in again (sealed where the worker cannot open it), then
        // once more under v1, which leaves dee's list readable.
        signInAs(web, "dee^W", "dee-2");
        signInAs(mid, "dee^X", "dee-3");
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("dee"), bound, captured, null),
                "pending until cy's owner is found");
        assertNull(web.sessionTokens("cy-1"), "removed on the try after the capture completed");
        assertTrue(captured.ownersUnresolved(), "kept to find cy's owner later");
        captured.discard();
        assertNotNull(web.sessionTokens("dee-2"), "a sign-in between the two tries survives");
        assertNotNull(web.sessionTokens("dee-3"), "signed in after the bound");
    }

    /** Add Subject uses the email the index lists, for a sign-in tracked while polling. */
    @Test
    void addSubjectSendsNoEmailTheSessionSaysIsNotVerified() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        try {
            int before = SignalsReceiverTest.stub.subjectCalls.size();
            Map<String, Object> said = new java.util.LinkedHashMap<>();
            said.put("localId", "ned-1");
            said.put("email", "ned@example.com");
            said.put("emailVerified", false);
            receiver.track(said);
            Map<String, Object> verified = new java.util.LinkedHashMap<>();
            verified.put("localId", "ola-1");
            verified.put("email", "ola@example.com");
            verified.put("emailVerified", true);
            receiver.track(verified);
            String sent = String.valueOf(SignalsReceiverTest.stub.subjectCalls.stream().skip(before)
                    .filter(call -> "/ssf/subjects:add".equals(call.get("path"))).toList());
            assertFalse(sent.contains("ned@example.com"), "no email Add Subject for an unverified email: " + sent);
            assertTrue(sent.contains("ola@example.com"), "a verified one is sent: " + sent);
        } finally {
            receiver.stop();
        }
    }

    /** The same for the sign-ins an application's own index already follows when polling starts. */
    @Test
    void addSubjectAtTheStartSendsNoEmailAnApplicationsIndexSaysIsNotVerified() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        com.iyasec.oidc.ssf.MemorySessionIndex index = new com.iyasec.oidc.ssf.MemorySessionIndex();
        Map<String, Object> said = new java.util.LinkedHashMap<>();
        said.put("localId", "pim-1");
        said.put("email", "pim@example.com");
        said.put("emailVerified", false);
        index.add(said);
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .pollIntervalMs(60_000)
                .sessionIndex(index)
                .log(SignalsReceiverTest.quiet())
                .build();
        int before = SignalsReceiverTest.stub.subjectCalls.size();
        receiver.start();
        try {
            String sent = String.valueOf(SignalsReceiverTest.stub.subjectCalls.stream().skip(before)
                    .filter(call -> "/ssf/subjects:add".equals(call.get("path"))).toList());
            assertFalse(sent.contains("pim@example.com"), "no email Add Subject for an unverified email: " + sent);
        } finally {
            receiver.stop();
        }
    }

    /**
     * A captured session removed past the bound before its owner could be
     * found: once it can be opened, the owner's other sessions are revoked
     * under the same cut-off, and a sign-in after it is kept.
     */
    @Test
    void anOwnerFoundAfterTheirSessionWasRemovedLosesTheirOtherSessionsToo() throws Exception {
        ownerFoundLater(new AppStore(), null);
    }

    /** The bytes of a removed session are kept by the compare-and-set that removes it: a read of the slot failing after it changes nothing. */
    @Test
    void theBytesOfARemovedSessionAreKeptWhenTheSlotCannotBeReadAfter() throws Exception {
        FailingStore store = new FailingStore();
        ownerFoundLater(store, store);
    }

    /** Past the reserve for kept bytes, a captured session is not removed and the revocation stays pending. */
    @Test
    void pastTheReserveACapturedSessionIsNotRemoved() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "fay^S", "fay-1");
        signInAs(mid, "gus^S", "gus-1");
        long bound = System.currentTimeMillis();
        Thread.sleep(5);
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null));
        long filler = RelyingParty.UnreadableSessions.KEPT_BYTES_MAX - RelyingParty.UnreadableSessions.keptBytes();
        assertTrue(RelyingParty.UnreadableSessions.reserve(filler));
        try {
            assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null));
            assertNotNull(web.sessionTokens("fay-1"), "not removed while its bytes cannot be kept");
            assertFalse(captured.ownersUnresolved());
        } finally {
            RelyingParty.UnreadableSessions.release(filler);
        }
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null));
        assertNull(web.sessionTokens("fay-1"), "removed once there is room");
        captured.discard();
    }

    /** The kept bytes cover every pass: a known owner's captured session goes too, once the reserve has room. */
    @Test
    void twoOwnersWithAFullReserveKeepTheBytesOfEverySessionRemovedLater() throws Exception {
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "hal^S", "hal-1");
        signInAs(web, "hal^T", "hal-2");
        signInAs(web, "ivy^U", "ivy-2");
        signInAs(mid, "ivy^S", "ivy-1");
        long bound = System.currentTimeMillis();
        Thread.sleep(5);
        long before = RelyingParty.UnreadableSessions.keptBytes();
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("ivy"), bound, captured, null));
        assertTrue(captured.listed());
        assertEquals(2, captured.size(), "hal-1 from the provider session's listing, ivy-2 from ivy's list");
        long filler = RelyingParty.UnreadableSessions.KEPT_BYTES_MAX - RelyingParty.UnreadableSessions.keptBytes();
        assertTrue(RelyingParty.UnreadableSessions.reserve(filler));
        try {
            assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("ivy"), bound, captured, null));
            assertNotNull(web.sessionTokens("hal-1"));
            assertNotNull(web.sessionTokens("ivy-2"));
        } finally {
            RelyingParty.UnreadableSessions.release(filler);
        }
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of("ivy"), bound, captured, null));
        assertNull(web.sessionTokens("hal-1"));
        assertNull(web.sessionTokens("ivy-2"), "removed by the owner's own pass");
        assertTrue(RelyingParty.UnreadableSessions.keptBytes() > before, "and both are kept");
        RelyingParty healed = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        healed.revokeCachedSessionsOfOwners("sid-S", List.of("ivy"), bound, captured, null);
        assertNull(web.sessionTokens("hal-2"), "hal's session under another provider session goes once the key arrives");
        assertFalse(captured.ownersUnresolved());
        assertEquals(before, RelyingParty.UnreadableSessions.keptBytes(), "settled, every kept byte given back");
    }

    /** A provider session's listing that cannot be read does not lose the bytes of a captured session removed meanwhile. */
    @Test
    void aSidListingThatCannotBeReadStillKeepsTheRemovedSessionsBytes() throws Exception {
        FailingStore store = new FailingStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "jo^S", "jo-1");
        signInAs(web, "jo^T", "jo-2");
        signInAs(mid, "kai^S", "kai-1");
        long bound = System.currentTimeMillis();
        Thread.sleep(5);
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null));
        assertTrue(captured.listed());
        store.failGetFor = worker.sessionCache().slot(SessionCache.NS_SID, "sid-S");
        try {
            assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null));
        } finally {
            store.failGetFor = null;
        }
        assertNull(web.sessionTokens("jo-1"), "the captured session goes though the listing could not be read");
        assertTrue(captured.ownersUnresolved(), "and its bytes are kept");
        RelyingParty healed = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        healed.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null);
        assertNull(web.sessionTokens("jo-2"), "jo's other session goes once the key arrives");
        assertFalse(captured.ownersUnresolved());
    }

    private void ownerFoundLater(SessionStore store, FailingStore failing) throws Exception {
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider rolling = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v1", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty mid = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "cy^S", "cy-1");
        signInAs(web, "cy^T", "cy-2");
        signInAs(mid, "dee^S", "dee-1");
        long bound = System.currentTimeMillis();
        Thread.sleep(5);
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null));
        assertTrue(captured.listed());
        if (failing != null) failing.failGetOnceRemoved = worker.sessionCache().sessionSlot("cy-1");
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null),
                "pending while the owner is not known");
        if (failing != null) {
            failing.failGetOnceRemoved = null;
            failing.failGetFor = null;
        }
        assertNull(web.sessionTokens("cy-1"), "the named session ends");
        assertNotNull(web.sessionTokens("cy-2"), "its owner is not known yet");
        assertTrue(captured.ownersUnresolved());
        assertThrows(OidcError.class, () -> worker.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null),
                "still pending without the key");
        signInAs(web, "cy^V", "cy-3");
        // The key arrives.
        RelyingParty healed = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rolling);
        healed.revokeCachedSessionsOfOwners("sid-S", List.of(), bound, captured, null);
        assertNull(web.sessionTokens("cy-2"), "the owner's session under another provider session goes");
        assertNotNull(web.sessionTokens("cy-3"), "a sign-in after the cut-off is kept");
        assertFalse(captured.ownersUnresolved(), "settled");
    }

    /** An email is matched only when verified, in the receiver's own index as in the store's. */
    @Test
    void anEmailIsMatchedOnlyWhenVerified() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        RelyingParty.Login unverified = signInAs(rp, "unverified-uma", "uma-1");
        RelyingParty.Login verified = signInAs(rp, "vera", "vera-1");
        List<String> ended = new java.util.concurrent.CopyOnWriteArrayList<>();
        MemorySessionIndex index = new MemorySessionIndex();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> ended.addAll(ids))
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .sessionIndex(index)
                .endOn(List.of(Events.EVENT.get("credentialChange")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(MemorySessionIndex.trackedFromLogin("uma-1", unverified, null));
        receiver.track(MemorySessionIndex.trackedFromLogin("vera-1", verified, null));
        Map<String, Object> said = new java.util.LinkedHashMap<>();
        said.put("localId", "said-1");
        said.put("person", "urn:uuid:said");
        said.put("email", "said@example.com");
        said.put("emailVerified", false);
        receiver.track(said);
        assertEquals(List.of(), index.byEmail("unverified-uma@example.com"), "an unverified email is not listed");
        assertEquals(List.of(), index.byEmail("said@example.com"), "nor one the application says is not verified");
        assertEquals(List.of("vera-1"), index.byEmail("vera@example.com"));
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "email", "email", "unverified-uma@example.com"), null, SignalsReceiverTest.signing, null, null);
        SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "email", "email", "vera@example.com"), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(List.of("vera-1"), ended, "only the verified email is matched");
    }

    /** A capture whose fill hit a store failure is not complete, and a first failure that hit one is not a read listing. */
    @Test
    void aStoreFailureWhileCapturingLeavesTheCaptureIncomplete() throws Exception {
        FailingStore store = new FailingStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("k", (byte) 71, (byte) 72));
        signInAs(rp, "pia", "pia-1");
        store.failGetFor = rp.sessionCache().sessionSlot("pia-1");
        RelyingParty.UnreadableSessions first = new RelyingParty.UnreadableSessions();
        assertThrows(OidcError.class, () -> rp.revokeCachedSessions("pia", null, null, Long.MAX_VALUE, null, first));
        assertFalse(first.listed(), "a session that could not be fetched: not a read listing");
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(false);
        assertThrows(OidcError.class, () -> rp.revokeCachedSessions("pia", null, null, Long.MAX_VALUE, captured, null));
        assertFalse(captured.listed(), "the fill failed: not complete");
        store.failGetFor = null;
        assertEquals(1, rp.revokeCachedSessions("pia", null, null, Long.MAX_VALUE, captured, null));
        assertTrue(captured.listed());
    }

    /** A session that keeps changing while it is removed is not reported as kept: the revocation fails and is tried again. */
    @Test
    void aSessionThatKeepsChangingFailsTheRevocation() throws Exception {
        FailingStore store = new FailingStore();
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, sharedKeys("k", (byte) 73, (byte) 74));
        signInAs(rp, "quo", "quo-1");
        store.loseCasFor = rp.sessionCache().sessionSlot("quo-1");
        OidcError refused = assertThrows(OidcError.class, () -> rp.revokeCachedSessions("quo", null, null));
        assertEquals("session", refused.code);
        store.loseCasFor = null;
        assertEquals(1, rp.revokeCachedSessions("quo", null, null), "tried again, it goes");
    }

    /** A revocation applied after its bound leaves an owner's sign-in after the bound. */
    @Test
    void anOwnersSignInAfterTheBoundSurvivesALateRevocation() throws Exception {
        AtomicLong clock = new AtomicLong(System.currentTimeMillis());
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config()).cacheClock(clock::get);
        signInAs(rp, "lena~1", "lena-1");
        signInAs(rp, "lena~2", "lena-2");
        long bound = clock.get();
        clock.addAndGet(120_000);
        signInAs(rp, "lena~3", "lena-3");
        assertEquals(2, rp.revokeCachedSessionsOfOwners("sid-lena~1", List.of(), bound, new RelyingParty.UnreadableSessions(), null));
        assertNull(rp.sessionTokens("lena-1"));
        assertNull(rp.sessionTokens("lena-2"));
        assertNotNull(rp.sessionTokens("lena-3"), "signed in after the bound");
    }

    /** An owner whose session cannot be read yet is found again on redelivery. */
    @Test
    void aFailingProviderLeavesTheSetForRedeliveryAndTheOwnerIsFoundOnceTheKeyIsBack() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        Switchable keys = new Switchable(behind, rotated);
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        signInAs(web, "xena~1", "xena-1");
        signInAs(web, "xena~2", "xena-2");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(worker)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "complex", "session", Map.of("format", "opaque", "id", "sid-xena~1")), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertFalse(SignalsReceiverTest.stub.acked.contains(jti), "not acknowledged while the owner cannot be read");
        assertFalse(SignalsReceiverTest.stub.errs.containsKey(jti), "nor refused");
        assertNotNull(web.sessionTokens("xena-1"));
        assertNotNull(web.sessionTokens("xena-2"));
        keys.switched = true;
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(SignalsReceiverTest.stub.acked.contains(jti), "applied on redelivery");
        assertNull(web.sessionTokens("xena-1"));
        assertNull(web.sessionTokens("xena-2"), "the owner was found once the key was back");
    }

    /** The sessions an event ends leave the receiver's index even when onEndSessions throws, so a redelivery tells it nothing again. */
    @Test
    void aThrowingOnEndSessionsStillTakesTheSessionsOutOfTheIndex() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        MemorySessionIndex index = new MemorySessionIndex();
        List<List<String>> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {
                    told.add(List.copyOf(ids));
                    throw new IllegalStateException("the application's callback failed");
                })
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .sessionIndex(index)
                .endOn(List.of(Events.EVENT.get("credentialChange")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(SignalsReceiverTest.session("wren-1", "wren", "IDP-W1"));
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "urn:uuid:wren"), null, SignalsReceiverTest.signing, null, null);
        Object set;
        synchronized (SignalsReceiverTest.stub.queue) {
            set = SignalsReceiverTest.stub.queue.get(jti);
        }
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(List.of(List.of("wren-1")), told);
        assertFalse(index.contains("wren-1"), "out of the index although the callback threw");
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.put(jti, (String) set);
        }
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(1, told.size(), "a redelivery finds no session to tell about");
    }

    /** An account-wide event whose subject names only a provider session ends every session of the people it belongs to. */
    @Test
    void anAccountWideEventNamingOnlyAProviderSessionEndsEverySessionOfItsOwner() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        List<String> ended = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> ended.addAll(ids))
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .endOn(List.of(Events.EVENT.get("credentialChange")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(SignalsReceiverTest.session("ula-1", "ula", "IDP-U1"));
        receiver.track(SignalsReceiverTest.session("ula-2", "ula", "IDP-U2"));
        receiver.track(SignalsReceiverTest.session("vic-1", "vic", "IDP-V1"));
        Map<String, Object> ownerless = new java.util.LinkedHashMap<>();
        ownerless.put("localId", "anon-1");
        ownerless.put("idpSession", "IDP-N1");
        receiver.track(ownerless);
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "complex", "session", Map.of("format", "opaque", "id", "IDP-U1")), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(java.util.Set.of("ula-1", "ula-2"), java.util.Set.copyOf(ended), "every session of the owner, no one else's");
        ended.clear();
        SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "complex", "session", Map.of("format", "opaque", "id", "IDP-N1")), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(List.of("anon-1"), ended, "with no owner known, that session's sign-ins only");
    }

    /** The same through the store: the owner's cached sessions in other provider sessions go too. */
    @Test
    void anAccountWideEventNamingOnlyAProviderSessionRemovesTheOwnersCachedSessions() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        signInAs(rp, "yara~1", "yara-1");
        signInAs(rp, "yara~2", "yara-2");
        signInAs(rp, "zeke", "zeke-1");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(rp)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "complex", "session", Map.of("format", "opaque", "id", "sid-yara~1")), null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(SignalsReceiverTest.stub.acked.contains(jti));
        assertNull(rp.sessionTokens("yara-1"));
        assertNull(rp.sessionTokens("yara-2"), "the owner's session in another provider session goes too");
        assertNotNull(rp.sessionTokens("zeke-1"), "nobody else's");
        assertEquals(0, rp.revokeCachedSessionsOfOwners("sid-nobody", Long.MAX_VALUE), "an unknown provider session removes nothing");
    }

    /** An account-wide event ends every session of the person, even when its subject also names one provider session. */
    @Test
    void anAccountWideEventWithAComplexSubjectEndsEverySessionOfThePerson() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        List<String> ended = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> ended.addAll(ids))
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .endOn(List.of(Events.EVENT.get("credentialChange"), Events.EVENT.get("sessionRevoked")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(SignalsReceiverTest.session("rhea-1", "rhea", "IDP-R1"));
        receiver.track(SignalsReceiverTest.session("rhea-2", "rhea", "IDP-R2"));
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        Map<String, Object> complex = Map.of("format", "complex",
                "user", Map.of("format", "iss_sub", "iss", issuer, "sub", "urn:uuid:rhea"),
                "session", Map.of("format", "opaque", "id", "IDP-R1"));
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"), complex, null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(SignalsReceiverTest.stub.acked.contains(jti));
        assertEquals(java.util.Set.of("rhea-1", "rhea-2"), java.util.Set.copyOf(ended), "every session of the person");
    }

    /** CAEP session-revoked with a complex subject is still narrowed to the provider session it names. */
    @Test
    void aSessionRevokedWithAComplexSubjectEndsOnlyThatSession() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        List<String> ended = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> ended.addAll(ids))
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .endOn(List.of(Events.EVENT.get("sessionRevoked")))
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.track(SignalsReceiverTest.session("sela-1", "sela", "IDP-S1"));
        receiver.track(SignalsReceiverTest.session("sela-2", "sela", "IDP-S2"));
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        Map<String, Object> complex = Map.of("format", "complex",
                "user", Map.of("format", "iss_sub", "iss", issuer, "sub", "urn:uuid:sela"),
                "session", Map.of("format", "opaque", "id", "IDP-S1"));
        SignalsReceiverTest.deliver(Events.EVENT.get("sessionRevoked"), complex, null, SignalsReceiverTest.signing, null, null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(List.of("sela-1"), ended);
    }

    /** A SET whose iat is older than the redelivery bound is past it at its first failure here. */
    @Test
    void aSetOlderThanTheBoundIsRefusedAtItsFirstFailure() throws Exception {
        String issuer = SignalsReceiverTest.stub.base;
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "tova", "tova-1");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(worker)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        long old = (System.currentTimeMillis() - SignalsReceiver.MAX_REDELIVERY_AGE_MS - 60_000) / 1000;
        String jti = SignalsReceiverTest.deliverAt(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "tova"), null, SignalsReceiverTest.signing, null, null, old);
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(SignalsReceiverTest.stub.errs.containsKey(jti), "refused at its first failure");
        assertEquals(1, receiver.retriesPending(), "and its revocation kept");
    }

    /** A provider clock far ahead cannot widen a late revocation past when the SET first failed here. */
    @Test
    void aLateRevocationIsBoundedByTheFirstFailureNotAnIatInTheFuture() throws Exception {
        AtomicLong receiverClock = new AtomicLong(System.currentTimeMillis());
        String issuer = SignalsReceiverTest.stub.base;
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        Switchable keys = new Switchable(behind, rotated);
        AtomicLong webClock = new AtomicLong(System.currentTimeMillis());
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated).cacheClock(webClock::get);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, keys);
        signInAs(web, "ivy", "ivy-1");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(worker)
                .clock(receiverClock::get)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        long dayAhead = System.currentTimeMillis() / 1000 + 86_400;
        SignalsReceiverTest.deliverAt(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "ivy"), null, SignalsReceiverTest.signing, null, null, dayAhead);
        receiver.pollOnce();
        receiverClock.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending());
        webClock.addAndGet(3_600_000);
        signInAs(web, "ivy", "ivy-2");
        keys.switched = true;
        receiver.pollOnce();
        assertEquals(0, receiver.retriesPending());
        assertNull(web.sessionTokens("ivy-1"));
        assertNotNull(web.sessionTokens("ivy-2"), "signed in an hour after the SET arrived, before its iat");
    }

    /** A SET that keeps failing is refused after a bounded number of deliveries, and a stuck batch never polls at once. */
    @Test
    void redeliveryIsBoundedAndAStuckBatchDoesNotSpin() throws Exception {
        AtomicLong receiverClock = new AtomicLong(System.currentTimeMillis());
        String issuer = SignalsReceiverTest.stub.base;
        AppStore store = new AppStore();
        CacheKeyProvider rotated = CacheKeyProvider.of(Map.of("v1", filled((byte) 1), "v2", filled((byte) 2)), "v2", filled((byte) 9));
        CacheKeyProvider behind = CacheKeyProvider.of(Map.of("v1", filled((byte) 1)), "v1", filled((byte) 9));
        RelyingParty web = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, rotated);
        RelyingParty worker = RelyingParty.create(RelyingPartyTest.config()).sessionStore(store, behind);
        signInAs(web, "frank", "frank-1");
        SignalsReceiver receiver = SignalsReceiver.builder(issuer, (ids, event) -> {})
                .headers(() -> Map.of("authorization", "Bearer app-token"))
                .relyingParty(worker)
                .clock(receiverClock::get)
                .pollIntervalMs(60_000)
                .log(SignalsReceiverTest.quiet())
                .build();
        receiver.start();
        receiver.stop();
        receiver.pollOnce();
        receiver.pollOnce();
        synchronized (SignalsReceiverTest.stub.queue) {
            SignalsReceiverTest.stub.queue.clear();
        }
        String jti = SignalsReceiverTest.deliver(Events.EVENT.get("credentialChange"),
                Map.of("format", "iss_sub", "iss", issuer, "sub", "frank"), null, SignalsReceiverTest.signing, null, null);
        try {
            SignalsReceiverTest.stub.moreAvailable = true;
            assertFalse(receiver.pollOnce(), "a batch that made no progress does not ask for an immediate poll");
            for (int i = 0; i < 6; i++) receiver.pollOnce();
            assertFalse(SignalsReceiverTest.stub.errs.containsKey(jti), "not refused inside the bound, however often delivered");
            receiverClock.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
            receiver.pollOnce();
            receiver.pollOnce();
        } finally {
            SignalsReceiverTest.stub.moreAvailable = false;
        }
        assertTrue(SignalsReceiverTest.stub.errs.containsKey(jti), "refused after the last delivery allowed");
        assertFalse(SignalsReceiverTest.stub.acked.contains(jti));
    }

    @Test
    void theDefaultRequestedEventsAreUnchanged() {
        assertFalse(Events.DEFAULT_EVENTS_REQUESTED.contains(Events.EVENT.get("identifierChanged")),
                "a new default would change every existing stream");
        assertTrue(Events.CACHE_REVOKING_EVENTS.contains(Events.EVENT.get("identifierChanged")), "still acted on when delivered");
    }

    static Map<String, Object> complex(String person, String sid) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("format", "complex");
        subject.put("user", Map.of("format", "iss_sub", "iss", SignalsReceiverTest.stub.base, "sub", person));
        subject.put("session", Map.of("format", "opaque", "id", sid));
        return subject;
    }
}
