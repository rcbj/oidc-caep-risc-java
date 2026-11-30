// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * One relying party shared by many request threads, as a web application
 * shares it, against the stub provider of {@link RelyingPartyTest}. Every
 * test releases its threads together from a barrier.
 */
class ConcurrencyRelyingPartyTest {
    static final int USERS = 8;
    static ExecutorService pool;

    @BeforeAll
    static void up() throws Exception {
        RelyingPartyTest.up();
        pool = Executors.newCachedThreadPool();
    }

    @AfterAll
    static void down() {
        pool.shutdownNow();
        RelyingPartyTest.down();
    }

    @AfterEach
    void reset() {
        RelyingPartyTest.stub.reset();
    }

    /** Runs every task at once from a barrier and returns their results in order. */
    static <T> List<T> together(List<Callable<T>> tasks) throws Exception {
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

    static RelyingParty.Login signInAs(RelyingParty rp, String user, String sessionId) throws Exception {
        RelyingParty.AuthorizeOptions options = new RelyingParty.AuthorizeOptions();
        options.loginHint = user;
        RelyingParty.Transaction request = rp.authorize(options);
        RelyingPartyTest.Manual manual = RelyingPartyTest.manual(request.url);
        return rp.complete(RelyingPartyTest.query(manual.location()), request, sessionId);
    }

    @Test
    void concurrencyEightUsersSignInAtOnceAndOneSignOutLeavesTheOthers() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        for (int round = 0; round < 5; round++) {
            List<Callable<RelyingParty.Login>> tasks = new ArrayList<>();
            for (int i = 0; i < USERS; i++) {
                String user = "user-" + round + "-" + i;
                tasks.add(() -> signInAs(rp, user, "session-" + user));
            }
            List<RelyingParty.Login> logins = together(tasks);
            for (int i = 0; i < USERS; i++) {
                String user = "user-" + round + "-" + i;
                RelyingParty.Login login = logins.get(i);
                assertEquals(user, login.subject);
                assertEquals(user + "@example.com", login.email);
                assertEquals("session-" + user, login.sessionId);
                SessionTokens stored = rp.sessionStore().get("session-" + user);
                assertNotNull(stored, "the session of " + user + " was lost");
                assertEquals(user, stored.subject(), "a session was crossed");
                RelyingParty.Credentials token = rp.sessionAccessToken("session-" + user);
                assertEquals(user, rp.userinfo(token.accessToken, token.tokenType, user).get("sub"));
            }
            String leaving = "session-user-" + round + "-0";
            rp.removeSession(leaving);
            assertNull(rp.sessionStore().get(leaving));
            for (int i = 1; i < USERS; i++) {
                String user = "user-" + round + "-" + i;
                assertNotNull(rp.sessionAccessToken("session-" + user).accessToken, user + " is still signed in");
                assertEquals(user, rp.sessionStore().get("session-" + user).subject());
            }
        }
    }

    @Test
    void concurrencyAnAuthorizationCodeIsAcceptedExactlyOnce() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        for (int round = 0; round < 40; round++) {
            RelyingParty.Transaction request = rp.authorize();
            Map<String, String> query = RelyingPartyTest.query(RelyingPartyTest.manual(request.url).location());
            List<Callable<Boolean>> tasks = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                String sid = "code-" + round + "-" + i;
                tasks.add(() -> {
                    try {
                        rp.complete(query, request, sid);
                        return true;
                    } catch (OidcError refused) {
                        return false;
                    }
                });
            }
            long accepted = together(tasks).stream().filter(Boolean::booleanValue).count();
            assertEquals(1, accepted, "round " + round + ": one code, one sign-in");
        }
    }

    /**
     * Finding 10: a refresh that is running when the session ends must not
     * put the tokens back. The stub holds the refresh at the token endpoint
     * while the session is removed.
     */
    @Test
    void concurrencyASignOutDuringARefreshIsNotUndone() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        for (int round = 0; round < 10; round++) {
            RelyingPartyTest.stub.expiresIn = 20;
            String sid = "refresh-" + round;
            signInAs(rp, "refresher-" + round, sid);
            CountDownLatch arrived = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            RelyingPartyTest.stub.refreshRelease = release;
            RelyingPartyTest.stub.refreshArrived = arrived;
            Future<Object> refresh = pool.submit(() -> {
                try {
                    return rp.sessionAccessToken(sid);
                } catch (OidcError ended) {
                    return ended;
                }
            });
            assertTrue(arrived.await(10, TimeUnit.SECONDS), "the refresh reached the token endpoint");
            RelyingPartyTest.stub.refreshArrived = null;
            Future<?> signOut = pool.submit(() -> rp.removeSession(sid));
            Thread.sleep(50);
            release.countDown();
            refresh.get(30, TimeUnit.SECONDS);
            signOut.get(30, TimeUnit.SECONDS);
            assertNull(rp.sessionStore().get(sid), "round " + round + ": the signed-out session came back");
            assertThrows(OidcError.class, () -> rp.sessionAccessToken(sid));
        }
    }

    /** Finding 11: concurrent callers with no token share one client credentials request. */
    @Test
    void concurrencyClientCredentialsAreRequestedOnce() throws Exception {
        RelyingPartyTest.stub.tokenDelayMs = 100;
        for (int round = 0; round < 3; round++) {
            RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
            int before = RelyingPartyTest.stub.clientCredentialHits.get();
            List<Callable<String>> tasks = new ArrayList<>();
            for (int i = 0; i < 16; i++) tasks.add(() -> rp.clientCredentials().accessToken);
            List<String> tokens = together(tasks);
            assertEquals(1, RelyingPartyTest.stub.clientCredentialHits.get() - before, "one token request for 16 callers");
            for (String token : tokens) assertEquals("cc-token", token);
        }
    }

    /**
     * Finding 11: sixteen sign-ins completing at once fetch the JWKS once, and
     * after the provider rotates its key, sixteen more refresh it once.
     */
    @Test
    void concurrencyTheJwksIsFetchedOnceAndRefreshedOnce() throws Exception {
        RelyingPartyTest.stub.jwksDelayMs = 100;
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        int before = RelyingPartyTest.stub.jwksHits.get();
        together(completions(rp, "jwks-a", 16));
        assertEquals(1, RelyingPartyTest.stub.jwksHits.get() - before, "one JWKS fetch for 16 sign-ins");
        java.security.KeyPair keys = RelyingPartyTest.providerKeys;
        Map<String, Object> jwk = RelyingPartyTest.providerJwk;
        try {
            RelyingPartyTest.providerKeys = RelyingPartyTest.rsa();
            RelyingPartyTest.providerJwk = RelyingPartyTest.jwk((java.security.interfaces.RSAPublicKey) RelyingPartyTest.providerKeys.getPublic(), "op");
            List<String> subjects = together(completions(rp, "jwks-b", 16));
            for (int i = 0; i < 16; i++) assertEquals("jwks-b-" + i, subjects.get(i));
            assertEquals(2, RelyingPartyTest.stub.jwksHits.get() - before, "one refresh for 16 sign-ins signed with the new key");
        } finally {
            RelyingPartyTest.providerKeys = keys;
            RelyingPartyTest.providerJwk = jwk;
        }
    }

    /** Sign-ins started one by one, to be completed together: each returns its subject. */
    static List<Callable<String>> completions(RelyingParty rp, String prefix, int count) throws Exception {
        List<Callable<String>> tasks = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            RelyingParty.AuthorizeOptions options = new RelyingParty.AuthorizeOptions();
            options.loginHint = prefix + "-" + i;
            RelyingParty.Transaction request = rp.authorize(options);
            Map<String, String> query = RelyingPartyTest.query(RelyingPartyTest.manual(request.url).location());
            String sid = "s-" + prefix + "-" + i;
            tasks.add(() -> rp.complete(query, request, sid).subject);
        }
        return tasks;
    }

    /** Sign-ins, refreshes and sign-outs of many sessions at once lose and cross nothing. */
    @Test
    void concurrencyTheSessionCacheUnderMixedLoad() throws Exception {
        RelyingParty rp = RelyingParty.create(RelyingPartyTest.config());
        RelyingPartyTest.stub.expiresIn = 20;
        AtomicInteger problems = new AtomicInteger();
        List<Callable<Integer>> tasks = new ArrayList<>();
        for (int t = 0; t < USERS; t++) {
            int me = t;
            tasks.add(() -> {
                int done = 0;
                for (int i = 0; i < 6; i++) {
                    String user = "mixed-" + me + "-" + i;
                    String sid = "s-" + user;
                    signInAs(rp, user, sid);
                    RelyingParty.Credentials token = rp.sessionAccessToken(sid);
                    if (!user.equals(rp.userinfo(token.accessToken, token.tokenType, user).get("sub"))) problems.incrementAndGet();
                    if (rp.sessionStore().get(sid) == null || !user.equals(rp.sessionStore().get(sid).subject())) problems.incrementAndGet();
                    rp.removeSession(sid);
                    if (rp.sessionStore().get(sid) != null) problems.incrementAndGet();
                    done++;
                }
                return done;
            });
        }
        for (int done : together(tasks)) assertEquals(6, done);
        assertEquals(0, problems.get());
        assertEquals(0, ((MemorySessionStore) rp.sessionStore()).size());
    }
}
