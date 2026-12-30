// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.ssf;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The retry list of revocations a receiver refused at the redelivery limit (docs/token-cache.md). */
class RevocationRetriesTest {
    static final SignalsReceiver.Log QUIET = new SignalsReceiver.Log() {
        public void info(String message) {}
        public void warn(String message) {}
        public void error(String message) {}
    };

    static RevocationRetries.Retry retry(String who, long since) {
        return new RevocationRetries.Retry("credential-change", Map.of("person", who), since, since);
    }

    /** A retry whose removed session's owner was never found gives up at its deadline with one fixed line, and gives its kept bytes back. */
    @Test
    void aRetryWithAnOwnerNotFoundGivesUpAtItsDeadlineWithOneLine() {
        AtomicLong clock = new AtomicLong(1_000_000);
        List<String> errors = new ArrayList<>();
        SignalsReceiver.Log log = new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) {}
            public void error(String message) {
                errors.add(message);
            }
        };
        RevocationRetries retries = new RevocationRetries(10, clock::get, log);
        long before = com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes();
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", Map.of("idpSession", "sid-Z"), clock.get(), clock.get(),
                com.iyasec.oidc.CaptureFixtures.withUnresolvedOwner("slot-z"))));
        assertTrue(com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes() > before);
        clock.addAndGet(60_000);
        retries.apply(60_000, one -> false);
        assertEquals(0, retries.size());
        assertEquals(List.of("ssf-retry-owner-unknown: a revocation of cached sessions reached its retry deadline"
                + " before the owner of a removed session could be found, and is dropped"), errors);
        assertEquals(before, com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes(), "its kept bytes are given back");
    }

    /** The same event and subject kept twice, each with kept bytes: the union holds both, and they are given back once. */
    @Test
    void keepingTheSameKeyTwiceCountsTheKeptBytesOnce() {
        AtomicLong clock = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(10, clock::get, QUIET);
        long start = com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes();
        Map<String, Object> subject = Map.of("idpSession", "sid-X");
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", subject, clock.get(), clock.get(),
                com.iyasec.oidc.CaptureFixtures.withUnresolvedOwner("slot-x1"))));
        long one = com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes();
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", subject, clock.get(), clock.get(),
                com.iyasec.oidc.CaptureFixtures.withUnresolvedOwner("slot-x2"))));
        assertEquals(1, retries.size());
        assertEquals(start + 2 * (one - start), com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes(), "each kept once");
        List<Integer> held = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one2 -> {
            held.add(com.iyasec.oidc.CaptureFixtures.unresolvedCount(one2.captured()));
            return false;
        });
        assertEquals(List.of(2), held, "the union holds both");
        clock.addAndGet(60_000);
        retries.apply(60_000, ignored -> false);
        assertEquals(0, retries.size());
        assertEquals(start, com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes(), "given back once");
    }

    /** An entry replaced while apply's predicate runs: what that try kept goes to the replacement, and nothing is counted twice. */
    @Test
    void anEntryReplacedWhileItIsAppliedHandsItsKeptBytesOn() {
        AtomicLong clock = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(10, clock::get, QUIET);
        long start = com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes();
        Map<String, Object> subject = Map.of("idpSession", "sid-W");
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", subject, clock.get(), clock.get(),
                com.iyasec.oidc.CaptureFixtures.withUnresolvedOwner("slot-w1"))));
        retries.apply(Long.MAX_VALUE, tried -> {
            // A later delivery of the same event replaces the entry now.
            retries.keep(List.of(new RevocationRetries.Retry("credential-change", subject, clock.get(), clock.get(),
                    com.iyasec.oidc.CaptureFixtures.withUnresolvedOwner("slot-w2"))));
            return false;
        });
        assertEquals(1, retries.size());
        List<Integer> held = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, tried -> {
            held.add(com.iyasec.oidc.CaptureFixtures.unresolvedCount(tried.captured()));
            return false;
        });
        assertEquals(List.of(2), held, "the replacement holds both");
        clock.addAndGet(60_000);
        retries.apply(60_000, ignored -> false);
        assertEquals(0, retries.size());
        assertEquals(start, com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes(), "every kept byte given back");
    }

    /** One pushed out of a full list with an owner not found says so. */
    @Test
    void aRetryPushedOutWithAnOwnerNotFoundSaysSo() {
        AtomicLong clock = new AtomicLong(1_000_000);
        List<String> errors = new ArrayList<>();
        SignalsReceiver.Log log = new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) {}
            public void error(String message) {
                errors.add(message);
            }
        };
        RevocationRetries retries = new RevocationRetries(1, clock::get, log);
        long before = com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes();
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", Map.of("idpSession", "sid-Y"), clock.get(), clock.get(),
                com.iyasec.oidc.CaptureFixtures.withUnresolvedOwner("slot-y"))));
        retries.keep(List.of(retry("next", clock.get())));
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains("before the owner of a removed session could be found"), errors.get(0));
        assertEquals(before, com.iyasec.oidc.RelyingParty.UnreadableSessions.keptBytes(), "its kept bytes are given back");
    }

    @Test
    void theListIsBoundedAndTheOldestGoesFirst() {
        AtomicLong clock = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(SignalsReceiver.MAX_RETRIES, clock::get, QUIET);
        List<RevocationRetries.Retry> many = new ArrayList<>();
        for (int i = 0; i <= SignalsReceiver.MAX_RETRIES; i++) many.add(retry("p-" + i, clock.get()));
        retries.keep(many);
        assertEquals(SignalsReceiver.MAX_RETRIES, retries.size());
        List<String> tried = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> {
            tried.add(String.valueOf(one.subject().get("person")));
            return false;
        });
        assertEquals("p-1", tried.get(0), "p-0, the oldest, was dropped");
        assertEquals(RevocationRetries.PER_POLL, tried.size(), "one poll tries at most its budget");
        assertEquals(SignalsReceiver.MAX_RETRIES, retries.size(), "nothing applied, nothing dropped");
    }

    @Test
    void aRetryIsDroppedOnceOlderThanTheLifetimeAndKeptUntilThen() {
        AtomicLong clock = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(10, clock::get, QUIET);
        retries.keep(List.of(retry("old", clock.get())));
        AtomicInteger attempts = new AtomicInteger();
        clock.addAndGet(59_999);
        retries.apply(60_000, one -> {
            attempts.incrementAndGet();
            return false;
        });
        assertEquals(1, retries.size(), "inside the lifetime it is kept");
        assertEquals(1, attempts.get());
        clock.addAndGet(1);
        retries.apply(60_000, one -> {
            attempts.incrementAndGet();
            return false;
        });
        assertEquals(0, retries.size(), "at the lifetime it is dropped");
        assertEquals(1, attempts.get(), "without being tried again");
    }

    @Test
    void onePollTriesAtMostAHundredAndTheRestGetTheirTurnNext() {
        AtomicLong clock = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(1_000, clock::get, QUIET);
        List<RevocationRetries.Retry> many = new ArrayList<>();
        for (int i = 0; i < 150; i++) many.add(retry("r-" + i, clock.get()));
        retries.keep(many);
        List<String> first = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> {
            first.add(String.valueOf(one.subject().get("person")));
            return false;
        });
        assertEquals(RevocationRetries.PER_POLL, first.size());
        assertEquals("r-0", first.get(0));
        List<String> second = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> {
            second.add(String.valueOf(one.subject().get("person")));
            return false;
        });
        assertEquals("r-100", second.get(0), "the ones not tried yet come first");
        assertTrue(second.contains("r-149"));
        assertEquals(150, retries.size());
    }

    @Test
    void aPollWhoseBudgetRunsOutSaysSoOnce() {
        List<String> infos = new java.util.concurrent.CopyOnWriteArrayList<>();
        SignalsReceiver.Log counting = new SignalsReceiver.Log() {
            public void info(String message) {
                infos.add(message);
            }
            public void warn(String message) {}
            public void error(String message) {}
        };
        RevocationRetries retries = new RevocationRetries(1_000, () -> 5L, counting);
        List<RevocationRetries.Retry> many = new ArrayList<>();
        for (int i = 0; i < 250; i++) many.add(retry("b-" + i, 5));
        retries.keep(many);
        retries.apply(Long.MAX_VALUE, one -> false);
        assertEquals(1, infos.stream().filter(line -> line.contains("budget ran out")).count());
        infos.clear();
        RevocationRetries few = new RevocationRetries(1_000, () -> 5L, counting);
        few.keep(List.of(retry("only", 5)));
        few.apply(Long.MAX_VALUE, one -> false);
        assertEquals(0, infos.stream().filter(line -> line.contains("budget ran out")).count(), "not when every entry was tried");
    }

    @Test
    void aJtiEvictedFromTheFirstFailureMapIsPastTheBound() {
        AtomicLong clock = new AtomicLong(1_000_000);
        SignalsReceiver receiver = SignalsReceiver.builder("https://transmitter.example", (ids, event) -> {})
                .log(QUIET).clock(clock::get).build();
        receiver.redeliveriesRemembered = 1;
        assertEquals(-1, receiver.redeliveryExhaustedSince("A", -1), "A's first failure");
        assertEquals(-1, receiver.redeliveryExhaustedSince("B", -1), "B's first failure evicts A");
        clock.addAndGet(1_000);
        assertEquals(clock.get(), receiver.redeliveryExhaustedSince("A", -1), "A has no fresh window: it is refused now");
        assertEquals(-1, receiver.redeliveryExhaustedSince("C", -1), "a new jti still gets its window");
    }

    @Test
    void aSetWhoseIatIsOlderThanTheBoundIsPastItAtOnce() {
        AtomicLong clock = new AtomicLong(100_000_000);
        SignalsReceiver receiver = SignalsReceiver.builder("https://transmitter.example", (ids, event) -> {})
                .log(QUIET).clock(clock::get).build();
        assertEquals(clock.get(), receiver.redeliveryExhaustedSince("old", clock.get() - SignalsReceiver.MAX_REDELIVERY_AGE_MS - 1));
        assertEquals(-1, receiver.redeliveryExhaustedSince("fresh", clock.get() - 1_000));
        assertEquals(-1, receiver.redeliveryExhaustedSince("no-iat", -1));
    }

    @Test
    void onePollStopsAfterTwoSeconds() {
        AtomicLong clock = new AtomicLong(1_000_000);
        RevocationRetries retries = new RevocationRetries(100, clock::get, QUIET);
        List<RevocationRetries.Retry> some = new ArrayList<>();
        for (int i = 0; i < 10; i++) some.add(retry("slow-" + i, clock.get()));
        retries.keep(some);
        AtomicInteger tried = new AtomicInteger();
        retries.apply(Long.MAX_VALUE, one -> {
            tried.incrementAndGet();
            clock.addAndGet(700);
            return true;
        });
        assertEquals(3, tried.get(), "tries at 0, 700 and 1400 ms; none at 2100");
        assertEquals(7, retries.size());
    }

    @Test
    void theSameRevocationKeptTwiceKeepsTheLaterEventTime() {
        RevocationRetries retries = new RevocationRetries(10, () -> 5L, QUIET);
        Map<String, Object> who = Map.of("person", "twice");
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", who, 100, 9_000)));
        retries.keep(List.of(new RevocationRetries.Retry("credential-change", who, 200, 4_000)));
        assertEquals(1, retries.size());
        List<RevocationRetries.Retry> seen = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> seen.add(one));
        assertEquals(9_000, seen.get(0).issuedAtMs(), "the later event time is kept");
        assertEquals(100, seen.get(0).since(), "and the first time it was kept");
    }

    @Test
    void theBoundIsTheEndOfTheIatSecondPlusTheSkewAndNeverOverflows() {
        SignalsReceiver receiver = SignalsReceiver.builder("https://transmitter.example", (ids, event) -> {})
                .log(QUIET).clock(() -> 7_000L).build();
        long skew = SignalsReceiver.DEFAULT_REVOCATION_SKEW_SEC * 1000;
        assertEquals(1_000_999 + skew, receiver.revocationBound(1_000L));
        assertEquals(7_000 + skew, receiver.revocationBound(null), "without iat: this receiver's clock");
        assertEquals(Long.MAX_VALUE, receiver.revocationBound(Long.MAX_VALUE / 10));
        SignalsReceiver strict = SignalsReceiver.builder("https://transmitter.example", (ids, event) -> {})
                .log(QUIET).revocationClockSkewSec(0).build();
        assertEquals(1_000_999, strict.revocationBound(1_000L));
    }

    @Test
    void anAppliedRetryIsDroppedAndAFailingOneKept() {
        RevocationRetries retries = new RevocationRetries(10, () -> 5L, QUIET);
        retries.keep(List.of(retry("done", 5), retry("stuck", 5)));
        retries.apply(Long.MAX_VALUE, one -> {
            if ("stuck".equals(one.subject().get("person"))) throw new IllegalStateException("still unreadable");
            return true;
        });
        assertEquals(1, retries.size());
        List<Object> left = new ArrayList<>();
        retries.apply(Long.MAX_VALUE, one -> left.add(one.subject().get("person")));
        assertTrue(left.contains("stuck"));
    }
}
