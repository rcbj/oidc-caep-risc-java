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
        assertEquals("p-" + SignalsReceiver.MAX_RETRIES, tried.get(tried.size() - 1));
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
