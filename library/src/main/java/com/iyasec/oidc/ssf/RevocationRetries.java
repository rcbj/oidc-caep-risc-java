// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.ssf;

import com.iyasec.oidc.Caught;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * The revocations of cached sessions a receiver could not apply before the
 * SET carrying them was refused at the redelivery limit. Each is applied
 * again at every poll until it succeeds or is older than the cache's
 * absolute lifetime, after which it is dropped. Bounded: the oldest goes
 * first. In this process's memory only.
 */
final class RevocationRetries {
    /**
     * One revocation: its event type, its subject, when it was first kept,
     * and the SET's {@code iat} in milliseconds (or when it was first kept,
     * when the SET has none). Only sessions created at or before
     * {@code issuedAtMs} are removed by it, and of the sessions this process
     * could not open, only those {@code captured} at the SET's first failure.
     */
    record Retry(String eventType, Map<String, Object> subject, long since, long issuedAtMs,
            com.iyasec.oidc.RelyingParty.UnreadableSessions captured) {
        Retry(String eventType, Map<String, Object> subject, long since, long issuedAtMs) {
            this(eventType, subject, since, issuedAtMs, null);
        }

        String key() {
            return eventType + "\n" + subject;
        }
    }

    private final int max;
    private final LongSupplier clock;
    private final SignalsReceiver.Log log;
    private final LinkedHashMap<String, Retry> retries = new LinkedHashMap<>();

    RevocationRetries(int max, LongSupplier clock, SignalsReceiver.Log log) {
        this.max = max;
        this.clock = clock;
        this.log = log;
    }

    long now() {
        return clock.getAsLong();
    }

    /** Keeps revocations for retry; one already kept for the same event and subject is replaced. */
    void keep(List<Retry> unapplied) {
        synchronized (retries) {
            for (Retry retry : unapplied) {
                // The same event and subject again: the latest event time
                // reaches every session the earlier one did, and more.
                Retry before = retries.remove(retry.key());
                Retry kept = before == null ? retry
                        : new Retry(retry.eventType(), retry.subject(), Math.min(before.since(), retry.since()),
                                Math.max(before.issuedAtMs(), retry.issuedAtMs()),
                                com.iyasec.oidc.RelyingParty.UnreadableSessions.union(before.captured(), retry.captured()));
                if (before != null) {
                    // Their kept bytes are the union's now.
                    com.iyasec.oidc.RelyingParty.UnreadableSessions.fold(before.captured(), null);
                    com.iyasec.oidc.RelyingParty.UnreadableSessions.fold(retry.captured(), null);
                }
                retries.put(retry.key(), kept);
            }
            while (retries.size() > max) {
                String oldest = retries.keySet().iterator().next();
                Retry dropped = retries.remove(oldest);
                if (unresolved(dropped)) {
                    log.error("ssf-retry-limit: a revocation of cached sessions (" + dropped.eventType()
                            + ") is dropped from the retry list, which is full, before the owner of a removed session could be found");
                } else {
                    log.error("ssf-retry-limit: a revocation of cached sessions (" + dropped.eventType()
                            + ") is dropped from the retry list, which is full");
                }
                com.iyasec.oidc.RelyingParty.UnreadableSessions.fold(dropped.captured(), null);
            }
        }
    }

    /** At most this many kept revocations are tried in one poll. */
    static final int PER_POLL = 100;
    /** And for at most this long, in milliseconds. */
    static final long PER_POLL_MS = 2_000;

    /**
     * Tries kept revocations from the front of the list, each at most once,
     * up to {@link #PER_POLL} of them or {@link #PER_POLL_MS}; {@code apply}
     * answers whether one was applied. One applied, or older than
     * {@code keepMs}, is dropped; one not applied goes to the back, so every
     * entry gets its turn however long the list.
     */
    void apply(long keepMs, Predicate<Retry> apply) {
        List<Retry> pending = new ArrayList<>();
        int waiting;
        synchronized (retries) {
            waiting = retries.size();
            for (Retry retry : retries.values()) {
                if (pending.size() >= PER_POLL) break;
                pending.add(retry);
            }
        }
        long start = now();
        int tried = 0;
        for (Retry retry : pending) {
            long now = now();
            if (now - start >= PER_POLL_MS) break;
            tried++;
            boolean done = now - retry.since() >= keepMs;
            if (done && unresolved(retry)) {
                log.error("ssf-retry-owner-unknown: a revocation of cached sessions reached its retry deadline"
                        + " before the owner of a removed session could be found, and is dropped");
            }
            if (!done) {
                try {
                    done = apply.test(retry);
                } catch (RuntimeException err) {
                    Caught.warn(err);
                }
                if (done) log.info("ssf: a revocation of cached sessions (" + retry.eventType() + ") kept for retry is applied");
            }
            synchronized (retries) {
                // Only if it is still the entry that was tried: a newer
                // keep of the same event and subject replaced it meanwhile.
                Retry current = retries.get(retry.key());
                if (current == retry) {
                    retries.remove(retry.key());
                    if (!done) retries.put(retry.key(), retry);
                    else com.iyasec.oidc.RelyingParty.UnreadableSessions.fold(retry.captured(), null);
                } else {
                    // Replaced or dropped meanwhile: what this try kept goes
                    // to the entry that replaced it, or is given back.
                    com.iyasec.oidc.RelyingParty.UnreadableSessions.fold(retry.captured(),
                            current == null ? null : current.captured());
                }
            }
        }
        if (tried < waiting) {
            // Once per poll: the rest wait for the next, from where this one stopped.
            log.info("ssf: " + (waiting - tried) + " revocation(s) kept for retry wait for the next poll; this poll's retry budget ran out");
        }
    }

    private static boolean unresolved(Retry retry) {
        return retry != null && retry.captured() != null && retry.captured().ownersUnresolved();
    }

    int size() {
        synchronized (retries) {
            return retries.size();
        }
    }
}
