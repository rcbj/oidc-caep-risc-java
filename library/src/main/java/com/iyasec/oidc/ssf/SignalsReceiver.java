// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.ssf;

import com.iyasec.oidc.Caught;
import com.iyasec.oidc.Discovery;
import com.iyasec.oidc.Http;
import com.iyasec.oidc.Jsons;
import com.iyasec.oidc.OidcError;
import com.iyasec.oidc.PepWiring;
import com.iyasec.oidc.RelyingParty;
import com.iyasec.pep.EventStream;
import com.iyasec.pep.Pep;
import com.iyasec.pep.key.SigningKey;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** A Shared Signals receiver: one poll stream of CAEP and RISC events (RFC 8936). */
public final class SignalsReceiver {
    private static final String POLL_METHOD = "urn:ietf:rfc:8936";
    private static final Pattern REFRESH_KEYS = Pattern.compile("publishes no|does not verify");

    private final String transmitter;
    private final BiConsumer<List<String>, Map<String, Object>> onEnd;
    private final Map<String, String> tls;
    private final Supplier<Map<String, String>> headers;
    private final Transport transport;
    private final RelyingParty relyingParty;
    private final RevocationRetries retries;
    private final List<String> eventsRequested;
    private final List<String> endOn;
    private final String description;
    private final long pollIntervalMs;
    private final int maxEvents;
    private final Log log;
    private final Consumer<String> onError;
    private final boolean addSubjects;
    private final MemorySessionIndex index;
    /** Subjects the transmitter accepted, so Remove Subject is only for those. */
    private final Set<String> added = ConcurrentHashMap.newKeySet();
    /** {@code requested} or {@code excluded}, once known. A failed poll reports {@code down}. */
    private volatile EventStream pepStream;
    // Written by start() and the poll thread, read by request threads
    // (track, untrack, the status): published through volatile fields.
    private volatile Map<String, Object> config;
    private volatile Map<String, Object> stream;
    private volatile List<Map<String, Object>> keys = List.of();
    private volatile long keysAt;
    private volatile boolean running;
    private final Set<String> ack = new LinkedHashSet<>();
    private final Map<String, Object> errs = new LinkedHashMap<>();
    private final Map<String, List<Consumer<Map<String, Object>>>> handlers = new ConcurrentHashMap<>();
    /** Held by start() and stop(), so two starts make one stream and one poll loop. */
    private final Object lifecycle = new Object();
    private final Object lock = new Object();
    private Inflight inflight;
    private final java.util.concurrent.CountDownLatch started = new java.util.concurrent.CountDownLatch(1);
    private volatile Thread loopThread;

    private SignalsReceiver(Builder builder) {
        if (builder.onEnd == null) throw new OidcError("config", "onEndSessions is required");
        if (builder.transmitter == null || !builder.transmitter.matches("https?://.*")) {
            throw new OidcError("config", "transmitter must be an http(s) URL");
        }
        this.transmitter = builder.transmitter.replaceAll("/+$", "");
        this.onEnd = builder.onEnd;
        this.tls = builder.tls == null ? Map.of() : builder.tls;
        refuseThePepKey(builder.relyingParty, this.tls);
        this.headers = builder.headers;
        this.transport = builder.transport;
        this.relyingParty = builder.relyingParty;
        List<String> events = new ArrayList<>(builder.eventsRequested == null ? Events.DEFAULT_EVENTS_REQUESTED : builder.eventsRequested);
        // An event the application names in endOn is one it wants delivered.
        // Only an explicit endOn adds to the list: the default ending events
        // are all requested already, so a default stream does not change.
        if (builder.endOn != null) for (String event : builder.endOn) if (!events.contains(event)) events.add(event);
        Pep pep = pepWantingEvents(builder.relyingParty);
        if (pep != null && !events.contains(Pep.POLICIES_CHANGED_EVENT)) events.add(Pep.POLICIES_CHANGED_EVENT);
        this.eventsRequested = List.copyOf(events);
        this.endOn = List.copyOf(builder.endOn == null ? Events.DEFAULT_ENDING_EVENTS : builder.endOn);
        this.description = builder.description;
        this.pollIntervalMs = checkedInterval(builder.pollIntervalMs);
        this.maxEvents = checkedMaxEvents(builder.maxEvents);
        this.log = builder.log == null ? new PrintLog() : builder.log;
        java.util.function.LongSupplier clock = builder.clock == null ? System::currentTimeMillis : builder.clock;
        this.retries = new RevocationRetries(MAX_RETRIES, clock, this.log);
        if (builder.revocationSkewSec < 0) throw new OidcError("config", "revocationClockSkewSec must not be negative");
        this.revocationSkewMs = builder.revocationSkewSec * 1000;
        this.onError = builder.onError;
        this.addSubjects = builder.addSubjects && !subjectsConfiguredOff(builder.relyingParty);
        this.index = builder.index == null ? new MemorySessionIndex() : builder.index;
        if (pep != null) {
            // The SET was verified like every other before a handler sees it.
            // The PEP treats the event as a hint and pulls with its own token.
            on(Pep.POLICIES_CHANGED_EVENT, event -> {
                Object payload = event.get("payload");
                pep.onPolicyEvent(Jsons.MAPPER.valueToTree(payload == null ? Map.of() : payload));
            });
        }
    }

    /**
     * The TLS client key is one of the application's keys, and the PEP needs
     * a key of its own, as {@code PepWiring} holds for the
     * {@code private_key_jwt} and DPoP keys.
     */
    private static void refuseThePepKey(RelyingParty relyingParty, Map<String, String> tls) {
        Pep pep = relyingParty == null ? null : relyingParty.pep();
        String key = tls.get("key");
        if (pep == null || key == null || key.isEmpty()) return;
        String thumb = pep.keyThumbprint();
        if (thumb != null && thumb.equals(SigningKey.pemThumbprint(key))) {
            throw new OidcError("config", "pep.assertionKey is the Shared Signals TLS client key; the PEP needs a key of its own");
        }
    }

    /** The event types this receiver asks its stream for. */
    public List<String> eventsRequested() {
        return eventsRequested;
    }

    public static Builder builder(String transmitter, BiConsumer<List<String>, Map<String, Object>> onEnd) {
        return new Builder(transmitter, onEnd);
    }

    public Map<String, Object> stream() {
        return stream;
    }

    public void track(Map<String, ?> session) {
        Map<String, Object> previous = index.add(session);
        // Inline, on the caller's thread, never retried. A refusal does not fail sign-in.
        try {
            if (previous != null) subjectGone(previous);
            subjectAdded(session);
        } catch (RuntimeException err) {
            Caught.error(err);
            note("ssf: Add Subject failed: " + err);
        }
    }

    public void untrack(String localId) {
        Map<String, Object> gone = index.take(localId);
        if (gone == null) return;
        try {
            subjectGone(gone);
        } catch (RuntimeException err) {
            Caught.error(err);
            note("ssf: Remove Subject failed: " + err);
        }
    }

    public SignalsReceiver on(String eventType, Consumer<Map<String, Object>> handler) {
        handlers.computeIfAbsent(eventType, key -> new java.util.concurrent.CopyOnWriteArrayList<>()).add(handler);
        return this;
    }

    public void start() {
        synchronized (lifecycle) {
            startHeld();
        }
    }

    private void startHeld() {
        if (running) return;
        config = discover();
        jwks(true);
        stream = ensureStream();
        Map<String, Object> delivery = map(stream.get("delivery"));
        if (delivery == null || !(delivery.get("endpoint_url") instanceof String)) {
            throw new OidcError("ssf", "the stream has no poll endpoint_url");
        }
        running = true;
        rememberPepStream(stream);
        reportPep(pepStream);
        // A stream that names subjects carries only events about them.
        // pep-policies-changed is about the application, so it is named too, and never removed.
        applicationAdded();
        for (Map<String, Object> session : index.live()) subjectAdded(session);
        List<?> delivered = stream.get("events_delivered") instanceof List<?> items ? items : List.of();
        log.info("ssf: polling stream " + stream.get("stream_id") + " at " + delivery.get("endpoint_url") + ", delivering " + delivered.size() + " event type(s)");
        try {
            loopThread = threads.apply(this::loop, "ssf-poll");
            loopThread.setDaemon(true);
            loopThread.start();
        } catch (Throwable err) {
            // No loop runs: the receiver is not running.
            running = false;
            reportPep(EventStream.DOWN);
            loopThread = null;
            Caught.error(err);
            throw err;
        }
    }

    public void stop() {
        synchronized (lifecycle) {
            running = false;
        }
        reportPep(EventStream.DOWN);
        Thread thread = loopThread;
        if (thread != null && thread != Thread.currentThread()) {
            thread.interrupt();
            try {
                thread.join(20_000);
            } catch (InterruptedException err) {
                Caught.error(err);
                Thread.currentThread().interrupt();
            }
            if (loopThread == thread) loopThread = null;
        }
    }

    /**
     * Whether the poll loop is running: true from {@link #start()} until {@link #stop()},
     * an interrupt of the loop, or a {@link VirtualMachineError} in a poll.
     *
     * @return true while the receiver polls
     */
    public boolean isRunning() {
        return running;
    }

    /** The smallest poll interval a receiver accepts, in milliseconds. */
    public static final long MIN_POLL_INTERVAL_MS = 1;

    /** The shortest pause after a failed poll, in milliseconds. */
    static final long MIN_ERROR_BACKOFF_MS = 1000;

    private static int checkedMaxEvents(int maxEvents) {
        if (maxEvents < 1) throw new OidcError("config", "maxEvents is " + maxEvents + "; it must be at least 1");
        return maxEvents;
    }

    /**
     * Makes the receiver's threads: the loop ({@code ssf-poll}) and each poll ({@code ssf-poll-once}).
     * Package-private so a test can make thread creation fail.
     */
    BiFunction<Runnable, String, Thread> threads = Thread::new;

    private static long checkedInterval(long pollIntervalMs) {
        if (pollIntervalMs < MIN_POLL_INTERVAL_MS) {
            throw new OidcError("config", "pollIntervalMs is " + pollIntervalMs + "; it must be at least " + MIN_POLL_INTERVAL_MS);
        }
        return pollIntervalMs;
    }

    public boolean pollOnce() {
        Inflight current;
        synchronized (lock) {
            if (inflight == null || inflight.done.isDone()) {
                inflight = new Inflight();
                Inflight mine = inflight;
                try {
                    Thread worker = threads.apply(() -> {
                        try {
                            boolean more = pollNow();
                            mine.done.complete(more);
                            reportPep(pepStream);
                        } catch (VirtualMachineError err) {
                            // The receiver stops: running false, the stream down, then the
                            // original error to every waiter and out of this thread.
                            running = false;
                            reportPep(EventStream.DOWN);
                            mine.done.completeExceptionally(err);
                            Caught.error(err);
                            throw err;
                        } catch (Throwable err) {
                            // Anything else, a checked exception thrown sneakily included:
                            // the waiters get it first, whatever reporting it does next.
                            mine.done.completeExceptionally(err);
                            Caught.error(err);
                            reportPep(EventStream.DOWN);
                        } finally {
                            if (!mine.done.isDone()) mine.done.completeExceptionally(new OidcError("ssf", "the poll ended without an answer"));
                        }
                    }, "ssf-poll-once");
                    worker.setDaemon(true);
                    worker.start();
                } catch (VirtualMachineError err) {
                    // No worker runs this poll, and the receiver stops: running false, the
                    // stream down, then the error to anyone who joined, and no poll in flight.
                    running = false;
                    reportPep(EventStream.DOWN);
                    mine.done.completeExceptionally(err);
                    inflight = null;
                    Caught.error(err);
                    throw err;
                } catch (Throwable err) {
                    // No worker runs this poll: nobody may wait on it.
                    mine.done.completeExceptionally(err);
                    inflight = null;
                    reportPep(EventStream.DOWN);
                    Caught.error(err);
                    throw err;
                }
            }
            current = inflight;
        }
        try {
            return current.done.join();
        } catch (CompletionException err) {
            Caught.error(err);
            Throwable cause = err.getCause() == null ? err : err.getCause();
            if (cause instanceof RuntimeException runtime) throw runtime;
            if (cause instanceof Error error) throw error;
            throw new OidcError("ssf", String.valueOf(cause), cause);
        }
    }

    private void loop() {
        while (running && !Thread.currentThread().isInterrupted()) {
            long delay = pollIntervalMs;
            try {
                if (pollOnce()) delay = 0;
            } catch (VirtualMachineError err) {
                // The one kind the loop does not survive: stop, say so, and let it through.
                running = false;
                reportPep(EventStream.DOWN);
                Caught.error(err);
                log.error("ssf: the poll loop stopped: " + err);
                throw err;
            } catch (Throwable err) {
                // Any other failure, an Error from a handler included: back off and poll again.
                Caught.warn(err);
                log.warn("ssf: poll failed: " + err);
                delay = Math.max(MIN_ERROR_BACKOFF_MS, Math.min(pollIntervalMs * 4, 60_000));
            }
            if (!running) return;
            if (delay <= 0) continue;
            try {
                Thread.sleep(delay);
            } catch (InterruptedException err) {
                Thread.currentThread().interrupt();
                running = false;
                reportPep(EventStream.DOWN);
                Caught.warn(err);
                return;
            } catch (RuntimeException err) {
                // Not reachable with a checked interval; still never let the sleep end the loop.
                Caught.warn(err);
                log.warn("ssf: the poll pause failed: " + err);
            }
        }
        // Left on an interrupt that arrived while a poll ran: the receiver stops the same way.
        if (running) {
            running = false;
            reportPep(EventStream.DOWN);
        }
    }

    private boolean pollNow() {
        String url = String.valueOf(map(stream.get("delivery")).get("endpoint_url"));
        List<String> pendingAck;
        Map<String, Object> pendingErrs;
        synchronized (ack) {
            pendingAck = new ArrayList<>(ack);
            ack.clear();
            pendingErrs = new LinkedHashMap<>(errs);
            errs.clear();
        }
        applyRetries();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("maxEvents", maxEvents);
        body.put("returnImmediately", true);
        if (!pendingAck.isEmpty()) body.put("ack", pendingAck);
        if (!pendingErrs.isEmpty()) body.put("setErrs", pendingErrs);
        Answer answer;
        try {
            answer = call("POST", url, body);
        } catch (Throwable err) {
            // The acknowledgements were not delivered: send them with the next poll.
            restore(pendingAck, pendingErrs);
            throw err;
        }
        if (answer.status != 200) {
            restore(pendingAck, pendingErrs);
            throw new OidcError("ssf", "the poll answered " + answer.status + ": " + clip(answer.json));
        }
        Map<String, Object> payload = map(answer.json);
        if (payload == null) payload = Map.of();
        Map<String, Object> sets = map(payload.get("sets"));
        if (sets == null) sets = Map.of();
        int progressed = 0;
        for (Map.Entry<String, Object> entry : sets.entrySet()) {
            String jti = entry.getKey();
            try {
                handle(jti, String.valueOf(entry.getValue()));
                synchronized (ack) {
                    ack.add(jti);
                    errs.remove(jti);
                }
                progressed++;
                forgetRedelivery(jti);
            } catch (Redeliver later) {
                Caught.warn(later);
                List<RevocationRetries.Retry> atFirst = new ArrayList<>();
                long firstFailed = redeliveryExhaustedSince(jti, later.iatMs, later.unapplied, atFirst);
                if (firstFailed >= 0) {
                    // Bounded: MAX_REDELIVERY_AGE_MS after its first failure
                    // here (or once its iat is that old), the SET is refused,
                    // so it stops coming back. Its revocation is not lost: it is kept
                    // here and applied again at every poll.
                    List<String> types = new ArrayList<>();
                    for (RevocationRetries.Retry retry : later.unapplied) types.add(retry.eventType());
                    Throwable cause = later.getCause();
                    log.error("ssf-redelivery-limit: SET " + jti + " (" + String.join(", ", types)
                            + ") could not be applied within " + (MAX_REDELIVERY_AGE_MS / 60_000) + " minutes and is refused; its revocation"
                            + " is kept and retried at every poll: " + (cause == null ? "unknown" : cause.getClass().getName()));
                    // The bound is the earlier of the SET's iat and when it
                    // first failed here (each plus the skew): a provider
                    // clock far ahead cannot widen it past the arrival.
                    long arrivalBound = boundAt(firstFailed);
                    List<RevocationRetries.Retry> kept = new ArrayList<>();
                    // The sessions this process could not open are the ones
                    // captured at the SET's first failure (none when that
                    // failure was forgotten): only those sign-ins go.
                    for (RevocationRetries.Retry retry : later.unapplied) {
                        com.iyasec.oidc.RelyingParty.UnreadableSessions captured = new com.iyasec.oidc.RelyingParty.UnreadableSessions();
                        for (RevocationRetries.Retry first : atFirst) {
                            if (first.key().equals(retry.key()) && first.captured() != null) {
                                captured = com.iyasec.oidc.RelyingParty.UnreadableSessions.union(captured, first.captured());
                            }
                        }
                        kept.add(new RevocationRetries.Retry(retry.eventType(), retry.subject(), retry.since(),
                                Math.min(retry.issuedAtMs(), arrivalBound), captured));
                    }
                    retries.keep(kept);
                    Map<String, Object> problem = new LinkedHashMap<>();
                    problem.put("err", "invalid_request");
                    problem.put("description", "the receiver could not apply this event");
                    synchronized (ack) {
                        errs.put(jti, problem);
                    }
                    progressed++;
                    forgetRedelivery(jti);
                } else {
                    // Neither acknowledged nor refused: the transmitter sends it again.
                    log.warn("ssf: SET " + jti + " is left for redelivery");
                }
            } catch (VirtualMachineError err) {
                throw err;
            } catch (Throwable err) {
                Caught.warn(err);
                log.warn("ssf: SET " + jti + " refused: " + err);
                String code = err instanceof OidcError oidc && "signature".equals(oidc.code) ? "invalid_key" : "invalid_request";
                Map<String, Object> problem = new LinkedHashMap<>();
                problem.put("err", code);
                problem.put("description", String.valueOf(err.getMessage() == null ? err : err.getMessage()));
                synchronized (ack) {
                    if (!ack.contains(jti)) errs.put(jti, problem);
                }
                progressed++;
            }
        }
        // A batch of SETs left for redelivery made no progress: polling again
        // at once would fetch the same batch, so wait for the interval.
        if (!sets.isEmpty() && progressed == 0) return false;
        return payload.get("moreAvailable") == Boolean.TRUE;
    }

    private void restore(List<String> pendingAck, Map<String, Object> pendingErrs) {
        synchronized (ack) {
            Set<String> newer = new LinkedHashSet<>(pendingAck);
            newer.addAll(ack);
            ack.clear();
            ack.addAll(newer);
            pendingErrs.forEach((jti, problem) -> {
                if (!ack.contains(jti)) errs.putIfAbsent(jti, problem);
            });
        }
    }

    private void handle(String jti, String token) {
        Map<String, Object> verified;
        try {
            verified = SecEvent.verifyCompactJws(token, jwks(false));
        } catch (OidcError err) {
            if (!"signature".equals(err.code) || err.getMessage() == null || !REFRESH_KEYS.matcher(err.getMessage()).find()) throw err;
            verified = SecEvent.verifyCompactJws(token, jwks(true));
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> header = (Map<String, Object>) verified.get("header");
        @SuppressWarnings("unchecked")
        Map<String, Object> payload = (Map<String, Object>) verified.get("payload");
        if (header.get("typ") != null && !"secevent+jwt".equalsIgnoreCase(String.valueOf(header.get("typ")))) {
            throw new OidcError("validation", "the SET's typ is " + header.get("typ"));
        }
        if (!String.valueOf(config.get("issuer")).equals(payload.get("iss"))) {
            throw new OidcError("validation", "the SET was issued by " + payload.get("iss") + ", not " + config.get("issuer"));
        }
        List<String> want = strings(stream.get("aud"));
        List<String> aud = strings(payload.get("aud"));
        if (!want.isEmpty() && aud.stream().noneMatch(want::contains)) {
            throw new OidcError("validation", "the SET is for " + String.join(", ", aud) + ", not this stream");
        }
        if (payload.get("jti") != null && !jti.equals(payload.get("jti"))) {
            throw new OidcError("validation", "the SET's jti is not the one it was delivered under");
        }
        Map<String, Object> events = map(payload.get("events"));
        if (events == null || events.isEmpty()) throw new OidcError("validation", "the SET carries no events");
        List<RevocationRetries.Retry> unapplied = new ArrayList<>();
        long issuedAtMs = revocationBound(payload.get("iat"));
        Throwable unappliedCause = null;
        for (Map.Entry<String, Object> entry : events.entrySet()) {
            String eventType = entry.getKey();
            Map<String, Object> eventBody = map(entry.getValue());
            Object subId = payload.get("sub_id") != null ? payload.get("sub_id") : (eventBody == null ? null : eventBody.get("subject"));
            Map<String, Object> subject = Events.subjectOf(subId, String.valueOf(config.get("issuer")));
            List<String> sessions = sessionsFor(eventType, subject);
            boolean ends = endOn.contains(eventType) && !sessions.isEmpty();
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("type", eventType);
            event.put("payload", eventBody == null ? Map.of() : eventBody);
            event.put("subject", subject);
            event.put("jti", jti);
            event.put("sessions", sessions);
            event.put("ended", ends);
            if (payload.get("iat") instanceof Number iat) event.put("iat", iat);
            if (payload.get("txn") instanceof String txn) event.put("txn", txn);
            if (ends) {
                try {
                    onEnd.accept(sessions, event);
                } catch (VirtualMachineError err) {
                    throw err;
                } catch (Throwable err) {
                    Caught.error(err);
                    log.error("ssf: onEndSessions threw for " + eventType + " (the SET's outcome does not depend on it, SET " + jti + "): " + err);
                    event.put("ended", false);
                }
                // Out of this process's index whether or not the callback
                // threw: the event ends them, and the cache removal below
                // runs either way.
                for (String localId : sessions) {
                    Map<String, Object> gone = index.take(localId);
                    if (gone != null) subjectGone(gone);
                }
            }
            if (relyingParty != null && Events.CACHE_REVOKING_EVENTS.contains(eventType)) {
                com.iyasec.oidc.RelyingParty.UnreadableSessions unreadable = new com.iyasec.oidc.RelyingParty.UnreadableSessions();
                try {
                    event.put("cacheRemoved", revokeCached(eventType, subject, sessions, true, Long.MAX_VALUE, null, unreadable));
                } catch (Redeliver later) {
                    // The handlers still run now; the redelivery runs them
                    // again (delivery is at least once).
                    unapplied.add(new RevocationRetries.Retry(eventType, subject, retries.now(), issuedAtMs, unreadable));
                    unappliedCause = later.getCause();
                    event.put("cacheRemoved", 0);
                }
            }
            List<Consumer<Map<String, Object>>> called = new ArrayList<>();
            if (handlers.get(eventType) != null) called.addAll(handlers.get(eventType));
            if (handlers.get("*") != null) called.addAll(handlers.get("*"));
            for (Consumer<Map<String, Object>> handler : called) {
                try {
                    handler.accept(event);
                } catch (VirtualMachineError err) {
                    throw err;
                } catch (Throwable err) {
                    Caught.error(err);
                    log.error("ssf: a handler for " + eventType + " threw (the SET's outcome does not depend on it, SET " + jti + "): " + err);
                }
            }
        }
        if (!unapplied.isEmpty()) {
            long iatMs = payload.get("iat") instanceof Number iat && iat.longValue() >= 0 && iat.longValue() < Long.MAX_VALUE / 1000
                    ? iat.longValue() * 1000 : -1;
            throw new Redeliver(unappliedCause, unapplied, iatMs);
        }
    }

    /**
     * Removes the cached tokens an event revokes, through the relying
     * party's store: CAEP {@code session-revoked} by the provider session
     * when the subject names one, otherwise (and for every other revoking
     * event) every session of the person. The local sessions this
     * process's index matched go too. Returns how many entries went.
     */
    private int revokeCached(String eventType, Map<String, Object> subject, List<String> localIds, boolean loud, long createdAtOrBefore,
            com.iyasec.oidc.RelyingParty.UnreadableSessions captured, com.iyasec.oidc.RelyingParty.UnreadableSessions unreadable) {
        String sid = subject.get("idpSession") instanceof String text ? text : null;
        String person = subject.get("person") instanceof String text ? text : null;
        String email = subject.get("email") instanceof String text ? text : null;
        // The sessions this process's own index matched go first, whatever
        // happens to the store's index below. One that cannot be removed
        // now does not stop the others or the store's pass; the SET is left
        // for redelivery once, at the end. onEndSessions was told about all
        // of them before any was removed (handle()), so a redelivery that no
        // longer finds the ones already removed loses nothing.
        RuntimeException localFailure = null;
        for (String localId : localIds) {
            try {
                relyingParty.revokeCachedSession(localId, createdAtOrBefore, captured, unreadable);
            } catch (RuntimeException err) {
                Caught.warn(err);
                if (localFailure == null) localFailure = err;
            }
        }
        try {
            int removed;
            if (sid != null && Events.EVENT.get("sessionRevoked").equals(eventType)) {
                removed = relyingParty.revokeCachedSessions(null, sid, null, createdAtOrBefore, captured, unreadable);
            } else if (sid != null && person == null && email == null) {
                // An account-wide event naming only a provider session ends
                // every session of the people it belongs to: those this
                // process's own index knows, and those the store names.
                removed = relyingParty.revokeCachedSessionsOfOwners(sid, index.ownersOfIdpSession(sid), createdAtOrBefore,
                        captured, unreadable);
            } else {
                removed = relyingParty.revokeCachedSessions(person, null, email, createdAtOrBefore, captured, unreadable);
            }
            if (localFailure != null) throw localFailure;
            return removed;
        } catch (RuntimeException err) {
            // The store's index could not be read here (a key this process
            // does not hold yet, a provider that failed): the SET is left
            // unacknowledged, so the transmitter delivers it again.
            Caught.error(err);
            if (loud) log.error("ssf: removing the cached tokens for " + eventType + " failed, the SET is left for redelivery: " + err);
            throw new Redeliver(err, List.of());
        }
    }

    /** How long a SET is left for redelivery, from its first delivery, before it is refused. */
    public static final long MAX_REDELIVERY_AGE_MS = 15 * 60_000L;
    /** How many first failures are remembered, and how many evicted jti; package-private so a test can make it small. */
    int redeliveriesRemembered = 10_000;
    /** The jti evicted from {@link #redeliveries}: past the bound, never given a fresh window. Bounded the same way. */
    private final java.util.LinkedHashSet<String> evictedRedeliveries = new java.util.LinkedHashSet<>();
    /** jti to {attempts, first seen}; bounded, oldest first. */
    private final LinkedHashMap<String, long[]> redeliveries = new LinkedHashMap<>();
    /** jti to what its first failure could not apply, with the sessions it could not open then; bounded with {@link #redeliveries}. */
    private final java.util.HashMap<String, List<RevocationRetries.Retry>> firstUnapplied = new java.util.HashMap<>();

    /**
     * Counts a failed delivery; at the limit, answers when the SET first
     * failed here, else -1. A jti whose first failure was evicted from the
     * bounded map is past the limit at once (its first failure is not known,
     * so now stands for it): it is never given a fresh window.
     */
    long redeliveryExhaustedSince(String jti, long iatMs) {
        return redeliveryExhaustedSince(jti, iatMs, List.of(), new ArrayList<>());
    }

    /**
     * As {@link #redeliveryExhaustedSince(String, long)}, remembering what
     * the first failure could not apply and handing it back in
     * {@code atFirst} (empty when that failure was forgotten).
     */
    long redeliveryExhaustedSince(String jti, long iatMs, List<RevocationRetries.Retry> unapplied,
            List<RevocationRetries.Retry> atFirst) {
        long now = retries.now();
        synchronized (redeliveries) {
            if (evictedRedeliveries.remove(jti)) return now;
            // The capture is the first failure's, unless that one could not
            // read the lists: then the first delivery that could takes its place.
            List<RevocationRetries.Retry> before = firstUnapplied.get(jti);
            if (!redeliveries.containsKey(jti) || (before != null && !allListed(before) && allListed(unapplied))) {
                firstUnapplied.put(jti, List.copyOf(unapplied));
            }
            long[] seen = redeliveries.computeIfAbsent(jti, key -> new long[] {0, now});
            seen[0]++;
            List<RevocationRetries.Retry> first = firstUnapplied.get(jti);
            if (first != null) atFirst.addAll(first);
            while (redeliveries.size() > redeliveriesRemembered) {
                String oldest = redeliveries.keySet().iterator().next();
                redeliveries.remove(oldest);
                firstUnapplied.remove(oldest);
                evictedRedeliveries.add(oldest);
                while (evictedRedeliveries.size() > redeliveriesRemembered) {
                    evictedRedeliveries.remove(evictedRedeliveries.iterator().next());
                }
            }
            // The SET's own age is a floor: one whose first failure here was
            // forgotten altogether (evicted from both bounded maps) is still
            // past the bound once its iat is older than it.
            boolean old = iatMs >= 0 && now - iatMs > MAX_REDELIVERY_AGE_MS;
            return old || now - seen[1] >= MAX_REDELIVERY_AGE_MS ? seen[1] : -1;
        }
    }

    private static boolean allListed(List<RevocationRetries.Retry> unapplied) {
        for (RevocationRetries.Retry retry : unapplied) {
            if (retry.captured() == null || !retry.captured().listed()) return false;
        }
        return true;
    }

    private void forgetRedelivery(String jti) {
        synchronized (redeliveries) {
            redeliveries.remove(jti);
            firstUnapplied.remove(jti);
        }
    }

    /** How far a provider's clock may be ahead of this one, by default, for a revocation applied late. */
    public static final long DEFAULT_REVOCATION_SKEW_SEC = 60;
    private final long revocationSkewMs;

    /**
     * The latest creation time a revocation applied late removes: the end
     * of the SET's {@code iat} second plus the allowed skew, so a session
     * signed in just before the event on a clock behind the provider's is
     * still covered. Without an {@code iat}, now on this receiver's clock
     * (the system clock unless one was given) plus the skew. Clamped, never
     * overflowing.
     */
    long revocationBound(Object iat) {
        try {
            long base = iat instanceof Number seconds
                    ? Math.addExact(Math.multiplyExact(Math.max(0, seconds.longValue()), 1000L), 999L)
                    : retries.now();
            return boundAt(base);
        } catch (ArithmeticException overflow) {
            Caught.warn(overflow);
            return Long.MAX_VALUE;
        }
    }

    /** A time plus the allowed skew, clamped. */
    private long boundAt(long millis) {
        try {
            return Math.addExact(millis, revocationSkewMs);
        } catch (ArithmeticException overflow) {
            Caught.warn(overflow);
            return Long.MAX_VALUE;
        }
    }

    /** At most this many revocations wait to be applied again; the oldest goes first. */
    public static final int MAX_RETRIES = 10_000;
    /** How long a retry is kept when the cache has no absolute lifetime: the default lifetime. */
    private static final long RETRY_FALLBACK_MS = 30L * 24 * 3600 * 1000;

    /** Applies the revocations kept for retry again; each poll calls it. */
    private void applyRetries() {
        if (relyingParty == null) return;
        long keep = relyingParty.cacheAbsoluteLifetimeSec() > 0 ? relyingParty.cacheAbsoluteLifetimeSec() * 1000 : RETRY_FALLBACK_MS;
        retries.apply(keep, retry -> {
            try {
                // Past the bound: of the sessions this process cannot open,
                // only those captured at the first failure go.
                revokeCached(retry.eventType(), retry.subject(), List.of(), false, retry.issuedAtMs(),
                        retry.captured() == null ? new com.iyasec.oidc.RelyingParty.UnreadableSessions() : retry.captured(), null);
                return true;
            } catch (Redeliver later) {
                Caught.warn(later);
                return false;
            }
        });
    }

    /** How many revocations of cached sessions wait to be applied again. */
    public int retriesPending() {
        return retries.size();
    }

    /** A SET that was verified and could not be acted on yet: neither acknowledged nor refused. */
    static final class Redeliver extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final transient List<RevocationRetries.Retry> unapplied;
        /** The SET's iat in epoch milliseconds, or -1. */
        final long iatMs;

        Redeliver(Throwable cause, List<RevocationRetries.Retry> unapplied) {
            this(cause, unapplied, -1);
        }

        Redeliver(Throwable cause, List<RevocationRetries.Retry> unapplied, long iatMs) {
            super("left for redelivery", cause);
            this.unapplied = unapplied;
            this.iatMs = iatMs;
        }
    }

    /**
     * The local sessions an event names. Only CAEP {@code session-revoked}
     * is narrowed to the provider session its subject names; an
     * account-wide event ends every session of the person (by person, then
     * email), even when its subject also names a provider session. A
     * subject that names only a provider session ends every session of the
     * people that session's sign-ins belong to, and only that session's
     * sign-ins when none is known.
     */
    private List<String> sessionsFor(String eventType, Map<String, Object> subject) {
        if (Events.EVENT.get("verification").equals(eventType) || Events.EVENT.get("streamUpdated").equals(eventType)) return List.of();
        String idp = subject.get("idpSession") instanceof String text ? text : null;
        if (idp != null && Events.EVENT.get("sessionRevoked").equals(eventType)) return index.byIdpSession(idp);
        if (subject.get("person") instanceof String person) return index.byPerson(person);
        if (subject.get("email") instanceof String email) return index.byEmail(email);
        if (idp != null) {
            java.util.Set<String> found = new java.util.LinkedHashSet<>(index.byIdpSession(idp));
            for (String owner : index.ownersOfIdpSession(idp)) found.addAll(index.byPerson(owner));
            return new ArrayList<>(found);
        }
        return List.of();
    }

    public void verify(String state) {
        Object endpoint = config == null ? null : config.get("verification_endpoint");
        if (!(endpoint instanceof String url)) throw new OidcError("ssf", "the transmitter publishes no verification_endpoint");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", stream.get("stream_id"));
        if (state != null && !state.isEmpty()) body.put("state", state);
        Answer answer = call("POST", url, body);
        if (answer.status != 200 && answer.status != 204) throw new OidcError("ssf", "verification answered " + answer.status);
    }

    private Map<String, Object> discover() {
        List<String> urls = Discovery.wellKnownUrls(transmitter, "ssf-configuration");
        OidcError last = new OidcError("ssf", "no transmitter configuration at " + String.join(" or ", urls));
        for (int i = 0; i < urls.size(); i++) {
            String url = urls.get(i);
            Answer answer = call("GET", url, null);
            Map<String, Object> doc = map(answer.json);
            if (answer.status == 404 && i < urls.size() - 1) continue;
            if (answer.status != 200 || doc == null || !text(doc.get("configuration_endpoint")) || !text(doc.get("jwks_uri"))) {
                last = new OidcError("ssf", url + " answered " + answer.status + " without a usable transmitter configuration");
                continue;
            }
            if (doc.get("delivery_methods_supported") instanceof List<?> methods && !methods.isEmpty() && !methods.contains(POLL_METHOD)) {
                throw new OidcError("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
            }
            return doc;
        }
        throw last;
    }

    private List<Map<String, Object>> jwks(boolean force) {
        if (!force && keys != null && !keys.isEmpty() && (System.currentTimeMillis() / 1000.0) - keysAt < 3600) return keys;
        Answer answer = call("GET", String.valueOf(config.get("jwks_uri")), null);
        List<Object> raw = map(answer.json) == null ? null : list(map(answer.json).get("keys"));
        if (answer.status != 200 || raw == null) throw new OidcError("ssf", "the transmitter's JWKS answered " + answer.status);
        List<Map<String, Object>> parsed = new ArrayList<>();
        for (Object item : raw) {
            Map<String, Object> jwk = map(item);
            if (jwk != null) parsed.add(jwk);
        }
        keys = parsed;
        keysAt = System.currentTimeMillis() / 1000;
        return keys;
    }

    private Map<String, Object> ensureStream() {
        String endpoint = String.valueOf(config.get("configuration_endpoint"));
        Answer listed = call("GET", endpoint, null);
        if (listed.status == 200) {
            List<Object> all = list(listed.json);
            if (all == null) all = listed.json == null ? List.of() : List.of(listed.json);
            for (Object item : all) {
                Map<String, Object> candidate = map(item);
                Map<String, Object> delivery = candidate == null ? null : map(candidate.get("delivery"));
                if (candidate != null && delivery != null && POLL_METHOD.equals(delivery.get("method")) && text(candidate.get("stream_id"))) {
                    return withRequestedEvents(candidate, endpoint);
                }
            }
        } else if (listed.status != 404) {
            throw new OidcError("ssf", "listing the streams at " + endpoint + " answered " + listed.status + ": " + clip(listed.json));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("delivery", Map.of("method", POLL_METHOD));
        body.put("events_requested", eventsRequested);
        if (description != null && !description.isEmpty()) body.put("description", description);
        Answer created = call("POST", endpoint, body);
        Map<String, Object> stream = map(created.json);
        if ((created.status != 200 && created.status != 201) || stream == null || !text(stream.get("stream_id"))) {
            throw new OidcError("ssf", "creating a stream at " + endpoint + " answered " + created.status + ": " + clip(created.json));
        }
        return stream;
    }

    /**
     * A reused stream can predate an event type this receiver asks for now.
     * PATCH merges the missing types in. A refusal is reported and the
     * receiver still starts.
     */
    private Map<String, Object> withRequestedEvents(Map<String, Object> stream, String endpoint) {
        List<String> requested = stringsOrNull(stream.get("events_requested"));
        if (requested == null) requested = stringsOrNull(stream.get("events_delivered"));
        if (requested == null) return stream;
        List<String> missing = new ArrayList<>();
        for (String event : eventsRequested) if (!requested.contains(event)) missing.add(event);
        if (missing.isEmpty()) return stream;
        List<String> merged = new ArrayList<>(requested);
        merged.addAll(missing);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", stream.get("stream_id"));
        body.put("events_requested", merged);
        try {
            Answer updated = call("PATCH", endpoint, body);
            Map<String, Object> parsed = map(updated.json);
            if (updated.status == 200 && parsed != null && String.valueOf(stream.get("stream_id")).equals(String.valueOf(parsed.get("stream_id")))) {
                if (parsed.get("delivery") == null && stream.get("delivery") != null) parsed.put("delivery", stream.get("delivery"));
                return parsed;
            }
            note("ssf: adding " + String.join(", ", missing) + " to stream " + stream.get("stream_id") + " answered " + updated.status + ": " + clip(updated.json));
        } catch (RuntimeException err) {
            Caught.error(err);
            note("ssf: adding " + String.join(", ", missing) + " to stream " + stream.get("stream_id") + " failed: " + err);
        }
        return stream;
    }

    private void rememberPepStream(Map<String, Object> stream) {
        if (pepWantingEvents(relyingParty) == null) return;
        Boolean delivered = containsEvent(stream.get("events_delivered"));
        Boolean requested = containsEvent(stream.get("events_requested"));
        boolean carried = delivered != null ? delivered : requested == null || requested;
        pepStream = carried ? EventStream.REQUESTED : EventStream.EXCLUDED;
    }

    private Boolean containsEvent(Object list) {
        if (!(list instanceof List<?> items)) return null;
        for (Object item : items) if (Pep.POLICIES_CHANGED_EVENT.equals(String.valueOf(item))) return true;
        return false;
    }

    private void reportPep(EventStream state) {
        Pep pep = pepWantingEvents(relyingParty);
        if (pep == null || state == null) return;
        try {
            pep.setEventStream(state);
        } catch (RuntimeException err) {
            Caught.error(err);
            note("ssf: reporting the PEP's stream failed: " + err);
        }
    }

    private static Pep pepWantingEvents(RelyingParty party) {
        if (party == null || party.pep() == null || !PepWiring.wantsEvents(party.pep())) return null;
        return party.pep();
    }

    private static boolean subjectsConfiguredOff(RelyingParty party) {
        if (party == null) return false;
        Map<String, Object> ssf = Jsons.map(party.config().get("ssf"));
        return ssf != null && ssf.get("addSubjects") == Boolean.FALSE;
    }

    private void applicationAdded() {
        Pep pep = pepWantingEvents(relyingParty);
        if (!addSubjects || pep == null) return;
        String application = pep.config().application;
        if (application == null || application.isEmpty()) return;
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("format", "opaque");
        subject.put("id", application);
        String[] where = subjectEndpoint("add_subject_endpoint");
        if (where == null) return;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", where[1]);
        body.put("subject", subject);
        body.put("verified", true);
        subjectCall(where[0], body, "Add Subject (opaque) for the application on stream " + where[1]);
    }

    private void subjectAdded(Map<String, ?> session) {
        if (!addSubjects) return;
        synchronized (added) {
            subjectAddedHeld(session);
        }
    }

    private void subjectAddedHeld(Map<String, ?> session) {
        // track() adds to the index before it takes this lock, so an untrack()
        // of the same sign-in can run in between; its Remove Subject found
        // nothing to remove, and adding the subject now would follow a person
        // nobody is signed in as.
        Object localId = session.get("localId");
        if (localId != null && !index.contains(String.valueOf(localId))) return;
        String[] where = subjectEndpoint("add_subject_endpoint");
        if (where == null) return;
        Map<String, Object> subject = subjectOfSession(session);
        if (subject == null) return;
        String key = Jsons.write(subject);
        if (added.contains(key)) return;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", where[1]);
        body.put("subject", subject);
        // The person comes from an ID token this library verified.
        body.put("verified", true);
        String format = String.valueOf(subject.get("format"));
        if (subjectCall(where[0], body, "Add Subject (" + format + ") for a signed-in person on stream " + where[1])) {
            added.add(key);
        }
    }

    private void subjectGone(Map<String, ?> session) {
        if (!addSubjects) return;
        synchronized (added) {
            subjectGoneHeld(session);
        }
    }

    private void subjectGoneHeld(Map<String, ?> session) {
        Map<String, Object> subject = subjectOfSession(session);
        if (subject == null) return;
        String key = Jsons.write(subject);
        if (!added.contains(key)) return;
        for (Map<String, Object> other : index.live()) {
            Map<String, Object> still = subjectOfSession(other);
            if (still != null && key.equals(Jsons.write(still))) return;
        }
        String[] where = subjectEndpoint("remove_subject_endpoint");
        if (where == null) return;
        if (!added.remove(key)) return;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", where[1]);
        body.put("subject", subject);
        String format = String.valueOf(subject.get("format"));
        subjectCall(where[0], body, "Remove Subject (" + format + ") for a signed-out person on stream " + where[1]);
    }

    /** The endpoint and the stream id, while the receiver runs and both are known. */
    private String[] subjectEndpoint(String name) {
        if (!running || config == null || stream == null) return null;
        Object endpoint = config.get(name);
        Object streamId = stream.get("stream_id");
        if (!(endpoint instanceof String url) || url.isEmpty() || !text(streamId)) return null;
        return new String[] {url, String.valueOf(streamId)};
    }

    /**
     * {@code iss_sub} with the transmitter's issuer when the person is known,
     * else {@code email}. Null before the transmitter's configuration is known.
     */
    private Map<String, Object> subjectOfSession(Map<String, ?> session) {
        String issuer = config == null || config.get("issuer") == null ? "" : String.valueOf(config.get("issuer"));
        Object person = session.get("person");
        if (person instanceof String sub && !sub.isEmpty()) {
            if (issuer.isEmpty()) return null;
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("format", "iss_sub");
            subject.put("iss", issuer);
            subject.put("sub", sub);
            return subject;
        }
        // Add Subject uses the email the index lists: one the session says
        // is not verified is not listed, so it is not sent either.
        Object email = session.get("email");
        boolean unverified = session.containsKey("emailVerified") && !Boolean.TRUE.equals(session.get("emailVerified"));
        if (!unverified && email instanceof String text && !text.isEmpty()) {
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("format", "email");
            subject.put("email", text.toLowerCase());
            return subject;
        }
        return null;
    }

    /** One subject call. A refusal goes to {@code onError} and never fails sign-in. */
    private boolean subjectCall(String endpoint, Map<String, Object> body, String what) {
        try {
            Answer answer = call("POST", endpoint, body);
            if (answer.status == 200 || answer.status == 201 || answer.status == 204) return true;
            note("ssf: " + what + " answered " + answer.status + ": " + clip(answer.json));
        } catch (RuntimeException err) {
            Caught.error(err);
            note("ssf: " + what + " failed: " + err);
        }
        return false;
    }

    private void note(String line) {
        if (onError != null) {
            try {
                onError.accept(line);
            } catch (RuntimeException err) {
                Caught.error(err);
            }
            return;
        }
        log.warn(line);
    }

    private static List<String> stringsOrNull(Object value) {
        if (!(value instanceof List<?> items)) return null;
        List<String> out = new ArrayList<>();
        for (Object item : items) out.add(String.valueOf(item));
        return out;
    }

    private Answer call(String method, String url, Object body) {
        Map<String, String> requestHeaders = new LinkedHashMap<>();
        requestHeaders.put("accept", "application/json");
        if (headers != null) {
            Map<String, String> extra = headers.get();
            if (extra != null) requestHeaders.putAll(extra);
        }
        byte[] payload = null;
        if (body != null) {
            requestHeaders.put("content-type", "application/json");
            payload = Jsons.write(body).getBytes(StandardCharsets.UTF_8);
        }
        Http.Result answer = transport != null
                ? transport.send(method, url, requestHeaders, payload)
                : Http.send(url, method, requestHeaders, payload, tls, "ssf");
        Object parsed = null;
        if (answer.body() != null && !answer.body().isEmpty()) {
            try {
                parsed = Jsons.read(answer.body());
            } catch (IllegalArgumentException err) {
                Caught.error(err);
                parsed = answer.body();
            }
        }
        return new Answer(answer.status(), parsed);
    }

    private static String clip(Object value) {
        String text;
        try {
            text = Jsons.write(value);
        } catch (Exception err) {
            Caught.error(err);
            text = String.valueOf(value);
        }
        return text.length() > 300 ? text.substring(0, 300) : text;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        if (value instanceof Map<?, ?> raw) {
            Map<String, Object> out = new LinkedHashMap<>();
            raw.forEach((key, item) -> out.put(String.valueOf(key), item));
            return out;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object value) {
        return value instanceof List<?> raw ? (List<Object>) raw : null;
    }

    private static List<String> strings(Object value) {
        if (value instanceof List<?> items) {
            List<String> out = new ArrayList<>();
            for (Object item : items) out.add(String.valueOf(item));
            return out;
        }
        if (value == null) return List.of();
        return List.of(String.valueOf(value));
    }

    private static boolean text(Object value) {
        return value instanceof String string && !string.isEmpty();
    }

    /**
     * Sends one request to the transmitter. The relying party's
     * {@code transmitterTransport(scope)} is one: it presents a client
     * credentials token, with a DPoP proof when the token is DPoP-bound, and
     * answers a {@code use_dpop_nonce} challenge once.
     */
    @FunctionalInterface
    public interface Transport {
        /**
         * Sends the request.
         *
         * @param method the HTTP method
         * @param url the URL
         * @param headers the request headers ({@code accept}, {@code content-type}, and any the
         *        builder's {@code headers} supplier added)
         * @param body the body, or null
         * @return the answer
         */
        Http.Result send(String method, String url, Map<String, String> headers, byte[] body);
    }

    public interface Log {
        void info(String message);
        void warn(String message);
        void error(String message);
    }

    private static final class PrintLog implements Log {
        public void info(String message) { System.out.println(message); }
        public void warn(String message) { System.out.println(message); }
        public void error(String message) { System.out.println(message); }
    }

    private static final class Inflight {
        final CompletableFuture<Boolean> done = new CompletableFuture<>();
    }

    private record Answer(int status, Object json) {}

    public static final class Builder {
        private final String transmitter;
        private final BiConsumer<List<String>, Map<String, Object>> onEnd;
        private Map<String, String> tls;
        private Supplier<Map<String, String>> headers;
        private Transport transport;
        private RelyingParty relyingParty;
        private List<String> eventsRequested;
        private List<String> endOn;
        private MemorySessionIndex index;
        private String description;
        private long pollIntervalMs = 5000;
        private int maxEvents = 50;
        private java.util.function.LongSupplier clock;
        private long revocationSkewSec = DEFAULT_REVOCATION_SKEW_SEC;
        private Log log;
        private Consumer<String> onError;
        private boolean addSubjects = true;

        private Builder(String transmitter, BiConsumer<List<String>, Map<String, Object>> onEnd) {
            this.transmitter = transmitter;
            this.onEnd = onEnd;
        }

        public Builder tls(Map<String, String> tls) { this.tls = tls; return this; }
        public Builder headers(Supplier<Map<String, String>> headers) { this.headers = headers; return this; }

        /**
         * Sends every request to the transmitter through this transport
         * instead of a plain HTTP call. Use the relying party's
         * {@code transmitterTransport(scope)} so DPoP-bound tokens carry
         * proofs.
         *
         * @param transport the transport
         * @return this builder
         */
        public Builder transport(Transport transport) { this.transport = transport; return this; }

        /**
         * The relying party whose PEP this stream serves, and whose
         * configuration's {@code ssf.addSubjects} can turn Add Subject off.
         *
         * @param relyingParty the relying party
         * @return this builder
         */
        public Builder relyingParty(RelyingParty relyingParty) { this.relyingParty = relyingParty; return this; }

        public Builder eventsRequested(List<String> events) { this.eventsRequested = events; return this; }
        public Builder endOn(List<String> events) { this.endOn = events; return this; }
        public Builder sessionIndex(MemorySessionIndex index) { this.index = index; return this; }
        public Builder description(String description) { this.description = description; return this; }
        /**
         * The pause between polls, in milliseconds.
         *
         * @param pollIntervalMs at least {@link SignalsReceiver#MIN_POLL_INTERVAL_MS}
         * @return this builder
         * @throws OidcError ({@code config}) for a smaller value
         */
        public Builder pollIntervalMs(long pollIntervalMs) { this.pollIntervalMs = checkedInterval(pollIntervalMs); return this; }
        /**
         * The most SETs one poll asks for.
         *
         * @param maxEvents at least 1
         * @return this builder
         * @throws OidcError ({@code config}) for a smaller value
         */
        public Builder maxEvents(int maxEvents) { this.maxEvents = checkedMaxEvents(maxEvents); return this; }
        public Builder log(Log log) { this.log = log; return this; }
        /**
         * The clock, in epoch milliseconds, the redelivery bound and the retry
         * list are measured with; the system clock by default. For tests, and
         * for an application with a clock of its own.
         */
        public Builder clock(java.util.function.LongSupplier millis) { this.clock = millis; return this; }
        /**
         * How far the provider's clock may be ahead of this one, in seconds,
         * when a revocation is applied late: sessions created up to this long
         * after the SET's {@code iat} are removed too. Default
         * {@value SignalsReceiver#DEFAULT_REVOCATION_SKEW_SEC}.
         */
        public Builder revocationClockSkewSec(long seconds) { this.revocationSkewSec = seconds; return this; }

        /**
         * Where a failed subject call or a refused stream update is reported.
         * Unset, it is written with the receiver's log. A sign-in never fails
         * because of either.
         *
         * @param onError the reporter
         * @return this builder
         */
        public Builder onError(Consumer<String> onError) { this.onError = onError; return this; }

        /**
         * Add Subject and Remove Subject (SSF 1.0 sections 8.1.3.2 and
         * 8.1.3.3). Default on. {@code ssf.addSubjects: false} turns it off too.
         *
         * @param addSubjects whether to call them
         * @return this builder
         */
        public Builder addSubjects(boolean addSubjects) { this.addSubjects = addSubjects; return this; }

        public SignalsReceiver build() { return new SignalsReceiver(this); }
    }
}
