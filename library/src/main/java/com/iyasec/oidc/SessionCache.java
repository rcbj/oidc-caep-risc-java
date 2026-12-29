// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * The relying party's view of its {@link SessionStore} (docs/token-cache.md):
 * slots instead of session identifiers, sealed entries when there is a key
 * provider, the idle and absolute lifetimes checked at every read, and
 * compare-and-set for every write that follows a read. It holds no state of
 * its own beyond its settings, so two relying parties over one store see
 * the same sessions.
 *
 * <p>The secondary index (subject, provider session {@code sid}, email to the
 * sessions they hold) is kept in the same store, under slots of its own
 * namespaces, so a Shared Signals event received by one process removes
 * sessions signed in through another.
 */
final class SessionCache {
    static final String NS_SESSION = "oidc-session";
    static final String NS_SUBJECT = "oidc-session-by-sub";
    static final String NS_SID = "oidc-session-by-sid";
    static final String NS_EMAIL = "oidc-session-by-email";
    /** {@code lastUsedAt} is written back at most this often. */
    static final long TOUCH_MS = 60_000;
    /** The most sessions one index entry lists; the oldest goes first. */
    static final int MAX_INDEXED = 256;
    private static final int CAS_TRIES = 16;

    final SessionStore store;
    final CacheKeyProvider keys;
    private final long idleMs;
    private final long absoluteMs;
    private final LongSupplier clock;

    /**
     * One read: the slot, what the store held, the tokens in it, and the
     * provider session and email it is indexed under (null when unsealed).
     */
    record Entry(String slot, SessionTokens stored, SessionTokens tokens, String sid, String email) {
        @Override
        public String toString() {
            return "Entry[slot=" + slot + "]";
        }
    }

    SessionCache(SessionStore store, CacheKeyProvider keys, long idleSec, long absoluteSec, LongSupplier clock) {
        this.store = store;
        this.keys = keys;
        this.idleMs = idleSec * 1000;
        this.absoluteMs = absoluteSec * 1000;
        this.clock = clock;
    }

    String slot(String namespace, String id) {
        return CacheSeal.slot(keys, namespace, id);
    }

    long now() {
        return clock.getAsLong();
    }

    Entry read(String sessionId) {
        return readSlot(slot(NS_SESSION, sessionId));
    }

    /**
     * The live entry in a slot, or null. An entry that is not sound (a
     * changed byte, an envelope from another slot, a plaintext entry when
     * there is a key) and an expired one are removed and are no session.
     * An entry sealed under a key this provider cannot give now (a kid it
     * does not hold yet, a provider that failed) is no session for this
     * read and is KEPT: another process, or this one a moment later, can
     * open it.
     *
     * <p>An entry with no {@code createdAt} or {@code lastUsedAt} (written
     * by an earlier version, or by a store that dropped the two fields) is
     * stamped with now at once, so the lifetimes run from its first read.
     */
    Entry readSlot(String slot) {
        SessionTokens stored = store.get(slot);
        if (stored == null) return null;
        Map<String, Object> extra = new LinkedHashMap<>();
        SessionTokens tokens;
        try {
            tokens = decode(slot, stored, extra);
        } catch (CacheSeal.KeyUnavailable unavailable) {
            Caught.warn(unavailable);
            return null;
        }
        String sid = string(extra.get("sid"));
        String email = string(extra.get("email"));
        long now = now();
        if (tokens == null || expired(tokens, now)) {
            store.compareAndSet(slot, stored, null);
            return null;
        }
        boolean unstamped = tokens.createdAt() == 0 || tokens.lastUsedAt() == 0;
        if (unstamped || tokens.lastUsedAt() + TOUCH_MS <= now) {
            SessionTokens touched = tokens.withTimes(tokens.createdAt() == 0 ? now : tokens.createdAt(), now);
            SessionTokens next = encode(slot, touched, sid, email);
            // A lost race is someone else's newer write: keep what was read.
            if (store.compareAndSet(slot, stored, next)) return new Entry(slot, next, touched, sid, email);
        }
        return new Entry(slot, stored, tokens, sid, email);
    }

    boolean expired(SessionTokens tokens, long now) {
        if (absoluteMs > 0 && tokens.createdAt() > 0 && now - tokens.createdAt() >= absoluteMs) return true;
        return idleMs > 0 && tokens.lastUsedAt() > 0 && now - tokens.lastUsedAt() >= idleMs;
    }

    /** The slot a session is kept in. */
    String sessionSlot(String sessionId) {
        return slot(NS_SESSION, sessionId);
    }

    /** Stores a new sign-in, replacing whatever the slot held. */
    String write(String sessionId, SessionTokens tokens, String sid, String email) {
        String slot = slot(NS_SESSION, sessionId);
        long now = now();
        store.put(slot, encode(slot, tokens.withTimes(now, now), sid, email));
        return slot;
    }

    /** Replaces exactly what was read; false when the slot changed or emptied meanwhile. */
    boolean replace(Entry read, SessionTokens next) {
        long now = now();
        long created = read.tokens().createdAt() == 0 ? now : read.tokens().createdAt();
        SessionTokens sealed = encode(read.slot(), next.withTimes(created, now), read.sid(), read.email());
        return store.compareAndSet(read.slot(), read.stored(), sealed);
    }

    /** Removes exactly what was read; a newer write by someone else stays. */
    boolean removeIfUnchanged(Entry read) {
        return store.compareAndSet(read.slot(), read.stored(), null);
    }

    /** Removes a session and takes it out of the index entries it is listed in. */
    void remove(String sessionId) {
        String slot = slot(NS_SESSION, sessionId);
        SessionTokens stored = store.get(slot);
        Map<String, Object> extra = new LinkedHashMap<>();
        SessionTokens tokens;
        try {
            tokens = stored == null ? null : decode(slot, stored, extra);
        } catch (CacheSeal.KeyUnavailable unavailable) {
            // A sign-out removes the session even when its index entries
            // cannot be read here; they are pruned when next written.
            Caught.warn(unavailable);
            tokens = null;
        }
        store.remove(slot);
        if (tokens == null) return;
        if (extra.isEmpty() && tokens.idToken() != null) {
            // An unsealed entry has no room for them: the ID token has both.
            try {
                Map<String, Object> claims = IdToken.payload(tokens.idToken());
                if (claims.get("sid") instanceof String sid) extra.put("sid", sid);
                if (claims.get("email") instanceof String email) extra.put("email", email.toLowerCase(java.util.Locale.ROOT));
            } catch (RuntimeException err) {
                Caught.warn(err);
            }
        }
        unindex(NS_SUBJECT, tokens.subject(), slot);
        unindex(NS_SID, string(extra.get("sid")), slot);
        unindex(NS_EMAIL, string(extra.get("email")), slot);
    }

    void removeSlot(String slot) {
        store.remove(slot);
    }

    // ----- the secondary index ------------------------------------------------

    /**
     * Adds a session slot to the index entry for {@code value}. It is called
     * BEFORE the session is written, so a session is never in the store
     * unlisted. An entry this process cannot open (sealed under a key it
     * does not hold yet) is not overwritten, and the sign-in is refused with
     * a retryable error instead; so is a write that keeps losing its race.
     * Absent sessions are not pruned here: the slot being added is one of
     * them until its session is written, and a concurrent sign-in of the
     * same person must not drop it. The list is bounded instead.
     *
     * @throws OidcError code {@code session} when the entry cannot be written now
     */
    void index(String namespace, String value, String sessionSlot) {
        if (value == null || value.isEmpty()) return;
        String slot = slot(namespace, value);
        for (int attempt = 0; attempt < CAS_TRIES; attempt++) {
            SessionTokens stored = store.get(slot);
            List<String> slots;
            try {
                slots = new ArrayList<>(stored == null ? List.of() : indexSlots(namespace, slot, stored));
            } catch (CacheSeal.KeyUnavailable unavailable) {
                // Another process sealed it under a key this one lacks:
                // overwriting would lose the sessions it lists.
                throw new OidcError("session", "the session index is sealed under a key this process does not hold yet;"
                        + " sign in again in a moment", unavailable);
            }
            slots.removeIf(other -> other.equals(sessionSlot));
            slots.add(sessionSlot);
            while (slots.size() > MAX_INDEXED) slots.remove(0);
            if (store.compareAndSet(slot, stored, encodeIndex(namespace, slot, slots))) return;
        }
        throw new OidcError("session", "the session index is being changed by too many sign-ins at once; sign in again");
    }

    /** Takes a session slot out of the index entry for {@code value}; an empty entry is removed. */
    void unindex(String namespace, String value, String sessionSlot) {
        if (value == null || value.isEmpty()) return;
        String slot = slot(namespace, value);
        for (int attempt = 0; attempt < CAS_TRIES; attempt++) {
            SessionTokens stored = store.get(slot);
            if (stored == null) return;
            List<String> slots;
            try {
                slots = new ArrayList<>(indexSlots(namespace, slot, stored));
            } catch (CacheSeal.KeyUnavailable unavailable) {
                Caught.warn(unavailable);
                return;
            }
            slots.removeIf(other -> other.equals(sessionSlot));
            SessionTokens next = slots.isEmpty() ? null : encodeIndex(namespace, slot, slots);
            if (store.compareAndSet(slot, stored, next)) return;
        }
    }

    /**
     * The session slots listed for {@code value}; an expired or unsound
     * entry lists none.
     *
     * @throws CacheSeal.KeyUnavailable when the entry is sealed under a key this provider cannot give
     */
    List<String> indexed(String namespace, String value) {
        if (value == null || value.isEmpty()) return List.of();
        String slot = slot(namespace, value);
        SessionTokens stored = store.get(slot);
        return stored == null ? List.of() : indexSlots(namespace, slot, stored);
    }

    private List<String> indexSlots(String namespace, String slot, SessionTokens stored) {
        Map<String, Object> body = null;
        if (keys != null) {
            if (stored.isSealed()) body = openJson(namespace, slot, stored.accessToken());
        } else if (SessionTokens.INDEX_TYPE.equals(stored.tokenType()) && stored.scope() != null) {
            body = Jsons.map(Jsons.read(stored.scope()));
        }
        if (body == null || !(body.get("slots") instanceof List<?> list)) return List.of();
        if (absoluteMs > 0 && body.get("lastUsedAt") instanceof Number at && now() - at.longValue() >= absoluteMs) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (Object item : list) if (item instanceof String text) out.add(text);
        return out;
    }

    private SessionTokens encodeIndex(String namespace, String slot, List<String> slots) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("slots", slots);
        body.put("lastUsedAt", now());
        String json = Jsons.write(body);
        if (keys == null) return new SessionTokens(null, null, SessionTokens.INDEX_TYPE, null, null, 0, json, 0, 0);
        byte[] plain = json.getBytes(StandardCharsets.UTF_8);
        try {
            return SessionTokens.sealed(CacheSeal.seal(keys, namespace, slot, plain));
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    // ----- entries ------------------------------------------------------------

    private SessionTokens decode(String slot, SessionTokens stored, Map<String, Object> extra) {
        if (keys == null) {
            if (stored.isSealed() || SessionTokens.INDEX_TYPE.equals(stored.tokenType())) return null;
            return stored;
        }
        if (!stored.isSealed()) return null;
        Map<String, Object> body = openJson(NS_SESSION, slot, stored.accessToken());
        if (body == null) return null;
        if (body.get("sid") != null) extra.put("sid", body.get("sid"));
        if (body.get("email") != null) extra.put("email", body.get("email"));
        return new SessionTokens(string(body.get("sub")), string(body.get("at")), string(body.get("tt")),
                string(body.get("rt")), string(body.get("it")), number(body.get("exp")), string(body.get("scope")),
                number(body.get("created")), number(body.get("lastUsed")));
    }

    private SessionTokens encode(String slot, SessionTokens tokens, String sid, String email) {
        if (keys == null) return tokens;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sub", tokens.subject());
        body.put("at", tokens.accessToken());
        body.put("tt", tokens.tokenType());
        body.put("rt", tokens.refreshToken());
        body.put("it", tokens.idToken());
        body.put("exp", tokens.expiresAt());
        body.put("scope", tokens.scope());
        body.put("created", tokens.createdAt());
        body.put("lastUsed", tokens.lastUsedAt());
        if (sid != null) body.put("sid", sid);
        if (email != null) body.put("email", email);
        byte[] plain = Jsons.write(body).getBytes(StandardCharsets.UTF_8);
        try {
            return SessionTokens.sealed(CacheSeal.seal(keys, NS_SESSION, slot, plain));
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private Map<String, Object> openJson(String namespace, String slot, String envelope) {
        byte[] plain = CacheSeal.open(keys, namespace, slot, envelope);
        if (plain == null) return null;
        try {
            return Jsons.map(Jsons.read(new String(plain, StandardCharsets.UTF_8)));
        } catch (RuntimeException err) {
            // Authenticated but not JSON: not an entry this library wrote.
            return null;
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static String string(Object value) {
        return value instanceof String text ? text : null;
    }

    private static long number(Object value) {
        return value instanceof Number n ? n.longValue() : 0;
    }

    @Override
    public String toString() {
        return "SessionCache[store=" + store + ", sealed=" + (keys != null) + "]";
    }
}
