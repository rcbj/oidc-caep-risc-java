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
     * provider session and email it is indexed under (null when unsealed),
     * and its sign-in marker (null when unsealed or written without one).
     */
    record Entry(String slot, SessionTokens stored, SessionTokens tokens, String sid, String email, String marker) {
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
     * stamped at once, so the lifetimes run from its first read; its sign-in
     * time is recorded as NOT KNOWN (a negative {@code createdAt}), so a
     * revocation applied late still removes it.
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
        if (tokens == null) {
            store.compareAndSet(slot, stored, null);
            return null;
        }
        if (expired(tokens, now)) {
            if (store.compareAndSet(slot, stored, null)) unlist(slot, tokens, extra);
            return null;
        }
        String marker = stored.isSealed() ? CacheSeal.marker(stored.accessToken()) : null;
        boolean unstamped = tokens.createdAt() == 0 || tokens.lastUsedAt() == 0;
        if (unstamped || tokens.lastUsedAt() + TOUCH_MS <= now) {
            SessionTokens touched = tokens.withTimes(tokens.createdAt() == 0 ? -now : tokens.createdAt(), now);
            // A touch is not a sign-in: the marker carries over.
            SessionTokens next = encode(slot, touched, sid, email, marker);
            // A lost race is someone else's newer write: keep what was read.
            if (store.compareAndSet(slot, stored, next)) return new Entry(slot, next, touched, sid, email, marker);
        }
        return new Entry(slot, stored, tokens, sid, email, marker);
    }

    boolean expired(SessionTokens tokens, long now) {
        long created = Math.abs(tokens.createdAt());
        if (absoluteMs > 0 && created > 0 && now - created >= absoluteMs) return true;
        return idleMs > 0 && tokens.lastUsedAt() > 0 && now - tokens.lastUsedAt() >= idleMs;
    }

    /** The slot a session is kept in. */
    String sessionSlot(String sessionId) {
        return slot(NS_SESSION, sessionId);
    }

    /**
     * Stores a session, replacing whatever the slot held. A sign-in this
     * relying party completed was made now; a session the application hands
     * over ({@code signedInNow} false) keeps the {@code createdAt} it
     * carries, and without one its sign-in time is recorded as not known.
     */
    String write(String sessionId, SessionTokens tokens, String sid, String email, boolean signedInNow) {
        String slot = slot(NS_SESSION, sessionId);
        long now = now();
        long created = signedInNow ? now : tokens.createdAt() != 0 ? tokens.createdAt() : -now;
        // Every write here is a sign-in (or a session handed over), so it
        // gets a sign-in marker of its own.
        String marker = keys == null ? null : Codec.randomToken();
        store.put(slot, encode(slot, tokens.withTimes(created, now), sid, email, marker));
        return slot;
    }

    /** Replaces exactly what was read; false when the slot changed or emptied meanwhile. */
    boolean replace(Entry read, SessionTokens next) {
        long now = now();
        // A refresh is not a sign-in: the creation time (or that it is not
        // known) carries over, so a late revocation still reaches it.
        long created = read.tokens().createdAt() == 0 ? -now : read.tokens().createdAt();
        SessionTokens sealed = encode(read.slot(), next.withTimes(created, now), read.sid(), read.email(), read.marker());
        return store.compareAndSet(read.slot(), read.stored(), sealed);
    }

    /** Removes a session and takes it out of the index entries it is listed in. */
    void remove(String sessionId) {
        removeAndUnlist(slot(NS_SESSION, sessionId));
    }

    /**
     * Removes the session in a slot and takes it out of its index entries.
     * A session this process cannot open is still removed; its index
     * entries keep the dead slot until it is pruned (after
     * {@link #PRUNE_GRACE_MS}) or the list is next cleared.
     *
     * @return whether a session was there
     */
    boolean removeAndUnlist(String slot) {
        return removeAndUnlist(slot, Long.MAX_VALUE);
    }

    /**
     * As {@link #removeAndUnlist(String)}, for a session created at or
     * before {@code createdAtOrBefore} only: a revocation applied late must
     * not remove a session signed in after the event it carries. A session
     * whose sign-in time is not known, or that cannot be opened here, is
     * removed whatever the bound. The removal is a compare-and-set against
     * what was read; when it loses, the slot is read once more.
     */
    boolean removeAndUnlist(String slot, long createdAtOrBefore) {
        for (int attempt = 0; attempt < 2; attempt++) {
            SessionTokens stored = store.get(slot);
            if (stored == null) return false;
            Map<String, Object> extra = new LinkedHashMap<>();
            SessionTokens tokens;
            try {
                tokens = decode(slot, stored, extra);
            } catch (CacheSeal.KeyUnavailable unavailable) {
                Caught.warn(unavailable);
                tokens = null;
            }
            if (tokens != null && tokens.createdAt() > 0 && tokens.createdAt() > createdAtOrBefore) return false;
            if (store.compareAndSet(slot, stored, null)) {
                unlist(slot, tokens, extra);
                return true;
            }
        }
        return false;
    }

    /** What a revocation did with one slot. */
    enum Revoked {
        /** Removed. */
        REMOVED,
        /** Nothing there. */
        ABSENT,
        /** Kept: signed in after the bound, or a newer sign-in than the one captured. */
        KEPT,
        /** Kept because this process cannot open it, and the revocation is not complete. */
        UNREADABLE,
        /** It kept changing while being removed: the revocation is not complete and is tried again. */
        RETRY
    }

    /**
     * What identifies an unopened entry from one sign-in to the next: its
     * sign-in marker. Null when the slot is empty, the entry not sealed, or
     * it was written without a marker (only by a development build before
     * the marker existed): such an entry is never captured, so a process
     * that cannot open it keeps it until it expires.
     */
    static String markerOf(SessionTokens stored) {
        if (stored == null || !stored.isSealed()) return null;
        String g = CacheSeal.marker(stored.accessToken());
        return g == null ? null : "g:" + g;
    }

    /**
     * One slot of a revocation (docs/token-cache.md, the one rule for
     * entries a process cannot open). A session it can open is removed
     * when it was signed in at or before {@code createdAtOrBefore}, or when
     * its sign-in time is not known. One it cannot open:
     * <ul>
     * <li>within the bound ({@code captured} null) is KEPT, its marker is
     * put in {@code unreadable}, and the answer is {@link Revoked#UNREADABLE},
     * so the revocation fails and is delivered again;
     * <li>past the bound is removed only when {@code captured} holds this
     * slot with the same marker (the sign-in seen at the first failure),
     * by compare-and-set; a different marker is a newer sign-in and is
     * kept. A slot not captured at all is a newer sign-in, and kept, when
     * the capture was taken from a listing that could be read
     * ({@code captureListed}); otherwise it is kept and is
     * {@link Revoked#UNREADABLE}, so the revocation waits until a listing
     * can be read.
     * </ul>
     */
    Revoked revokeSlot(String slot, long createdAtOrBefore, Map<String, String> captured, Map<String, String> unreadable,
            boolean captureListed) {
        return revokeSlot(slot, createdAtOrBefore, captured, unreadable, captureListed, null);
    }

    /**
     * As above. With {@code removedUnread}, a captured session this process
     * cannot open is removed only when its bytes can be kept: the bytes of a
     * removed session are kept by the same compare-and-set that removes it,
     * put in {@code removedUnread} with their size reserved
     * ({@link RelyingParty.UnreadableSessions#KEPT_BYTES_MAX}). When the
     * reserve is full it is not removed, and the answer is
     * {@link Revoked#UNREADABLE}, so the revocation stays pending.
     */
    Revoked revokeSlot(String slot, long createdAtOrBefore, Map<String, String> captured, Map<String, String> unreadable,
            boolean captureListed, Map<String, SessionTokens> removedUnread) {
        for (int attempt = 0; attempt < 2; attempt++) {
            SessionTokens stored = store.get(slot);
            if (stored == null) return Revoked.ABSENT;
            Map<String, Object> extra = new LinkedHashMap<>();
            SessionTokens tokens;
            try {
                tokens = decode(slot, stored, extra);
            } catch (CacheSeal.KeyUnavailable unavailable) {
                Caught.warn(unavailable);
                String marker = markerOf(stored);
                if (captured == null) {
                    if (unreadable != null && marker != null) unreadable.put(slot, marker);
                    return Revoked.UNREADABLE;
                }
                String seen = captured.get(slot);
                if (seen != null && seen.equals(marker)) {
                    // The sign-in captured at the first failure: its lists
                    // keep the dead slot until it is pruned.
                    if (removedUnread == null) {
                        if (store.compareAndSet(slot, stored, null)) return Revoked.REMOVED;
                        continue;
                    }
                    long size = RelyingParty.UnreadableSessions.sizeOf(stored);
                    if (!RelyingParty.UnreadableSessions.reserve(size)) return Revoked.UNREADABLE;
                    boolean gone;
                    try {
                        gone = store.compareAndSet(slot, stored, null);
                    } catch (RuntimeException err) {
                        RelyingParty.UnreadableSessions.release(size);
                        throw err;
                    }
                    if (gone) {
                        SessionTokens before = removedUnread.put(slot, stored);
                        if (before != null) RelyingParty.UnreadableSessions.release(RelyingParty.UnreadableSessions.sizeOf(before));
                        return Revoked.REMOVED;
                    }
                    RelyingParty.UnreadableSessions.release(size);
                    continue;
                }
                if (seen != null) return Revoked.KEPT;
                return captureListed ? Revoked.KEPT : Revoked.UNREADABLE;
            }
            if (tokens != null && tokens.createdAt() > 0 && tokens.createdAt() > createdAtOrBefore) return Revoked.KEPT;
            if (store.compareAndSet(slot, stored, null)) {
                unlist(slot, tokens, extra);
                return Revoked.REMOVED;
            }
        }
        // Lost the race twice: something is writing it now. Not removed and
        // not decided, so the revocation fails and is tried again.
        return Revoked.RETRY;
    }

    /**
     * The marker of the session in a slot when this process cannot open
     * it, else null (nothing there, or it opens).
     */
    String unreadableMarker(String slot) {
        SessionTokens stored = store.get(slot);
        if (stored == null) return null;
        try {
            decode(slot, stored, new LinkedHashMap<>());
            return null;
        } catch (CacheSeal.KeyUnavailable unavailable) {
            Caught.warn(unavailable);
            return markerOf(stored);
        }
    }

    /**
     * The subject of the session in a slot, read without touching it; null
     * when there is none or it is not sound.
     *
     * @throws CacheSeal.KeyUnavailable when it is sealed under a key this provider cannot give
     */
    String subjectOf(String slot) {
        SessionTokens stored = store.get(slot);
        if (stored == null) return null;
        SessionTokens tokens = decode(slot, stored, new LinkedHashMap<>());
        if (tokens == null || expired(tokens, now())) return null;
        return tokens.subject();
    }

    /**
     * The subject of a session as it was stored in a slot (it may have been
     * removed since); null when it is not sound.
     *
     * @throws CacheSeal.KeyUnavailable when it is sealed under a key this provider cannot give
     */
    String subjectOfStored(String slot, SessionTokens stored) {
        if (stored == null) return null;
        SessionTokens tokens = decode(slot, stored, new LinkedHashMap<>());
        return tokens == null ? null : tokens.subject();
    }

    /** Takes a removed session out of the index entries for its subject, sid and email. */
    private void unlist(String slot, SessionTokens tokens, Map<String, Object> extra) {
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

    /** Removes what was read (if unchanged) and takes it out of its index entries. */
    boolean removeIfUnchangedAndUnlist(Entry read) {
        if (!store.compareAndSet(read.slot(), read.stored(), null)) return false;
        Map<String, Object> extra = new LinkedHashMap<>();
        if (read.sid() != null) extra.put("sid", read.sid());
        if (read.email() != null) extra.put("email", read.email());
        unlist(read.slot(), read.tokens(), extra);
        return true;
    }

    // ----- the secondary index ------------------------------------------------

    /** How long a listed slot with no session is kept: its session may be about to be written. */
    static final long PRUNE_GRACE_MS = 5 * 60_000L;
    private static final java.security.SecureRandom REVISIONS = new java.security.SecureRandom();

    /** One listed session: its slot and when it was listed. */
    record Listed(String slot, long listedAt) {}

    /**
     * Adds a session slot to the index entry for {@code value}. It is called
     * BEFORE the session is written, so a session is not left in the store
     * unlisted. An entry this process cannot open (sealed under a key it
     * does not hold yet) is not overwritten, and the sign-in is refused with
     * a retryable error instead; so is a write that keeps losing its race.
     *
     * <p>A listed slot whose session is absent is pruned only after
     * {@link #PRUNE_GRACE_MS}: until then it may be a sign-in that has not
     * written its session yet. When the list is still over
     * {@link #MAX_INDEXED}, the oldest go; a live session that goes from
     * the subject or sid list is signed out (removed), so no session stays
     * in the store out of the reach of a revocation that names it.
     *
     * @return whether the slot was added (false: it was listed already)
     * @throws OidcError code {@code session} when the entry cannot be written now
     */
    boolean index(String namespace, String value, String sessionSlot) {
        if (value == null || value.isEmpty()) return false;
        String slot = slot(namespace, value);
        for (int attempt = 0; attempt < CAS_TRIES; attempt++) {
            SessionTokens stored = store.get(slot);
            List<Listed> listed;
            try {
                listed = new ArrayList<>(stored == null ? List.of() : indexEntries(namespace, slot, stored));
            } catch (CacheSeal.KeyUnavailable unavailable) {
                // Another process sealed it under a key this one lacks:
                // overwriting would lose the sessions it lists.
                throw new OidcError("session", "the session index is sealed under a key this process does not hold yet;"
                        + " sign in again in a moment", unavailable);
            }
            boolean present = false;
            for (Listed one : listed) if (one.slot().equals(sessionSlot)) present = true;
            if (present) {
                // Listed already (a sign-in again under the same session):
                // the list is still written back, keeping when the slot was
                // listed, so its own lifetime starts again with the session's.
                if (store.compareAndSet(slot, stored, encodeIndex(namespace, slot, listed))) return false;
                continue;
            }
            long now = now();
            listed.removeIf(one -> now - one.listedAt() >= PRUNE_GRACE_MS && store.get(one.slot()) == null);
            listed.add(new Listed(sessionSlot, now));
            List<String> evicted = new ArrayList<>();
            while (listed.size() > MAX_INDEXED) evicted.add(listed.remove(0).slot());
            if (store.compareAndSet(slot, stored, encodeIndex(namespace, slot, listed))) {
                // Evicted from the subject or sid list means signed out:
                // every revocation of a person goes through the subject
                // list, and a session-revoked naming only a sid through the
                // sid list (which only one provider session fills), so a
                // session left out of either would be out of a revocation's
                // reach. A slot dropped from an email list is only dropped.
                if (!NS_EMAIL.equals(namespace)) for (String gone : evicted) removeAndUnlist(gone);
                return true;
            }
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
            List<Listed> listed;
            try {
                listed = new ArrayList<>(indexEntries(namespace, slot, stored));
            } catch (CacheSeal.KeyUnavailable unavailable) {
                Caught.warn(unavailable);
                return;
            }
            if (!listed.removeIf(one -> one.slot().equals(sessionSlot))) return;
            SessionTokens next = listed.isEmpty() ? null : encodeIndex(namespace, slot, listed);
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
        List<String> out = new ArrayList<>();
        if (stored != null) for (Listed one : indexEntries(namespace, slot, stored)) out.add(one.slot());
        return out;
    }

    /**
     * As {@link #indexed(String, String)}, with when each slot was listed.
     *
     * @throws CacheSeal.KeyUnavailable when the entry is sealed under a key this provider cannot give
     */
    List<Listed> indexedListed(String namespace, String value) {
        if (value == null || value.isEmpty()) return List.of();
        String slot = slot(namespace, value);
        SessionTokens stored = store.get(slot);
        return stored == null ? List.of() : indexEntries(namespace, slot, stored);
    }

    private List<Listed> indexEntries(String namespace, String slot, SessionTokens stored) {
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
        List<Listed> out = new ArrayList<>();
        for (Object item : list) {
            if (item instanceof Map<?, ?> one && one.get("s") instanceof String listedSlot) {
                out.add(new Listed(listedSlot, one.get("t") instanceof Number at ? at.longValue() : 0));
            }
            // An earlier list held bare slots: listed at 0, so prunable once absent.
            else if (item instanceof String bare) out.add(new Listed(bare, 0));
        }
        return out;
    }

    private SessionTokens encodeIndex(String namespace, String slot, List<Listed> listed) {
        List<Map<String, Object>> slots = new ArrayList<>();
        for (Listed one : listed) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("s", one.slot());
            item.put("t", one.listedAt());
            slots.add(item);
        }
        byte[] revision = new byte[16];
        REVISIONS.nextBytes(revision);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("slots", slots);
        body.put("lastUsedAt", now());
        // Every write differs, sealed or not, so a compare-and-set against
        // an earlier read can never match a later write of the same list.
        body.put("rev", Codec.b64UrlEncode(revision));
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

    private SessionTokens encode(String slot, SessionTokens tokens, String sid, String email, String marker) {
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
            return SessionTokens.sealed(CacheSeal.seal(keys, NS_SESSION, slot, plain, marker));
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
