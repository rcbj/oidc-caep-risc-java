// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The default {@link SessionStore}: this process's memory. The relying party
 * seals every entry it writes here under a random key of its own
 * ({@link CacheKeyProvider#random()}), so the heap holds no token in clear
 * between requests. Two relying parties may share one instance only when
 * they share a key provider too ({@link RelyingParty#sessionStore(SessionStore, CacheKeyProvider)}).
 */
public final class MemorySessionStore implements SessionStore {
    private final Map<String, SessionTokens> sessions = new ConcurrentHashMap<>();

    /** An empty store. */
    public MemorySessionStore() {}

    @Override
    public SessionTokens get(String slot) {
        return slot == null ? null : sessions.get(slot);
    }

    @Override
    public void put(String slot, SessionTokens tokens) {
        if (slot == null || tokens == null) return;
        sessions.put(slot, tokens);
    }

    @Override
    public void remove(String slot) {
        if (slot != null) sessions.remove(slot);
    }

    @Override
    public boolean compareAndSet(String slot, SessionTokens expected, SessionTokens next) {
        if (slot == null) return false;
        if (expected == null) {
            if (next == null) return !sessions.containsKey(slot);
            return sessions.putIfAbsent(slot, next) == null;
        }
        if (next == null) return sessions.remove(slot, expected);
        return sessions.replace(slot, expected, next);
    }

    /**
     * How many entries are kept (sessions and their index entries).
     *
     * @return the number of entries
     */
    public int size() {
        return sessions.size();
    }

    @Override
    public String toString() {
        return "MemorySessionStore[entries=" + sessions.size() + "]";
    }
}
