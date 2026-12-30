// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.util.Objects;

/**
 * Where the relying party keeps the tokens of a completed sign-in. The
 * default is {@link MemorySessionStore}; an application that runs several
 * processes replaces it with a shared store.
 *
 * <p>The key the relying party passes is a slot (docs/token-cache.md): a
 * keyed hash of the application's session identifier, never the identifier
 * itself. The value is a {@link SessionTokens}, sealed when the relying
 * party has a {@link CacheKeyProvider} for this store.
 */
public interface SessionStore {
    /**
     * The entry kept in a slot.
     *
     * @param slot the slot
     * @return the entry, or null when there is none
     */
    SessionTokens get(String slot);

    /**
     * Keep (or replace) the entry in a slot.
     *
     * @param slot the slot
     * @param tokens the entry
     */
    void put(String slot, SessionTokens tokens);

    /**
     * Forget a slot's entry. Removing one that is not there is not an error.
     *
     * @param slot the slot
     */
    void remove(String slot);

    /**
     * Replaces the slot's entry with {@code next} only when it still equals
     * {@code expected} (null: the slot is empty). A null {@code next} removes
     * the entry. The relying party writes every refresh and every removal
     * after a failed refresh through this, so a refresh never brings back a
     * session that was signed out or revoked while it ran.
     *
     * <p>This default reads, compares and writes under this object's
     * monitor: it is atomic within one process only. A shared store should
     * implement it with its own conditional write (a Redis {@code WATCH} or
     * script, a SQL {@code UPDATE ... WHERE value = ?}).
     *
     * @param slot the slot
     * @param expected the entry that was read, or null
     * @param next the entry to write, or null to remove
     * @return whether the write happened
     */
    default boolean compareAndSet(String slot, SessionTokens expected, SessionTokens next) {
        synchronized (this) {
            if (!Objects.equals(get(slot), expected)) return false;
            if (next == null) remove(slot);
            else put(slot, next);
            return true;
        }
    }
}
