// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

/**
 * The tokens of one sign-in as a {@link SessionStore} keeps them. Every field
 * is a string or a number, so a shared store can write it anywhere.
 *
 * <p>When the store has a {@link CacheKeyProvider} (the library's own
 * {@link MemorySessionStore} always does), what the store holds is a sealed
 * entry instead ({@link #isSealed()}): {@code tokenType} is
 * {@link CacheSeal#LABEL}, {@code accessToken} carries the envelope, and
 * every other field is empty. A store that already keeps these seven
 * fields keeps a sealed entry with no change (docs/token-cache.md).
 *
 * <p>{@link #toString()} never prints a token.
 *
 * @param subject the ID token's {@code sub}
 * @param accessToken the access token
 * @param tokenType {@code DPoP} or {@code Bearer}
 * @param refreshToken the refresh token, or null
 * @param idToken the latest ID token
 * @param expiresAt when the access token expires, in milliseconds since the
 *        epoch; 0 when the provider did not say
 * @param scope the granted scope, or null
 * @param createdAt when the sign-in was stored, in milliseconds since the
 *        epoch; 0 when not known (an entry written before this field). A
 *        negative value is how the cache records that the sign-in time is
 *        not known: the entry was first seen at {@code -createdAt}, and the
 *        lifetimes run from then (docs/token-cache.md)
 * @param lastUsedAt when the entry was last read, to the minute; 0 when not known
 */
public record SessionTokens(String subject, String accessToken, String tokenType, String refreshToken,
                            String idToken, long expiresAt, String scope, long createdAt, long lastUsedAt) {
    /** The {@code tokenType} of an index entry kept with no key provider. */
    static final String INDEX_TYPE = "iya-token-cache/index";

    /**
     * The seven fields this record had before the lifetimes, kept so code
     * that builds one still compiles; both times are 0.
     *
     * @param subject the ID token's {@code sub}
     * @param accessToken the access token
     * @param tokenType {@code DPoP} or {@code Bearer}
     * @param refreshToken the refresh token, or null
     * @param idToken the latest ID token
     * @param expiresAt when the access token expires, in milliseconds since the epoch
     * @param scope the granted scope, or null
     */
    public SessionTokens(String subject, String accessToken, String tokenType, String refreshToken,
                         String idToken, long expiresAt, String scope) {
        this(subject, accessToken, tokenType, refreshToken, idToken, expiresAt, scope, 0, 0);
    }

    /**
     * A sealed entry.
     *
     * @param envelope the envelope's JSON from {@link CacheSeal#seal}
     * @return the entry the store keeps
     */
    public static SessionTokens sealed(String envelope) {
        return new SessionTokens(null, envelope, CacheSeal.LABEL, null, null, 0, null, 0, 0);
    }

    /**
     * Whether this is a sealed entry, whose envelope is {@link #accessToken()}.
     *
     * @return true for a sealed entry
     */
    public boolean isSealed() {
        return CacheSeal.LABEL.equals(tokenType);
    }

    SessionTokens withTimes(long created, long lastUsed) {
        return new SessionTokens(subject, accessToken, tokenType, refreshToken, idToken, expiresAt, scope, created, lastUsed);
    }

    @Override
    public String toString() {
        if (isSealed()) return "SessionTokens[sealed]";
        return "SessionTokens[subject=" + subject + ", accessToken=" + redacted(accessToken)
                + ", tokenType=" + tokenType + ", refreshToken=" + redacted(refreshToken)
                + ", idToken=" + redacted(idToken) + ", expiresAt=" + expiresAt + ", scope=" + scope
                + ", createdAt=" + createdAt + ", lastUsedAt=" + lastUsedAt + "]";
    }

    private static String redacted(String value) {
        return value == null ? "null" : "<redacted>";
    }
}
