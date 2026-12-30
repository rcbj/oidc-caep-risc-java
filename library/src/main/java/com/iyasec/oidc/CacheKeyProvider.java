// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * The keys a token cache seals its entries with (docs/token-cache.md).
 *
 * <p>Entries are written with {@link #current()} and read with the key their
 * envelope names ({@link #byId}), so a provider that rotates keeps every older
 * key it can still be asked for until the entries it sealed have expired.
 * {@link #indexKey()} is the HMAC key that turns a session identifier into a
 * store slot; it must not change when the sealing key rotates, or every
 * session is lost.
 *
 * <p>The library's in-memory store uses {@link #random()} by default. A
 * shared or persistent store has no key unless the application gives one:
 * {@link #of} for keys from its configuration, or its own implementation
 * that asks a KMS.
 */
public interface CacheKeyProvider {
    /**
     * A sealing key and its identifier. {@link #toString()} never prints the key.
     *
     * @param kid the identifier written in each envelope
     * @param key the AES-256 key
     */
    record CacheKey(String kid, SecretKey key) {
        @Override
        public String toString() {
            return "CacheKey[kid=" + kid + ", key=<redacted>]";
        }
    }

    /**
     * The key new entries are sealed with.
     *
     * @return the current key
     */
    CacheKey current();

    /**
     * The key an envelope names.
     *
     * @param kid the envelope's {@code kid}
     * @return the key, or null when this provider no longer has it
     */
    SecretKey byId(String kid);

    /**
     * The HMAC-SHA-256 key that turns session identifiers into store slots.
     *
     * @return the index key; stable across rotations of the sealing key
     */
    SecretKey indexKey();

    /**
     * A provider holding one random AES-256 key and one random index key,
     * generated now, held only in this object's memory, never exported and
     * never printed. Entries it sealed are unreadable to any other process
     * and after a restart, which is what an in-memory store needs.
     *
     * @return a new random provider
     */
    static CacheKeyProvider random() {
        SecureRandom random = new SecureRandom();
        byte[] seal = new byte[32];
        byte[] index = new byte[32];
        random.nextBytes(seal);
        random.nextBytes(index);
        String kid = "mem-" + Codec.b64UrlEncode(Arrays.copyOf(Codec.sha256(seal), 6));
        try {
            return new Static(Map.of(kid, seal), kid, index);
        } finally {
            Arrays.fill(seal, (byte) 0);
            Arrays.fill(index, (byte) 0);
        }
    }

    /**
     * A provider over keys the application holds (from its configuration or
     * a secret store), for a store several processes share. Every key is 32
     * bytes. The arrays are copied and may be wiped by the caller afterwards.
     *
     * @param keys every sealing key that may still be needed, by kid
     * @param currentKid the kid new entries are sealed with
     * @param indexKey the 32-byte HMAC key for slots; keep it when rotating
     * @return the provider
     */
    static CacheKeyProvider of(Map<String, byte[]> keys, String currentKid, byte[] indexKey) {
        return new Static(keys, currentKid, indexKey);
    }

    /** {@link CacheKeyProvider#random()} and {@link CacheKeyProvider#of}. */
    final class Static implements CacheKeyProvider {
        private final Map<String, SecretKey> keys;
        private final CacheKey current;
        private final SecretKey index;

        private Static(Map<String, byte[]> given, String currentKid, byte[] indexKey) {
            if (given == null || given.isEmpty()) throw new OidcError("config", "the token cache needs at least one key");
            Map<String, SecretKey> out = new LinkedHashMap<>();
            for (Map.Entry<String, byte[]> entry : given.entrySet()) {
                if (entry.getKey() == null || entry.getKey().isEmpty()) {
                    throw new OidcError("config", "a token cache key needs a kid");
                }
                if (entry.getValue() == null || entry.getValue().length != 32) {
                    throw new OidcError("config", "the token cache key " + entry.getKey() + " is not 32 bytes");
                }
                out.put(entry.getKey(), new SecretKeySpec(entry.getValue(), "AES"));
            }
            if (!out.containsKey(currentKid)) {
                throw new OidcError("config", "the token cache's current kid " + currentKid + " names no key");
            }
            if (indexKey == null || indexKey.length != 32) {
                throw new OidcError("config", "the token cache index key is not 32 bytes");
            }
            this.keys = Map.copyOf(out);
            this.current = new CacheKey(currentKid, out.get(currentKid));
            this.index = new SecretKeySpec(indexKey, "HmacSHA256");
        }

        @Override
        public CacheKey current() {
            return current;
        }

        @Override
        public SecretKey byId(String kid) {
            return kid == null ? null : keys.get(kid);
        }

        @Override
        public SecretKey indexKey() {
            return index;
        }

        @Override
        public String toString() {
            return "CacheKeyProvider[kids=" + keys.keySet() + ", current=" + current.kid() + ", keys=<redacted>]";
        }
    }
}
