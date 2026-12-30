// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The token cache's envelope and slot keys (docs/token-cache.md), on the JDK's
 * own AES/GCM/NoPadding and HmacSHA256; no cipher is written here.
 *
 * <p>An envelope is the JSON {@code {"v":1,"kid":...,"nonce":...,"ct":...}}
 * (nonce and ciphertext-with-tag base64url). The additional authenticated
 * data binds it to its place: each of {@code "iya-token-cache/v1"}, the
 * store's namespace, the slot and the kid, as a four-byte big-endian length
 * and the UTF-8 bytes. An envelope copied into another slot or store does
 * not open.
 *
 * <p>A session's envelope also carries {@code "g"}, its sign-in marker: a
 * random value set when the session is signed in and kept unchanged when it
 * is touched, refreshed or sealed again, so a process that cannot open the
 * entry can still tell one sign-in from the next. It is in the clear and is
 * a fifth part of the additional authenticated data, so it cannot be
 * changed, added or removed without the envelope failing to open. An
 * envelope written without one has none.
 */
public final class CacheSeal {
    /** The format label in the additional authenticated data. */
    public static final String LABEL = "iya-token-cache/v1";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private CacheSeal() {}

    /**
     * The envelope names a key this provider cannot give now: a kid it does
     * not hold (another process rotated first), or a provider that failed (a
     * KMS that did not answer). The entry may be sound, so a caller keeps it
     * and reports the session as not available; it is never deleted for this.
     */
    public static final class KeyUnavailable extends RuntimeException {
        private static final long serialVersionUID = 1L;

        KeyUnavailable(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * The store slot for an identifier: base64url HMAC-SHA-256 under the
     * provider's index key, or plain SHA-256 when there is no provider. The
     * namespace is part of the input, so a session id and a subject never
     * share a slot.
     *
     * @param provider the key provider, or null
     * @param namespace what kind of identifier this is
     * @param id the identifier
     * @return the slot
     */
    public static String slot(CacheKeyProvider provider, String namespace, String id) {
        byte[] input = framed(namespace, id);
        try {
            if (provider == null) return Codec.b64UrlEncode(Codec.sha256(input));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(provider.indexKey());
            return Codec.b64UrlEncode(mac.doFinal(input));
        } catch (GeneralSecurityException err) {
            throw new OidcError("session", "the token cache could not compute a slot", err);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Seals a plaintext under the provider's current key, with a fresh
     * random nonce. The caller wipes the plaintext afterwards.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope is written to
     * @param plaintext the entry
     * @return the envelope's JSON
     */
    public static String seal(CacheKeyProvider provider, String namespace, String slot, byte[] plaintext) {
        return seal(provider, namespace, slot, plaintext, null);
    }

    /**
     * As {@link #seal(CacheKeyProvider, String, String, byte[])}, with a
     * sign-in marker carried in the clear and bound into the additional
     * authenticated data.
     *
     * @param marker the sign-in marker, or null for none
     * @return the envelope's JSON
     */
    public static String seal(CacheKeyProvider provider, String namespace, String slot, byte[] plaintext, String marker) {
        CacheKeyProvider.CacheKey key = provider.current();
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key.key(), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(namespace, slot, key.kid(), marker));
            byte[] ct = cipher.doFinal(plaintext);
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("v", 1);
            envelope.put("kid", key.kid());
            if (marker != null) envelope.put("g", marker);
            envelope.put("nonce", Codec.b64UrlEncode(nonce));
            envelope.put("ct", Codec.b64UrlEncode(ct));
            return Jsons.write(envelope);
        } catch (GeneralSecurityException err) {
            throw new OidcError("session", "the token cache could not seal an entry", err);
        }
    }

    /**
     * Opens an envelope. Null means the entry is not sound and may be
     * deleted: not an envelope, a changed byte, or an envelope moved from
     * another slot or namespace, under a key this provider holds. A kid the
     * provider does not hold, or a provider that throws, is
     * {@link KeyUnavailable} instead, and the entry must be kept.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope was read from
     * @param envelope the envelope's JSON
     * @return the plaintext, which the caller wipes, or null
     * @throws KeyUnavailable when the provider has no key for the envelope's kid, or fails
     */
    public static byte[] open(CacheKeyProvider provider, String namespace, String slot, String envelope) {
        if (provider == null || envelope == null || !envelope.startsWith("{")) return null;
        try {
            Map<String, Object> parsed = Jsons.map(Jsons.read(envelope));
            if (parsed == null || !Integer.valueOf(1).equals(parsed.get("v"))) return null;
            if (!(parsed.get("kid") instanceof String kid) || !(parsed.get("nonce") instanceof String nonce)
                    || !(parsed.get("ct") instanceof String ct)) {
                return null;
            }
            Object g = parsed.get("g");
            if (g != null && !(g instanceof String)) return null;
            String marker = (String) g;
            SecretKey key;
            try {
                key = provider.byId(kid);
            } catch (RuntimeException err) {
                Caught.warn(err);
                throw new KeyUnavailable("the token cache key provider failed for kid " + kid, err);
            }
            if (key == null) throw new KeyUnavailable("the token cache key provider has no key " + kid, null);
            byte[] iv = Codec.b64UrlDecode(nonce, "nonce");
            if (iv.length != NONCE_BYTES) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad(namespace, slot, kid, marker));
            return cipher.doFinal(Codec.b64UrlDecode(ct, "ct"));
        } catch (KeyUnavailable unavailable) {
            throw unavailable;
        } catch (GeneralSecurityException | RuntimeException err) {
            // Not an envelope that opens here: the caller treats it as no
            // session and deletes it. Nothing about the entry is logged.
            return null;
        }
    }

    static byte[] aad(String namespace, String slot, String kid) {
        return framed(LABEL, namespace, slot, kid);
    }

    static byte[] aad(String namespace, String slot, String kid, String marker) {
        return marker == null ? aad(namespace, slot, kid) : framed(LABEL, namespace, slot, kid, marker);
    }

    /**
     * The sign-in marker an envelope carries, read without a key; null when
     * it carries none or is not an envelope. It is trustworthy only once the
     * envelope opens, and is used without opening only to compare one
     * unopened entry with another.
     */
    static String marker(String envelope) {
        if (envelope == null || !envelope.startsWith("{")) return null;
        try {
            Map<String, Object> parsed = Jsons.map(Jsons.read(envelope));
            return parsed != null && parsed.get("g") instanceof String g ? g : null;
        } catch (RuntimeException err) {
            Caught.warn(err);
            return null;
        }
    }

    private static byte[] framed(String... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String part : parts) {
            byte[] bytes = (part == null ? "" : part).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            out.writeBytes(bytes);
        }
        return out.toByteArray();
    }
}
