// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.SecEvent;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Base64url segments are decoded strictly: a last character whose unused low bits are
 * not zero decodes to the same octets as the canonical one, and is refused in every
 * JWS part, every JWE part and every JWK member, for Nimbus's algorithms and this
 * library's own.
 */
class StrictBase64urlTest {
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /** The same octets, written with a non-zero unused bit in the last character. */
    static String nonCanonical(String text) {
        assertTrue(text.length() % 4 == 2 || text.length() % 4 == 3, "the last character has unused bits");
        int last = ALPHABET.indexOf(text.charAt(text.length() - 1));
        return text.substring(0, text.length() - 1) + ALPHABET.charAt(last | 1);
    }

    private static String withPart(String token, int index, String part) {
        String[] parts = token.split("\\.", -1);
        parts[index] = part;
        return String.join(".", parts);
    }

    private static Map<String, Object> vector(String file) {
        return SignatureVectorsTest.load("jws/" + file);
    }

    @Test
    void theDecoderRefusesANonCanonicalLastCharacter() {
        String canonical = Codec.b64UrlEncode(new byte[] {0x00});
        assertEquals("AA", canonical);
        assertArrayEquals(new byte[] {0x00}, Codec.b64UrlDecode(canonical, "x"));
        assertThrows(IllegalArgumentException.class, () -> Codec.b64UrlDecode("AB", "x"));
        assertThrows(IllegalArgumentException.class, () -> Codec.b64UrlDecode("AAB", "x"));
        assertThrows(IllegalArgumentException.class, () -> Codec.b64UrlDecode("A", "x"));
    }

    @Test
    void aJwsWithANonCanonicalSegmentIsRefused() {
        for (String file : List.of("ES256.json", "RS256.json", "ML-DSA-44.json", "EdDSA-ed25519.json")) {
            Map<String, Object> vector = vector(file);
            String token = String.valueOf(vector.get("token"));
            List<Map<String, Object>> keys = SignatureVectorsTest.keys(vector);
            SecEvent.verifyCompactJws(token, keys);
            for (int index = 0; index < 3; index++) {
                String part = token.split("\\.", -1)[index];
                if (part.length() % 4 == 0) continue;
                String altered = withPart(token, index, nonCanonical(part));
                assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(altered, keys), file + " part " + index);
                Map<String, Object> jwk = keys.get(0);
                assertFalse(JwsAlgorithms.verifyCompact(jwk, String.valueOf(vector.get("alg")), altered), file + " part " + index);
            }
        }
    }

    @Test
    void aJwkWithANonCanonicalMemberIsRefused() {
        for (String file : List.of("ES256.json", "ML-DSA-44.json", "EdDSA-ed25519.json")) {
            Map<String, Object> vector = vector(file);
            String token = String.valueOf(vector.get("token"));
            Map<String, Object> jwk = new LinkedHashMap<>(SignatureVectorsTest.keys(vector).get(0));
            String member = jwk.containsKey("pub") ? "pub" : "x";
            jwk.put(member, nonCanonical(String.valueOf(jwk.get(member))));
            assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(token, List.of(jwk)), file);
        }
    }

    @Test
    void aJweWithANonCanonicalPartOrKeyMemberIsRefused() throws Exception {
        int checked = 0;
        for (Map<String, Object> vector : JweVectorsTest.vectors()) {
            String file = String.valueOf(vector.get("file"));
            if (!List.of("RSA-OAEP-256__A256GCM.json", "ECDH-ES__A256GCM.json", "ML-KEM-768__A256GCM.json", "HPKE-0.json").contains(file)) continue;
            String jwe = String.valueOf(vector.get("jwe"));
            Map<String, Object> key = Jsons.map(vector.get("recipient_private_jwk"));
            Jwe.decrypt(jwe, List.of(key), true);
            String[] parts = jwe.split("\\.", -1);
            for (int index = 0; index < 5; index++) {
                if (parts[index].length() % 4 == 0) continue;
                String altered = withPart(jwe, index, nonCanonical(parts[index]));
                OidcError err = assertThrows(OidcError.class, () -> Jwe.decrypt(altered, List.of(key), true), file + " part " + index);
                assertTrue(err.getMessage().equals(Jwe.FAILED) || index == 0, file + " part " + index + ": " + err.getMessage());
            }
            for (String member : List.of("d", "priv")) {
                if (key.get(member) == null || String.valueOf(key.get(member)).length() % 4 == 0) continue;
                Map<String, Object> altered = new LinkedHashMap<>(key);
                altered.put(member, nonCanonical(String.valueOf(key.get(member))));
                assertThrows(OidcError.class, () -> Jwe.decrypt(jwe, List.of(altered), true), file + " " + member);
            }
            checked++;
        }
        assertEquals(4, checked);
    }
}
