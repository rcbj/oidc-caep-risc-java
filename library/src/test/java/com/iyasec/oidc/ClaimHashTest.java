// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** at_hash / c_hash: iya-sts's hash per algorithm, one row each. */
class ClaimHashTest {
    private static final String ACCESS_TOKEN = "at-7f3a9c0e-known-access-token";

    private static String expected(String hash) throws Exception {
        byte[] input = ACCESS_TOKEN.getBytes(StandardCharsets.US_ASCII);
        byte[] digest;
        if (hash.equals("SHAKE256-114")) {
            SHAKEDigest shake = new SHAKEDigest(256);
            shake.update(input, 0, input.length);
            digest = new byte[114];
            shake.doFinal(digest, 0, digest.length);
        } else {
            digest = MessageDigest.getInstance(hash).digest(input);
        }
        return Codec.b64UrlEncode(Arrays.copyOf(digest, digest.length / 2));
    }

    @ParameterizedTest(name = "{0} uses {1}")
    @CsvSource({
        "RS256, SHA-256", "PS256, SHA-256", "ES256, SHA-256", "HS256, SHA-256", "ES256K, SHA-256",
        "RS384, SHA-384", "PS384, SHA-384", "ES384, SHA-384", "HS384, SHA-384",
        "RS512, SHA-512", "PS512, SHA-512", "ES512, SHA-512", "HS512, SHA-512",
        "EdDSA, SHA-512", "Ed25519, SHA-512",
        "ML-DSA-44, SHA-256", "ML-DSA-65, SHA-384", "ML-DSA-87, SHA-512",
        "SLH-DSA-SHA2-128s, SHA-256", "SLH-DSA-SHAKE-128s, SHA-256",
        "ML-DSA-44-ES256, SHA-256", "ML-DSA-65-ES256, SHA-256",
        "ML-DSA-65-ES384, SHA-384", "ML-DSA-87-ES384, SHA-384",
        "ML-DSA-44-Ed25519, SHA-512", "ML-DSA-65-Ed25519, SHA-512",
        "ML-DSA-87-Ed448, SHAKE256-114",
        "unknown-alg, SHA-256",
    })
    void atHashUsesTheTablesHash(String alg, String hash) throws Exception {
        assertEquals(hash, IdToken.claimHash(alg));
        assertEquals(expected(hash), IdToken.hashClaim(ACCESS_TOKEN, alg));
    }

    @Test
    void ml87Ed448HashIsTheLeftHalfOf114ShakeOctets() throws Exception {
        assertEquals(76, IdToken.hashClaim(ACCESS_TOKEN, "ML-DSA-87-Ed448").length()); // 57 octets
        assertNotEquals(IdToken.hashClaim(ACCESS_TOKEN, "ML-DSA-87"), IdToken.hashClaim(ACCESS_TOKEN, "ML-DSA-87-Ed448"));
    }

    @Test
    void everyAcceptedAlgorithmHasAnExplicitRow() {
        List<String> table = List.of("RS256", "PS256", "ES256", "HS256", "ES256K", "RS384", "PS384", "ES384", "HS384",
                "RS512", "PS512", "ES512", "HS512", "EdDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
                "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s", "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384",
                "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448");
        for (String alg : JwsCrypto.algorithms()) assertTrue(table.contains(alg), alg + " has no at_hash row");
    }

    /** An ID token whose at_hash iya-sts computed with the table validates; the name-digit rule's value does not. */
    @Test
    void idTokenAtHashIsCheckedWithTheTable() throws Exception {
        for (String alg : List.of("ML-DSA-65", "ML-DSA-87", "ML-DSA-44-Ed25519", "ML-DSA-87-Ed448")) {
            IdTokenAlgorithmsTest.Signer signer = IdTokenAlgorithmsTest.signer(alg);
            String good = token(alg, signer, IdToken.hashClaim(ACCESS_TOKEN, alg));
            assertEquals("user-1", IdToken.validate(good, checks(alg, signer)).get("sub"), alg);
            String sha256 = expected("SHA-256");
            String bad = token(alg, signer, sha256);
            OidcError err = assertThrows(OidcError.class, () -> IdToken.validate(bad, checks(alg, signer)), alg);
            assertTrue(err.getMessage().contains("at_hash"), alg + ": " + err.getMessage());
        }
    }

    private static Map<String, Object> checks(String alg, IdTokenAlgorithmsTest.Signer signer) {
        Map<String, Object> checks = new LinkedHashMap<>();
        checks.put("algorithms", List.of(alg));
        checks.put("issuer", "https://sts.example.test/realms/interop");
        checks.put("clientId", "client-1");
        checks.put("jwks", List.of(signer.jwk()));
        checks.put("accessToken", ACCESS_TOKEN);
        return checks;
    }

    private static String token(String alg, IdTokenAlgorithmsTest.Signer signer, String atHash) {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        header.put("kid", signer.jwk().get("kid"));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", "https://sts.example.test/realms/interop");
        payload.put("aud", "client-1");
        payload.put("sub", "user-1");
        payload.put("iat", now);
        payload.put("exp", now + 300);
        payload.put("at_hash", atHash);
        String input = Codec.b64UrlEncode(Jsons.write(header).getBytes(StandardCharsets.UTF_8))
                + "." + Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
        return input + "." + Codec.b64UrlEncode(signer.sign().apply(input.getBytes(StandardCharsets.US_ASCII)));
    }
}
