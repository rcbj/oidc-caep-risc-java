// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The JWE vectors in src/test/resources/outbound-vectors/jwe, made by iya-sts's own
 * encryption code: every valid one decrypts to its plaintext, every wrong-key twin fails
 * with the one uniform error, and every key management and content algorithm this
 * library accepts has a vector that decrypts.
 */
class JweVectorsTest {
    static List<Map<String, Object>> vectors() throws Exception {
        Path dir = Path.of(JweVectorsTest.class.getResource("/outbound-vectors/jwe").toURI());
        List<Map<String, Object>> out = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            for (Path file : files.sorted().toList()) {
                Map<String, Object> vector = Jsons.map(Jsons.read(Files.readString(file)));
                vector.put("file", file.getFileName().toString());
                out.add(vector);
            }
        }
        return out;
    }

    private static boolean valid(Map<String, Object> vector) {
        if ("decrypts".equals(vector.get("expect"))) return true;
        Map<String, Object> byMode = Jsons.map(vector.get("expect_by_mode"));
        return byMode != null && "decrypts".equals(byMode.get("development"));
    }

    private static List<Map<String, Object>> keyOf(Map<String, Object> vector) {
        return List.of(Jsons.map(vector.get("recipient_private_jwk")));
    }

    @Test
    void everyValidVectorDecryptsAndEveryWrongKeyFailsUniformly() throws Exception {
        int decrypted = 0;
        int refused = 0;
        List<String> problems = new ArrayList<>();
        for (Map<String, Object> vector : vectors()) {
            String file = String.valueOf(vector.get("file"));
            String jwe = String.valueOf(vector.get("jwe"));
            if (valid(vector)) {
                try {
                    byte[] plaintext = Jwe.decrypt(jwe, keyOf(vector), true);
                    if (!String.valueOf(vector.get("plaintext")).equals(new String(plaintext, StandardCharsets.UTF_8))) {
                        problems.add(file + ": wrong plaintext");
                    }
                    decrypted++;
                } catch (OidcError err) {
                    problems.add(file + ": " + err.getMessage());
                }
            } else {
                OidcError err = assertThrows(OidcError.class, () -> Jwe.decrypt(jwe, keyOf(vector), true), file);
                if (!Jwe.FAILED.equals(err.getMessage())) problems.add(file + ": not the uniform error: " + err.getMessage());
                refused++;
            }
        }
        assertEquals(List.of(), problems);
        assertEquals(66, decrypted);
        assertEquals(66, refused);
    }

    @Test
    void mlKemKeyDerivationMatchesTheIntermediateValues() throws Exception {
        HexFormat hex = HexFormat.of();
        int checked = 0;
        for (Map<String, Object> vector : vectors()) {
            Map<String, Object> intermediate = Jsons.map(vector.get("intermediate"));
            if (intermediate == null || !valid(vector)) continue;
            Map<String, Object> header = Jsons.map(vector.get("protected_header"));
            String alg = String.valueOf(header.get("alg"));
            String id = alg.contains("+") ? alg : String.valueOf(header.get("enc"));
            int length = ((Number) intermediate.get("kmac_output_octets")).intValue();
            byte[] derived = Jwe.mlKemKdf(hex.parseHex(String.valueOf(intermediate.get("kem_shared_secret_hex"))), id, length);
            assertArrayEquals(hex.parseHex(String.valueOf(intermediate.get("derived_key_hex"))), derived, String.valueOf(vector.get("file")));
            checked++;
        }
        assertTrue(checked >= 20, "ML-KEM vectors checked: " + checked);
    }

    @Test
    void cbcIsRefusedWithoutTheOptIn() throws Exception {
        for (Map<String, Object> vector : vectors()) {
            Map<String, Object> header = Jsons.map(vector.get("protected_header"));
            if (!valid(vector) || !String.valueOf(header.get("enc")).contains("CBC")) continue;
            OidcError err = assertThrows(OidcError.class, () -> Jwe.decrypt(String.valueOf(vector.get("jwe")), keyOf(vector), false));
            assertTrue(err.getMessage().contains("allowCbcJwe"), err.getMessage());
        }
    }

    @Test
    void nestedIdTokenDecryptsToAJwsThatVerifies() throws Exception {
        for (Map<String, Object> vector : vectors()) {
            if (!String.valueOf(vector.get("file")).equals("HPKE-10-KE__A256GCM--nested-id-token.json")) continue;
            String inner = Jwe.decryptNested(String.valueOf(vector.get("jwe")), keyOf(vector), false);
            String[] parts = inner.split("\\.");
            Map<String, Object> signer = Jsons.map(vector.get("as_signing_jwk"));
            assertTrue(JwsAlgorithms.verify(signer, "ML-DSA-65", (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII),
                    Codec.b64UrlDecode(parts[2], "signature")));
            return;
        }
        throw new AssertionError("the nested ID token vector is missing");
    }

    /** Every accepted alg and enc has at least one vector that decrypts (the guard). */
    @Test
    void everyAcceptedAlgorithmHasAPassingVector() throws Exception {
        Set<String> algs = new TreeSet<>();
        Set<String> encs = new TreeSet<>();
        for (Map<String, Object> vector : vectors()) {
            if (!valid(vector)) continue;
            Map<String, Object> header = Jsons.map(vector.get("protected_header"));
            Jwe.decrypt(String.valueOf(vector.get("jwe")), keyOf(vector), true);
            algs.add(String.valueOf(header.get("alg")));
            if (header.get("enc") != null) encs.add(String.valueOf(header.get("enc")));
        }
        List<String> missing = new ArrayList<>();
        for (String alg : Jwe.KEY_MANAGEMENT) if (!algs.contains(alg)) missing.add(alg);
        for (String enc : Jwe.CONTENT) if (!encs.contains(enc)) missing.add(enc);
        assertEquals(List.of(), missing, "accepted but never decrypted by a vector");
    }
}
