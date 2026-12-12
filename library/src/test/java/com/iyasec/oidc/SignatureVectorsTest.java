// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.ssf.SecEvent;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The interop vectors in src/test/resources/sig-interop-vectors (signed by iya-sts).
 * Asymmetric vectors go through SecEvent.verifyCompactJws, the Shared Signals receiver's
 * check; HS256/384/512 vectors (ID tokens only) through the HMAC check IdToken uses.
 * IdTokenAlgorithmsTest runs every algorithm through IdToken.validate as well.
 */
class SignatureVectorsTest {
    private static final String ROOT = "/sig-interop-vectors/";

    static Map<String, Object> load(String file) {
        try (InputStream in = SignatureVectorsTest.class.getResourceAsStream(ROOT + file)) {
            if (in == null) throw new IllegalStateException("missing fixture " + file);
            return Jsons.map(Jsons.read(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
        } catch (java.io.IOException err) {
            throw new IllegalStateException(err);
        }
    }

    static List<Map<String, Object>> jwsVectors() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object entry : Jsons.list(load("index.json").get("vectors"))) {
            Map<String, Object> item = Jsons.map(entry);
            if (!"jws".equals(item.get("kind"))) continue;
            Map<String, Object> vector = load(String.valueOf(item.get("file")));
            vector.put("file", item.get("file"));
            out.add(vector);
        }
        return out;
    }

    static List<Map<String, Object>> keys(Map<String, Object> vector) {
        List<Map<String, Object>> keys = new ArrayList<>();
        for (Object key : Jsons.list(Jsons.map(vector.get("jwks")).get("keys"))) keys.add(Jsons.map(key));
        return keys;
    }

    private static boolean hmacVerifies(Map<String, Object> vector) {
        String token = String.valueOf(vector.get("token"));
        String alg = String.valueOf(vector.get("alg"));
        byte[] secret = Codec.b64UrlDecode(String.valueOf(keys(vector).get(0).get("k")), "k");
        int dot = token.lastIndexOf('.');
        byte[] input = token.substring(0, dot).getBytes(StandardCharsets.US_ASCII);
        return JwsCrypto.verifyHmac(secret, alg, input, Codec.b64UrlDecode(token.substring(dot + 1), "signature"));
    }

    /** Runs every JWS vector and returns the algorithms whose valid vector verified. */
    static Set<String> runVectors(List<String> failures) {
        Set<String> verified = new TreeSet<>();
        for (Map<String, Object> vector : jwsVectors()) {
            String file = String.valueOf(vector.get("file"));
            String alg = String.valueOf(vector.get("alg"));
            String token = String.valueOf(vector.get("token"));
            boolean valid = "valid".equals(vector.get("expect"));
            if (alg.startsWith("HS")) {
                if (hmacVerifies(vector) != valid) failures.add(file + ": HMAC verdict is not " + vector.get("expect"));
                else if (valid) verified.add(alg);
                // A Security Event Token is never accepted with HMAC.
                if (assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(token, keys(vector))).getMessage().indexOf("does not verify") < 0) {
                    failures.add(file + ": the receiver did not refuse HMAC");
                }
                continue;
            }
            if (valid && JwsCrypto.SUPPORTED.contains(alg)) {
                try {
                    Map<String, Object> payload = Jsons.map(SecEvent.verifyCompactJws(token, keys(vector)).get("payload"));
                    if (!Jsons.map(vector.get("payload")).get("jti").equals(payload.get("jti"))) {
                        failures.add(file + ": the payload read back is not the vector's");
                    } else {
                        verified.add(alg);
                    }
                } catch (OidcError err) {
                    failures.add(file + ": " + err.getMessage());
                }
            } else {
                try {
                    SecEvent.verifyCompactJws(token, keys(vector));
                    failures.add(file + ": accepted, expected a refusal");
                } catch (OidcError err) {
                    if (!"signature".equals(err.code)) failures.add(file + ": refused with code " + err.code);
                }
            }
        }
        return verified;
    }

    @Test
    void everyVectorGetsTheExpectedVerdict() {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        assertEquals(List.of(), failures);
        assertTrue(verified.size() >= 26, "verified " + verified);
    }

    @Test
    void everyListedAlgorithmHasAPassingVector() throws Exception {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        // iya-sts never signs a JWS with the RFC 9864 name Ed25519, so its vector is made here.
        if (IdTokenAlgorithmsTest.roundTrip("Ed25519")) verified.add("Ed25519");
        for (String alg : JwsCrypto.algorithms()) {
            assertTrue(verified.contains(alg), alg + " is on the allow-list and no vector verifies with it");
        }
        for (String alg : Discovery.ASYMMETRIC_JWS_ALGS) {
            assertTrue(verified.contains(alg), alg + " is advertised as accepted and no vector verifies with it");
        }
        assertEquals(List.of(), failures);
    }

    @Test
    void compositeMessageRepresentativeMatchesTheVectors() {
        int checked = 0;
        for (Map<String, Object> vector : jwsVectors()) {
            Map<String, Object> composite = Jsons.map(vector.get("composite"));
            if (composite == null || composite.get("message_representative_hex") == null) continue;
            String token = String.valueOf(vector.get("token"));
            byte[] input = token.substring(0, token.lastIndexOf('.')).getBytes(StandardCharsets.US_ASCII);
            assertEquals(String.valueOf(composite.get("message_representative_hex")).toLowerCase(),
                    HexFormat.of().formatHex(JwsAlgorithms.compositeMessage(String.valueOf(vector.get("alg")), input)),
                    String.valueOf(vector.get("file")));
            checked++;
        }
        assertTrue(checked >= 11, "composite vectors checked: " + checked);
    }

    @Test
    void edDsaFollowsTheKeysCurveAndTheCurveMustMatch() {
        Map<String, Object> ed448 = load("jws/EdDSA-ed448.json");
        String token = String.valueOf(ed448.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(ed448).get(0));
        assertEquals("Ed448", key.get("crv"));
        SecEvent.verifyCompactJws(token, List.of(key));
        key.put("crv", "Ed25519");
        assertEquals("signature", assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(token, List.of(key))).code);
        key.put("crv", "X448");
        assertTrue(assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(token, List.of(key))).getMessage().contains("no OKP signing key"));
    }

    @Test
    void anAkpKeyBoundToAnotherAlgorithmIsRefused() {
        Map<String, Object> vector = load("jws/ML-DSA-44.json");
        String token = String.valueOf(vector.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(vector).get(0));
        key.put("alg", "ML-DSA-65");
        assertTrue(assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(token, List.of(key))).getMessage().contains("no AKP signing key"));
    }

    @Test
    void anEcKeyOnAnotherCurveIsRefused() {
        Map<String, Object> vector = load("jws/ES256K.json");
        String token = String.valueOf(vector.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(vector).get(0));
        key.put("crv", "P-256");
        assertTrue(assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(token, List.of(key))).getMessage().contains("no EC signing key"));
    }

    @Test
    void aCompositeNeedsBothHalves() {
        for (String name : List.of("ML-DSA-44-ES256-draft07", "ML-DSA-87-Ed448-draft03")) {
            for (String half : List.of("--trad-half-corrupted", "--mldsa-half-corrupted")) {
                Map<String, Object> vector = load("jws/" + name + half + ".json");
                assertThrows(OidcError.class, () -> SecEvent.verifyCompactJws(String.valueOf(vector.get("token")), keys(vector)), name + half);
            }
        }
    }
}
