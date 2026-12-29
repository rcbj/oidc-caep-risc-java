// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.crypto.AlgorithmTable;
import com.iyasec.oidc.crypto.Provider;
import com.iyasec.oidc.ssf.SecEvent;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verify, sign and decrypt with Nimbus (STANDARD) and this library's own code (IYA)
 * at once, from threads released together by a barrier: every valid vector still
 * verifies or decrypts, every negative twin is still refused, and each thread's own
 * signatures verify. Nothing in either provider is shared mutable state.
 */
class ConcurrencyCryptoTest {
    private static final int THREADS = 8;
    private static final int ROUNDS = 3;
    private static final Set<String> JWS = Set.of("RS256", "PS384", "ES256", "ES512", "ES256K",
            "EdDSA", "ML-DSA-44", "ML-DSA-65-ES256", "ML-DSA-87-Ed448");
    private static final Set<String> JWE = Set.of("RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A256KW",
            "ML-KEM-768", "ML-KEM-512+A128KW", "HPKE-0", "HPKE-7-KE");
    private static final List<String> SIGNERS = List.of("RS256", "ES256", "ES256K", "EdDSA", "ML-DSA-44", "ML-DSA-44-ES256");

    @Test
    void concurrencyStandardAndIyaAlgorithmsVerifySignAndDecryptInParallel() throws Exception {
        List<Map<String, Object>> signatures = new ArrayList<>();
        for (Map<String, Object> vector : SignatureVectorsTest.jwsVectors()) {
            if (JWS.contains(String.valueOf(vector.get("alg")))) signatures.add(vector);
        }
        List<Map<String, Object>> encryptions = new ArrayList<>();
        for (Map<String, Object> vector : JweVectorsTest.vectors()) {
            Map<String, Object> header = Jsons.map(vector.get("protected_header"));
            if (JWE.contains(String.valueOf(header.get("alg")))) encryptions.add(vector);
        }
        Set<Provider> seen = ConcurrentHashMap.newKeySet();
        for (Map<String, Object> vector : signatures) seen.add(AlgorithmTable.jws(String.valueOf(vector.get("alg"))).provider());
        assertEquals(Set.of(Provider.STANDARD, Provider.IYA), seen, "the mix covers both providers");
        assertTrue(signatures.size() >= JWS.size() * 2 && encryptions.size() >= JWE.size() * 2);

        List<ClientKey> keys = new ArrayList<>();
        for (String alg : SIGNERS) keys.add(ClientKey.generate(alg));

        List<String> failures = java.util.Collections.synchronizedList(new ArrayList<>());
        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        CyclicBarrier barrier = new CyclicBarrier(THREADS);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < THREADS; t++) {
            int me = t;
            futures.add(pool.submit(() -> {
                barrier.await(30, TimeUnit.SECONDS);
                for (int round = 0; round < ROUNDS; round++) {
                    // Each thread starts at a different place, so different algorithms overlap.
                    for (int i = 0; i < signatures.size(); i++) {
                        Map<String, Object> vector = signatures.get((i + me) % signatures.size());
                        boolean valid = "valid".equals(vector.get("expect"));
                        boolean ok;
                        try {
                            SecEvent.verifyCompactJws(String.valueOf(vector.get("token")), SignatureVectorsTest.keys(vector));
                            ok = true;
                        } catch (OidcError err) {
                            ok = false;
                        }
                        if (ok != valid) failures.add(vector.get("file") + ": verdict " + ok);
                    }
                    for (int i = 0; i < encryptions.size(); i++) {
                        Map<String, Object> vector = encryptions.get((i + me) % encryptions.size());
                        boolean valid = "decrypts".equals(vector.get("expect"))
                                || "decrypts".equals(String.valueOf(Jsons.map(vector.get("expect_by_mode")) == null ? null
                                        : Jsons.map(vector.get("expect_by_mode")).get("development")));
                        List<Map<String, Object>> key = List.of(Jsons.map(vector.get("recipient_private_jwk")));
                        try {
                            byte[] plain = Jwe.decrypt(String.valueOf(vector.get("jwe")), key, true);
                            if (!valid || !String.valueOf(vector.get("plaintext")).equals(new String(plain, StandardCharsets.UTF_8))) {
                                failures.add(vector.get("file") + ": decrypted");
                            }
                        } catch (OidcError err) {
                            if (valid || !Jwe.FAILED.equals(err.getMessage())) failures.add(vector.get("file") + ": " + err.getMessage());
                        }
                    }
                    for (int i = 0; i < keys.size(); i++) {
                        ClientKey key = keys.get((i + me) % keys.size());
                        String alg = key.algorithms().get(0);
                        byte[] input = ("thread " + me + " round " + round).getBytes(StandardCharsets.US_ASCII);
                        if (!JwsAlgorithms.verify(key.publicJwk(), alg, input, key.sign(alg, input))) failures.add(alg + ": own signature");
                    }
                }
                return null;
            }));
        }
        for (Future<?> future : futures) future.get(300, TimeUnit.SECONDS);
        pool.shutdown();
        assertEquals(List.of(), failures);
    }
}
