// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

import java.util.ArrayList;
import java.util.List;

/**
 * The one place a provider is chosen: one row per JWS algorithm, JWE key management
 * algorithm and JWE content encryption algorithm this library accepts.
 *
 * <p>{@link Provider#STANDARD} is Nimbus JOSE+JWT 10.11.1. {@link Provider#IYA} is this
 * library's own code, kept only for what no released Nimbus supports; each such row
 * names, in {@code expectedIn}, the release expected to add it. Moving an algorithm to
 * Nimbus is changing its row here once that release passes the interoperability vectors
 * ({@code AlgorithmTableTest} lists the rows still waiting).
 *
 * <p>The table is immutable and built once, when the class is initialised, so readers on
 * any thread see the same rows and nothing is registered per call.
 */
public final class AlgorithmTable {
    /** What a row names. */
    public enum Kind { JWS, JWE_ALG, JWE_ENC }

    /**
     * One algorithm.
     *
     * @param kind JWS, JWE key management or JWE content encryption
     * @param name the JOSE name
     * @param curve for a row that depends on the key's curve, that curve; null for any
     * @param provider who implements it
     * @param expectedIn for an IYA row, the standard library release expected to support it
     */
    public record Row(Kind kind, String name, String curve, Provider provider, String expectedIn) {}

    private static final String NIMBUS_11 = "nimbus-jose-jwt 11.0 (ML-DSA and AKP keys; unreleased)";
    private static final String NIMBUS_TINK = "nimbus-jose-jwt with Google Tink, its optional dependency for"
            + " OKP keys (not added; Ed448 signing in 11.0, unreleased)";
    private static final String NIMBUS_X25519 = "nimbus-jose-jwt with Google Tink, its optional dependency"
            + " for X25519 (not added)";
    private static final String NONE = "none announced";

    private static final List<Row> ROWS;

    static {
        List<Row> rows = new ArrayList<>();
        for (String alg : List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
                "ES256", "ES384", "ES512", "ES256K", "HS256", "HS384", "HS512")) {
            rows.add(new Row(Kind.JWS, alg, null, Provider.STANDARD, null));
        }
        rows.add(new Row(Kind.JWS, "EdDSA", null, Provider.IYA, NIMBUS_TINK));
        rows.add(new Row(Kind.JWS, "Ed25519", null, Provider.IYA, NIMBUS_TINK));
        for (String alg : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
            rows.add(new Row(Kind.JWS, alg, null, Provider.IYA, NIMBUS_11));
        }
        for (String alg : List.of("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
                "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
                "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")) {
            rows.add(new Row(Kind.JWS, alg, null, Provider.IYA, NONE + " (draft-ietf-cose-sphincs-plus,"
                    + " draft-ietf-jose-pq-composite-sigs)"));
        }

        rows.add(new Row(Kind.JWE_ALG, "RSA-OAEP-256", null, Provider.STANDARD, null));
        for (String alg : List.of("ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW")) {
            // The curve rows come first: lookups take the first match.
            rows.add(new Row(Kind.JWE_ALG, alg, "X25519", Provider.IYA, NIMBUS_X25519));
            rows.add(new Row(Kind.JWE_ALG, alg, "X448", Provider.IYA, NONE));
            rows.add(new Row(Kind.JWE_ALG, alg, null, Provider.STANDARD, null));
        }
        for (String alg : List.of("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
                "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW")) {
            rows.add(new Row(Kind.JWE_ALG, alg, null, Provider.IYA, NONE + " (draft-ietf-jose-pqc-kem)"));
        }
        for (String suite : Hpke.SUITES.keySet()) {
            rows.add(new Row(Kind.JWE_ALG, suite, null, Provider.IYA, NONE + " (draft-ietf-jose-hpke-encrypt)"));
        }
        for (String suite : Hpke.SUITES.keySet()) {
            if ("HPKE-4".equals(suite) || "HPKE-6".equals(suite)) continue;
            rows.add(new Row(Kind.JWE_ALG, suite + "-KE", null, Provider.IYA, NONE + " (draft-ietf-jose-hpke-encrypt)"));
        }

        // Nimbus decrypts the content of every JWE but Integrated HPKE, which has no enc;
        // an IYA key management algorithm hands Nimbus the content key.
        for (String enc : List.of("A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512")) {
            rows.add(new Row(Kind.JWE_ENC, enc, null, Provider.STANDARD, null));
        }
        ROWS = List.copyOf(rows);
    }

    private AlgorithmTable() {}

    /** @return every row */
    public static List<Row> rows() {
        return ROWS;
    }

    /** @return the row for a JWS algorithm, or null */
    public static Row jws(String alg) {
        return find(Kind.JWS, alg, null);
    }

    /** @return the row for a JWE key management algorithm with a key on {@code curve} (null for none), or null */
    public static Row jweAlg(String alg, String curve) {
        return find(Kind.JWE_ALG, alg, curve);
    }

    /** @return the row for a JWE content encryption algorithm, or null */
    public static Row jweEnc(String enc) {
        return find(Kind.JWE_ENC, enc, null);
    }

    /** @return the provider of a row */
    public static JoseProvider provider(Row row) {
        return row.provider() == Provider.STANDARD ? NimbusJoseProvider.INSTANCE : IyaJoseProvider.INSTANCE;
    }

    private static Row find(Kind kind, String name, String curve) {
        if (name == null) return null;
        for (Row row : ROWS) {
            if (row.kind() == kind && row.name().equals(name) && (row.curve() == null || row.curve().equals(curve))) return row;
        }
        return null;
    }
}
