// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.oidc;

import com.iyasec.oidc.crypto.AlgorithmTable;
import com.iyasec.oidc.crypto.IyaJoseProvider;
import com.iyasec.oidc.crypto.JoseProvider;
import com.iyasec.oidc.crypto.NimbusJoseProvider;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.util.Base64URL;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.Map;

/**
 * Verification of every asymmetric JWS algorithm this library accepts: the policy, and
 * the dispatch to a provider.
 *
 * <p>The policy is here and applies to every algorithm whoever implements it: the
 * algorithm comes from the verifier's allow-list; the key must be of the type the
 * algorithm names (an RSA key of {@link #MIN_RSA_BITS} or more, an EC key on the
 * algorithm's curve with full-length coordinates, an OKP key on Ed25519 or Ed448 (for
 * EdDSA the key's {@code crv} decides the curve), an AKP key (RFC 9964) whose
 * {@code alg} is the algorithm). Then {@link AlgorithmTable} names the provider: Nimbus
 * JOSE+JWT for RSA, ECDSA and HMAC, this library's own code
 * ({@link IyaJoseProvider}) for EdDSA, ML-DSA, SLH-DSA and the composites. Either way
 * Nimbus parses the compact JWS ({@link #verifyCompact}).
 */
public final class JwsAlgorithms {
    /** Every asymmetric JWS algorithm this library verifies, in order of preference. */
    public static final List<String> ASYMMETRIC = List.of(
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
            "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
            "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
            "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448");

    /** The smallest RSA modulus accepted, in bits. */
    public static final int MIN_RSA_BITS = 2048;

    private JwsAlgorithms() {}

    /** @return the JWK {@code kty} the algorithm needs, or null for an algorithm this class does not verify */
    public static String keyType(String alg) {
        if (alg == null || !ASYMMETRIC.contains(alg)) return null;
        return switch (alg) {
            case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" -> "RSA";
            case "ES256", "ES384", "ES512", "ES256K" -> "EC";
            case "EdDSA", "Ed25519" -> "OKP";
            default -> "AKP";
        };
    }

    /**
     * @return whether the JWK is a key the algorithm may use: the right {@code kty}, the
     *     algorithm's curve, and for an AKP key the same {@code alg}
     */
    public static boolean keyFits(Map<String, ?> jwk, String alg) {
        String kty = keyType(alg);
        if (kty == null || jwk == null || !kty.equals(text(jwk.get("kty")))) return false;
        String crv = text(jwk.get("crv"));
        return switch (alg) {
            case "ES256" -> "P-256".equals(crv);
            case "ES384" -> "P-384".equals(crv);
            case "ES512" -> "P-521".equals(crv);
            case "ES256K" -> "secp256k1".equals(crv);
            case "EdDSA" -> "Ed25519".equals(crv) || "Ed448".equals(crv);
            case "Ed25519" -> "Ed25519".equals(crv);
            default -> !"AKP".equals(kty) || alg.equals(text(jwk.get("alg")));
        };
    }

    /**
     * Verifies a JWS signature over its signing input with one public JWK.
     *
     * @return true only when the key fits the algorithm and the signature verifies; a
     *     malformed key or signature is false, and the reason is logged
     */
    public static boolean verify(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        if (input == null || signature == null || !acceptable(jwk, alg)) return false;
        try {
            return provider(alg).verifier(jwk, alg).verify(new JWSHeader(JWSAlgorithm.parse(alg)), input, Base64URL.encode(signature));
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * Verifies a compact JWS with one public JWK: Nimbus parses it, its {@code alg} must
     * be {@code alg}, and the key must fit as for {@link #verify}.
     *
     * @return true only when the signature verifies
     */
    public static boolean verifyCompact(Map<String, ?> jwk, String alg, String token) {
        if (token == null || !acceptable(jwk, alg)) return false;
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3) return false;
            for (String part : parts) Codec.b64UrlDecode(part, "a JWS part");
            JWSObject jws = JWSObject.parse(token);
            if (!alg.equals(jws.getHeader().getAlgorithm().getName())) return false;
            // RFC 7797's unencoded payload is refused, as is any crit (the verifiers refuse it).
            if (jws.getHeader().toJSONObject().containsKey("b64")) return false;
            return jws.verify(provider(alg).verifier(jwk, alg));
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * The composite message representative M' = Prefix || Label || 0x00 || PH(M)
     * (draft-ietf-jose-pq-composite-sigs, RFC 10073 with an empty application context).
     */
    public static byte[] compositeMessage(String alg, byte[] input) {
        return IyaJoseProvider.compositeMessage(alg, input);
    }

    /** Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the given context string. */
    public static boolean verifyMlDsa(String alg, byte[] publicKey, byte[] context, byte[] message, byte[] signature) {
        return IyaJoseProvider.verifyMlDsa(alg, publicKey, context, message, signature);
    }

    /** Pure SLH-DSA (FIPS 205 slh_verify) with an empty context. */
    public static boolean verifySlhDsa(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        return IyaJoseProvider.verifySlhDsa(alg, publicKey, message, signature);
    }

    /** RS* (PKCS #1 v1.5) or PS* (PSS, MGF1 with the same hash, salt = hash length) with a JDK key. */
    public static boolean rsa(PublicKey key, String alg, byte[] input, byte[] signature) throws Exception {
        if (!(key instanceof RSAPublicKey rsa) || rsa.getModulus().bitLength() < MIN_RSA_BITS) return false;
        return NimbusJoseProvider.verifyJdk(key, alg, input, signature);
    }

    private static JoseProvider provider(String alg) {
        return AlgorithmTable.provider(AlgorithmTable.jws(alg));
    }

    // The key policy, before any provider sees the key.
    private static boolean acceptable(Map<String, ?> jwk, String alg) {
        if (!keyFits(jwk, alg)) return false;
        try {
            // Every base64url member is decoded strictly here, before a provider decodes it its own way.
            for (String name : List.of("n", "e", "x", "y", "pub")) {
                if (jwk.get(name) != null) b64u(jwk.get(name));
            }
            switch (keyType(alg)) {
                case "RSA": {
                    BigInteger n = new BigInteger(1, b64u(jwk.get("n")));
                    b64u(jwk.get("e"));
                    if (n.bitLength() < MIN_RSA_BITS) {
                        Caught.warn(new IllegalArgumentException("the RSA key is " + n.bitLength() + " bits; at least " + MIN_RSA_BITS + " are required"));
                        return false;
                    }
                    return true;
                }
                case "EC": {
                    int size = "P-384".equals(jwk.get("crv")) ? 48 : "P-521".equals(jwk.get("crv")) ? 66 : 32;
                    return b64u(jwk.get("x")).length == size && b64u(jwk.get("y")).length == size;
                }
                default:
                    return true;
            }
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static byte[] b64u(Object value) {
        if (!(value instanceof String text)) throw new IllegalArgumentException("a key member is not base64url");
        return Codec.b64UrlDecode(text, "a key member");
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
