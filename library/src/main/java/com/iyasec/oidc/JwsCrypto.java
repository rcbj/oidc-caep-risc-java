// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.crypto.IyaJoseProvider;
import com.iyasec.oidc.crypto.NimbusJoseProvider;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * JWS sign and verify with JDK keys, and the table of the algorithms the library
 * names. HMAC is used only when an ID token names it. RSA, ECDSA and HMAC run on Nimbus
 * JOSE+JWT, Ed25519 on this library's own code ({@code crypto.AlgorithmTable}).
 */
public final class JwsCrypto {
    /** Every asymmetric algorithm this library verifies, in order of preference (JwsAlgorithms.ASYMMETRIC). */
    public static final List<String> SUPPORTED = JwsAlgorithms.ASYMMETRIC;

    private static final Map<String, String[]> ALGS = new LinkedHashMap<>();
    private static final byte[] ED25519_X509_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    static {
        put("RS256", "RSA", "SHA-256", "pkcs1");
        put("RS384", "RSA", "SHA-384", "pkcs1");
        put("RS512", "RSA", "SHA-512", "pkcs1");
        put("PS256", "RSA", "SHA-256", "pss");
        put("PS384", "RSA", "SHA-384", "pss");
        put("PS512", "RSA", "SHA-512", "pss");
        put("ES256", "EC", "SHA-256", "p1363");
        put("ES384", "EC", "SHA-384", "p1363");
        put("ES512", "EC", "SHA-512", "p1363");
        put("EdDSA", "OKP", "", "eddsa");
        put("Ed25519", "OKP", "", "eddsa");
        // Verified only (JwsAlgorithms); this library does not sign with them.
        for (String name : JwsAlgorithms.ASYMMETRIC) {
            if (!ALGS.containsKey(name)) put(name, JwsAlgorithms.keyType(name), "", "verify-only");
        }
        put("HS256", "oct", "SHA-256", "hmac");
        put("HS384", "oct", "SHA-384", "hmac");
        put("HS512", "oct", "SHA-512", "hmac");
    }

    private JwsCrypto() {}

    private static void put(String alg, String kty, String hash, String mode) {
        ALGS.put(alg, new String[] {kty, hash, mode});
    }

    public static String[] alg(String name) {
        return ALGS.get(name);
    }

    public static PublicKey publicKey(Map<String, Object> jwk) {
        try {
            String kty = string(jwk.get("kty"));
            if ("RSA".equals(kty)) {
                RSAPublicKeySpec spec = new RSAPublicKeySpec(uint(string(jwk.get("n"))), uint(string(jwk.get("e"))));
                return KeyFactory.getInstance("RSA").generatePublic(spec);
            }
            if ("EC".equals(kty)) {
                String curve = string(jwk.get("crv"));
                String name = switch (curve == null ? "" : curve) {
                    case "P-256" -> "secp256r1";
                    case "P-384" -> "secp384r1";
                    case "P-521" -> "secp521r1";
                    default -> throw new IllegalArgumentException(curve);
                };
                int size = "P-521".equals(curve) ? 66 : "P-384".equals(curve) ? 48 : 32;
                byte[] x = Codec.b64UrlDecode(string(jwk.get("x")), "x");
                byte[] y = Codec.b64UrlDecode(string(jwk.get("y")), "y");
                if (x.length != size || y.length != size) throw new IllegalArgumentException("EC coordinate length");
                java.security.AlgorithmParameters parameters = java.security.AlgorithmParameters.getInstance("EC");
                parameters.init(new java.security.spec.ECGenParameterSpec(name));
                ECParameterSpec ec = parameters.getParameterSpec(ECParameterSpec.class);
                ECPublicKeySpec spec = new ECPublicKeySpec(new ECPoint(new BigInteger(1, x), new BigInteger(1, y)), ec);
                return KeyFactory.getInstance("EC").generatePublic(spec);
            }
            if ("OKP".equals(kty)) {
                if (jwk.get("crv") != null && !"Ed25519".equals(string(jwk.get("crv")))) {
                    throw new IllegalArgumentException(string(jwk.get("crv")));
                }
                byte[] raw = Codec.b64UrlDecode(string(jwk.get("x")), "x");
                byte[] encoded = Arrays.copyOf(ED25519_X509_PREFIX, ED25519_X509_PREFIX.length + raw.length);
                System.arraycopy(raw, 0, encoded, ED25519_X509_PREFIX.length, raw.length);
                return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded));
            }
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("signature", "the transmitter's key " + (jwk.get("kid") == null ? "" : jwk.get("kid")) + " cannot be read: " + err, err);
        }
        throw new OidcError("signature", "the key type " + jwk.get("kty") + " cannot be read");
    }

    /**
     * Reads a PKCS#8 PEM private key for {@code alg} as a JDK key. The key is checked
     * by {@link ClientKey}: RSA of at least 2048 bits, an EC curve named by its OID and
     * matching the algorithm (secp256k1 is ES256K, never ES256), Ed25519 or Ed448 for
     * EdDSA, X25519/X448 refused. The library itself signs with {@link ClientKey}.
     *
     * @param pem the PEM
     * @param alg the algorithm the key must fit
     * @return the JDK key
     */
    public static PrivateKey loadPrivateKey(String pem, String alg) {
        ClientKey checked = ClientKey.fromPem(pem);
        if (!checked.algorithms().contains(alg)) {
            throw new OidcError("config", "the private key could not be read as " + alg + ": key type does not match " + alg + " (" + checked.describe() + ")");
        }
        try {
            String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
            return readPkcs8(Base64.getDecoder().decode(body));
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("config", "the private key could not be read as " + alg + ": " + err, err);
        }
    }

    public static String signCompact(Map<String, Object> header, Map<String, Object> payload, PrivateKey key, String alg) {
        try {
            String signingInput = Codec.b64UrlEncode(Jsons.write(header).getBytes(java.nio.charset.StandardCharsets.UTF_8))
                    + "." + Codec.b64UrlEncode(Jsons.write(payload).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] signature = sign(key, alg, signingInput.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            return signingInput + "." + Codec.b64UrlEncode(signature);
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("protocol", "the client assertion could not be signed: " + err, err);
        }
    }

    public static byte[] sign(PrivateKey key, String alg, byte[] input) {
        String[] spec = ALGS.get(alg);
        try {
            if ("hmac".equals(spec[2])) return NimbusJoseProvider.signHmac(key.getEncoded(), alg, input);
            if ("RSA".equals(spec[0]) || "EC".equals(spec[0])) return NimbusJoseProvider.signJdk(key, alg, input);
            return IyaJoseProvider.signJdkEd25519(key, input);
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("protocol", "the client assertion could not be signed: " + err, err);
        }
    }

    public static boolean verify(PublicKey key, String alg, byte[] input, byte[] signature) {
        return verifyAny(key, alg, input, signature);
    }

    /**
     * The shortest key RFC 7518 section 3.2 allows for an HMAC algorithm: the hash's output size
     * (HS256 32, HS384 48, HS512 64 octets). 0 for any other algorithm.
     */
    public static int hmacMinimumKeyOctets(String alg) {
        String[] spec = ALGS.get(alg);
        if (spec == null || !"hmac".equals(spec[2])) return 0;
        return Integer.parseInt(spec[1].substring(4)) / 8;
    }

    /** Verifies an HMAC; false for a secret shorter than {@link #hmacMinimumKeyOctets}. */
    public static boolean verifyHmac(byte[] secret, String alg, byte[] input, byte[] signature) {
        String[] spec = ALGS.get(alg);
        if (spec == null || !"hmac".equals(spec[2]) || secret == null || input == null || signature == null) return false;
        if (secret.length < hmacMinimumKeyOctets(alg)) return false;
        try {
            return NimbusJoseProvider.verifyHmac(secret, alg, input, signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static boolean verifyAny(Object key, String alg, byte[] input, byte[] signature) {
        String[] spec = ALGS.get(alg);
        if (spec == null || key == null || "hmac".equals(spec[2]) || "verify-only".equals(spec[2])) return false;
        try {
            if ("RSA".equals(spec[0]) || "EC".equals(spec[0])) return NimbusJoseProvider.verifyJdk((PublicKey) key, alg, input, signature);
            return IyaJoseProvider.verifyJdkEd25519((PublicKey) key, input, signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static PrivateKey readPkcs8(byte[] der) throws GeneralSecurityException {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
        GeneralSecurityException last = null;
        for (String algorithm : new String[] {"RSA", "EC", "Ed25519", "Ed448"}) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(spec);
            } catch (GeneralSecurityException err) {
                // The next algorithm name may accept this PKCS#8 key.
                last = err;
            }
        }
        throw last;
    }

    private static BigInteger uint(String value) {
        return new BigInteger(1, Codec.b64UrlDecode(value, "integer"));
    }

    private static String string(Object value) {
        return value instanceof String text ? text : null;
    }

    public static Set<String> algorithms() {
        return ALGS.keySet();
    }
}
