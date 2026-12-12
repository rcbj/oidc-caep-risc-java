// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.oidc;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Verification of every asymmetric JWS algorithm this library accepts.
 *
 * <p>RSA, ECDSA on the NIST curves and EdDSA (Ed25519 and Ed448) run on the
 * JDK. ES256K (secp256k1, which the JDK no longer has), ML-DSA (FIPS 204,
 * with the context string the composites need), SLH-DSA (FIPS 205) and the
 * SHAKE256 pre-hash run on Bouncy Castle's lightweight API, so no security
 * provider is registered.
 *
 * <p>The algorithm comes from the verifier's allow-list; the key must be of
 * the type the algorithm names: an EC key on the algorithm's curve, an OKP key
 * on Ed25519 or Ed448 (for EdDSA the key's {@code crv} decides the curve), and
 * an AKP key (RFC 9964) whose {@code alg} is the algorithm.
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

    private static final byte[] COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ED25519_SPKI = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    private static final byte[] ED448_SPKI = {0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00};

    private record MlDsa(MLDSAParameters parameters, int publicKey, int signature) {}

    private record Composite(String mlDsa, String traditional, String preHash, String label) {}

    private static final Map<String, MlDsa> ML_DSA = Map.of(
            "ML-DSA-44", new MlDsa(MLDSAParameters.ml_dsa_44, 1312, 2420),
            "ML-DSA-65", new MlDsa(MLDSAParameters.ml_dsa_65, 1952, 3309),
            "ML-DSA-87", new MlDsa(MLDSAParameters.ml_dsa_87, 2592, 4627));

    private static final Map<String, SLHDSAParameters> SLH_DSA = Map.of(
            "SLH-DSA-SHA2-128s", SLHDSAParameters.sha2_128s,
            "SLH-DSA-SHAKE-128s", SLHDSAParameters.shake_128s);

    private static final int SLH_DSA_PUBLIC_KEY = 32;
    private static final int SLH_DSA_SIGNATURE = 7856;

    // draft-ietf-jose-pq-composite-sigs-07 (and -03 for the last two).
    private static final Map<String, Composite> COMPOSITES = Map.of(
            "ML-DSA-44-ES256", new Composite("ML-DSA-44", "P-256", "SHA-256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
            "ML-DSA-65-ES256", new Composite("ML-DSA-65", "P-256", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
            "ML-DSA-65-ES384", new Composite("ML-DSA-65", "P-384", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
            "ML-DSA-87-ES384", new Composite("ML-DSA-87", "P-384", "SHA-512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
            "ML-DSA-44-Ed25519", new Composite("ML-DSA-44", "Ed25519", "SHA-512", "COMPSIG-MLDSA44-Ed25519-SHA512"),
            "ML-DSA-65-Ed25519", new Composite("ML-DSA-65", "Ed25519", "SHA-512", "COMPSIG-MLDSA65-Ed25519-SHA512"),
            "ML-DSA-87-Ed448", new Composite("ML-DSA-87", "Ed448", "SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256"));

    private JwsAlgorithms() {}

    /** @return the JWK {@code kty} the algorithm needs, or null for an algorithm this class does not verify */
    public static String keyType(String alg) {
        if (alg == null) return null;
        return switch (alg) {
            case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" -> "RSA";
            case "ES256", "ES384", "ES512", "ES256K" -> "EC";
            case "EdDSA", "Ed25519" -> "OKP";
            default -> ML_DSA.containsKey(alg) || SLH_DSA.containsKey(alg) || COMPOSITES.containsKey(alg) ? "AKP" : null;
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
        if (!keyFits(jwk, alg) || input == null || signature == null) return false;
        try {
            switch (keyType(alg)) {
                case "RSA":
                    return rsa(jwk, alg, input, signature);
                case "EC": {
                    String crv = text(jwk.get("crv"));
                    int size = fieldSize(crv);
                    byte[] x = b64u(jwk.get("x"));
                    byte[] y = b64u(jwk.get("y"));
                    if (x.length != size || y.length != size || signature.length != 2 * size) return false;
                    return ecdsaRaw(crv, x, y, hashOf(alg), input, signature);
                }
                case "OKP":
                    return eddsa(text(jwk.get("crv")), b64u(jwk.get("x")), input, signature);
                default:
                    byte[] pub = b64u(jwk.get("pub"));
                    if (ML_DSA.containsKey(alg)) return verifyMlDsa(alg, pub, new byte[0], input, signature);
                    if (SLH_DSA.containsKey(alg)) return verifySlhDsa(alg, pub, input, signature);
                    return composite(alg, pub, input, signature);
            }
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
        Composite composite = COMPOSITES.get(alg);
        if (composite == null) throw new IllegalArgumentException(alg + " is not a composite algorithm");
        byte[] label = composite.label.getBytes(StandardCharsets.US_ASCII);
        byte[] preHash = preHash(composite.preHash, input);
        byte[] out = new byte[COMPOSITE_PREFIX.length + label.length + 1 + preHash.length];
        System.arraycopy(COMPOSITE_PREFIX, 0, out, 0, COMPOSITE_PREFIX.length);
        System.arraycopy(label, 0, out, COMPOSITE_PREFIX.length, label.length);
        out[COMPOSITE_PREFIX.length + label.length] = 0;
        System.arraycopy(preHash, 0, out, COMPOSITE_PREFIX.length + label.length + 1, preHash.length);
        return out;
    }

    /** Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the given context string. */
    public static boolean verifyMlDsa(String alg, byte[] publicKey, byte[] context, byte[] message, byte[] signature) {
        MlDsa spec = ML_DSA.get(alg);
        if (spec == null || publicKey == null || publicKey.length != spec.publicKey
                || signature == null || signature.length != spec.signature) {
            return false;
        }
        try {
            MLDSAPublicKeyParameters key = new MLDSAPublicKeyParameters(spec.parameters, publicKey);
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, context == null || context.length == 0 ? key : new ParametersWithContext(key, context));
            signer.update(message, 0, message.length);
            return signer.verifySignature(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** Pure SLH-DSA (FIPS 205 slh_verify) with an empty context. */
    public static boolean verifySlhDsa(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        SLHDSAParameters parameters = SLH_DSA.get(alg);
        if (parameters == null || publicKey == null || publicKey.length != SLH_DSA_PUBLIC_KEY
                || signature == null || signature.length != SLH_DSA_SIGNATURE) {
            return false;
        }
        try {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(false, new SLHDSAPublicKeyParameters(parameters, publicKey));
            return signer.verifySignature(message, signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static boolean composite(String alg, byte[] pub, byte[] input, byte[] signature) throws Exception {
        Composite composite = COMPOSITES.get(alg);
        MlDsa mlDsa = ML_DSA.get(composite.mlDsa);
        if (pub.length <= mlDsa.publicKey || signature.length <= mlDsa.signature) return false;
        byte[] mlPub = Arrays.copyOfRange(pub, 0, mlDsa.publicKey);
        byte[] tradPub = Arrays.copyOfRange(pub, mlDsa.publicKey, pub.length);
        byte[] mlSig = Arrays.copyOfRange(signature, 0, mlDsa.signature);
        byte[] tradSig = Arrays.copyOfRange(signature, mlDsa.signature, signature.length);
        byte[] message = compositeMessage(alg, input);
        boolean traditional = composite.traditional.startsWith("Ed")
                ? eddsa(composite.traditional, tradPub, message, tradSig)
                : compositeEcdsa(composite.traditional, tradPub, message, tradSig);
        boolean post = verifyMlDsa(composite.mlDsa, mlPub, composite.label.getBytes(StandardCharsets.US_ASCII), message, mlSig);
        return traditional && post;
    }

    // -07 (RFC 10073): 0x04||x||y and a DER Ecdsa-Sig-Value. -03: x||y and r||s.
    private static boolean compositeEcdsa(String crv, byte[] pub, byte[] message, byte[] signature) throws Exception {
        int size = fieldSize(crv);
        byte[] x;
        byte[] y;
        if (pub.length == 2 * size) {
            x = Arrays.copyOfRange(pub, 0, size);
            y = Arrays.copyOfRange(pub, size, 2 * size);
        } else if (pub.length == 2 * size + 1 && pub[0] == 0x04) {
            x = Arrays.copyOfRange(pub, 1, size + 1);
            y = Arrays.copyOfRange(pub, size + 1, 2 * size + 1);
        } else {
            return false;
        }
        if (signature.length < 8 || signature.length > 2 * size + 8) return false;
        String hash = "P-384".equals(crv) ? "SHA-384" : "SHA-256";
        boolean der = signature[0] == 0x30 && (signature[1] & 0xff) == signature.length - 2;
        if (der && ecdsaDer(crv, x, y, hash, message, signature)) return true;
        return signature.length == 2 * size && ecdsaRaw(crv, x, y, hash, message, signature);
    }

    private static boolean rsa(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) throws Exception {
        BigInteger n = new BigInteger(1, b64u(jwk.get("n")));
        BigInteger e = new BigInteger(1, b64u(jwk.get("e")));
        if (n.bitLength() < MIN_RSA_BITS) {
            Caught.warn(new IllegalArgumentException("the RSA key is " + n.bitLength() + " bits; at least " + MIN_RSA_BITS + " are required"));
            return false;
        }
        PublicKey key = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
        return rsa(key, alg, input, signature);
    }

    /** RS* (PKCS #1 v1.5) or PS* (PSS, MGF1 with the same hash, salt = hash length) with a JDK key. */
    public static boolean rsa(PublicKey key, String alg, byte[] input, byte[] signature) throws Exception {
        if (!(key instanceof RSAPublicKey rsa) || rsa.getModulus().bitLength() < MIN_RSA_BITS) return false;
        String hash = hashOf(alg);
        Signature verifier;
        if (alg.startsWith("PS")) {
            verifier = Signature.getInstance("RSASSA-PSS");
            int salt = MessageDigest.getInstance(hash).getDigestLength();
            verifier.setParameter(new PSSParameterSpec(hash, "MGF1", new MGF1ParameterSpec(hash), salt, 1));
        } else {
            verifier = Signature.getInstance(hash.replace("-", "") + "withRSA");
        }
        verifier.initVerify(key);
        verifier.update(input);
        return verifier.verify(signature);
    }

    private static boolean ecdsaRaw(String crv, byte[] x, byte[] y, String hash, byte[] input, byte[] signature) throws Exception {
        int size = fieldSize(crv);
        if (signature.length != 2 * size) return false;
        X9ECParameters curve = CustomNamedCurves.getByName(curveName(crv));
        BigInteger bx = new BigInteger(1, x);
        BigInteger by = new BigInteger(1, y);
        // Throws when the point is not on the curve.
        org.bouncycastle.math.ec.ECPoint point = curve.getCurve().validatePoint(bx, by);
        if ("secp256k1".equals(crv)) {
            ECDSASigner signer = new ECDSASigner();
            signer.init(false, new ECPublicKeyParameters(point, new ECDomainParameters(curve)));
            byte[] digest = MessageDigest.getInstance(hash).digest(input);
            return signer.verifySignature(digest,
                    new BigInteger(1, Arrays.copyOfRange(signature, 0, size)),
                    new BigInteger(1, Arrays.copyOfRange(signature, size, 2 * size)));
        }
        Signature verifier = Signature.getInstance(hash.replace("-", "") + "withECDSAinP1363Format");
        verifier.initVerify(ecKey(crv, bx, by));
        verifier.update(input);
        return verifier.verify(signature);
    }

    private static boolean ecdsaDer(String crv, byte[] x, byte[] y, String hash, byte[] input, byte[] signature) {
        try {
            BigInteger bx = new BigInteger(1, x);
            BigInteger by = new BigInteger(1, y);
            CustomNamedCurves.getByName(curveName(crv)).getCurve().validatePoint(bx, by);
            Signature verifier = Signature.getInstance(hash.replace("-", "") + "withECDSA");
            verifier.initVerify(ecKey(crv, bx, by));
            verifier.update(input);
            return verifier.verify(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static PublicKey ecKey(String crv, BigInteger x, BigInteger y) throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec(curveName(crv)));
        ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), spec));
    }

    // PureEdDSA (RFC 8032): Ed25519, or Ed448 with an empty context.
    private static boolean eddsa(String crv, byte[] x, byte[] message, byte[] signature) throws Exception {
        byte[] prefix;
        int signatureLength;
        if ("Ed25519".equals(crv) && x.length == 32) {
            prefix = ED25519_SPKI;
            signatureLength = 64;
        } else if ("Ed448".equals(crv) && x.length == 57) {
            prefix = ED448_SPKI;
            signatureLength = 114;
        } else {
            return false;
        }
        if (signature.length != signatureLength) return false;
        byte[] spki = Arrays.copyOf(prefix, prefix.length + x.length);
        System.arraycopy(x, 0, spki, prefix.length, x.length);
        PublicKey key = KeyFactory.getInstance(crv).generatePublic(new X509EncodedKeySpec(spki));
        Signature verifier = Signature.getInstance(crv);
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
    }

    private static byte[] preHash(String name, byte[] input) {
        try {
            if ("SHAKE256".equals(name)) {
                SHAKEDigest shake = new SHAKEDigest(256);
                shake.update(input, 0, input.length);
                byte[] out = new byte[64];
                shake.doFinal(out, 0, out.length);
                return out;
            }
            return MessageDigest.getInstance(name).digest(input);
        } catch (java.security.NoSuchAlgorithmException err) {
            Caught.error(err);
            throw new IllegalStateException(name + " is not available", err);
        }
    }

    private static String hashOf(String alg) {
        if (alg.endsWith("384")) return "SHA-384";
        if (alg.endsWith("512")) return "SHA-512";
        return "SHA-256";
    }

    private static int fieldSize(String crv) {
        return switch (crv == null ? "" : crv) {
            case "P-256", "secp256k1" -> 32;
            case "P-384" -> 48;
            case "P-521" -> 66;
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    private static String curveName(String crv) {
        return switch (crv) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            case "P-521" -> "secp521r1";
            case "secp256k1" -> "secp256k1";
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    private static byte[] b64u(Object value) {
        if (!(value instanceof String text) || !text.matches("[A-Za-z0-9_-]*")) {
            throw new IllegalArgumentException("a key member is not base64url");
        }
        return Base64.getUrlDecoder().decode(text);
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
