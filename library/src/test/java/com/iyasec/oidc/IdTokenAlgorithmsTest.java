// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every algorithm this library accepts for ID tokens, signed here and checked through
 * IdToken.validate: the library's own crypto against a signer written for the test.
 */
class IdTokenAlgorithmsTest {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String SECRET = "a-client-secret-of-sixty-four-characters-for-hs512-0123456789abc";

    /** A public JWK (or the secret for HMAC) and a signing function. */
    record Signer(Map<String, Object> jwk, UnaryOperator<byte[]> sign) {}

    @Test
    void everyAcceptedAlgorithmVerifiesAnIdToken() throws Exception {
        List<String> failed = new ArrayList<>();
        for (String alg : JwsCrypto.algorithms()) {
            if (!roundTrip(alg)) failed.add(alg);
        }
        assertEquals(List.of(), failed);
    }

    @Test
    void aTokenSignedByAnotherKeyIsRefused() throws Exception {
        for (String alg : List.of("ML-DSA-44", "ES256K", "ML-DSA-65-ES384", "ML-DSA-87-Ed448", "SLH-DSA-SHAKE-128s")) {
            Signer signer = signer(alg);
            Signer other = signer(alg);
            String token = idToken(alg, other);
            OidcError err = assertThrows(OidcError.class, () -> IdToken.validate(token, checks(alg, signer)), alg);
            assertEquals("signature", err.code, alg);
        }
    }

    @Test
    void anHmacSecretOneOctetShortOfTheHashIsRefused() {
        for (String alg : List.of("HS256", "HS384", "HS512")) {
            int size = Integer.parseInt(alg.substring(2)) / 8;
            String secret = "s".repeat(size - 1);
            String token = idToken(alg, hmacSigner(alg, secret));
            Map<String, Object> checks = hmacChecks(alg, secret);
            OidcError err = assertThrows(OidcError.class, () -> IdToken.validate(token, checks), alg);
            assertEquals("signature", err.code, alg);
            assertTrue(err.getMessage().contains("the client secret is " + (size - 1) + " octets; " + alg
                    + " needs at least " + size + " (RFC 7518 section 3.2)"), err.getMessage());
        }
    }

    @Test
    void anHmacSecretExactlyTheHashLengthVerifies() {
        for (String alg : List.of("HS256", "HS384", "HS512")) {
            String secret = "s".repeat(Integer.parseInt(alg.substring(2)) / 8);
            String token = idToken(alg, hmacSigner(alg, secret));
            assertEquals("user-1", IdToken.validate(token, hmacChecks(alg, secret)).get("sub"), alg);
        }
    }

    @Test
    void theLengthIsCountedInOctetsNotCharacters() {
        // 31 characters, 32 octets in UTF-8: long enough for HS256.
        String secret = "\u00e9" + "s".repeat(30);
        assertEquals(32, secret.getBytes(StandardCharsets.UTF_8).length);
        String token = idToken("HS256", hmacSigner("HS256", secret));
        assertEquals("user-1", IdToken.validate(token, hmacChecks("HS256", secret)).get("sub"));
    }

    private static Signer hmacSigner(String alg, String secret) {
        return new Signer(Map.of(), data -> hmac("HmacSHA" + alg.substring(2), secret, data));
    }

    private static Map<String, Object> hmacChecks(String alg, String secret) {
        Map<String, Object> checks = checks(alg, null);
        checks.put("clientSecret", secret);
        return checks;
    }

    /** Signs an ID token with a fresh key and validates it; a flipped signature octet must fail. */
    static boolean roundTrip(String alg) throws Exception {
        Signer signer = signer(alg);
        String token = idToken(alg, signer);
        Map<String, Object> payload = IdToken.validate(token, checks(alg, signer));
        if (!"user-1".equals(payload.get("sub"))) return false;
        String[] parts = token.split("\\.");
        byte[] signature = Codec.b64UrlDecode(parts[2], "signature");
        signature[signature.length / 2] ^= 1;
        String forged = parts[0] + "." + parts[1] + "." + Codec.b64UrlEncode(signature);
        assertThrows(OidcError.class, () -> IdToken.validate(forged, checks(alg, signer)), alg);
        return true;
    }

    private static Map<String, Object> checks(String alg, Signer signer) {
        Map<String, Object> checks = new LinkedHashMap<>();
        checks.put("algorithms", List.of(alg));
        checks.put("issuer", "https://sts.example.test/realms/interop");
        checks.put("clientId", "client-1");
        checks.put("jwks", alg.startsWith("HS") ? List.of() : List.of(signer.jwk));
        if (alg.startsWith("HS")) checks.put("clientSecret", SECRET);
        return checks;
    }

    @Test
    void anIdTokenWithAB64HeaderMemberIsRefused() throws Exception {
        for (String alg : List.of("ES256", "ML-DSA-44")) {
            Signer signer = signer(alg);
            for (Object value : new Object[] {true, false}) {
                String token = idToken(alg, signer, Map.of("b64", value));
                OidcError err = assertThrows(OidcError.class, () -> IdToken.validate(token, checks(alg, signer)), alg);
                assertEquals("the ID token has a b64 header (RFC 7797), which this client refuses", err.getMessage(), alg);
            }
            // The same token without the member is accepted.
            assertEquals("user-1", IdToken.validate(idToken(alg, signer), checks(alg, signer)).get("sub"), alg);
        }
    }

    private static String idToken(String alg, Signer signer) {
        return idToken(alg, signer, Map.of());
    }

    private static String idToken(String alg, Signer signer, Map<String, Object> extraHeader) {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        if (!alg.startsWith("HS")) header.put("kid", signer.jwk.get("kid"));
        header.putAll(extraHeader);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", "https://sts.example.test/realms/interop");
        payload.put("aud", "client-1");
        payload.put("sub", "user-1");
        payload.put("iat", now);
        payload.put("exp", now + 300);
        String input = Codec.b64UrlEncode(Jsons.write(header).getBytes(StandardCharsets.UTF_8))
                + "." + Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
        return input + "." + Codec.b64UrlEncode(signer.sign.apply(input.getBytes(StandardCharsets.US_ASCII)));
    }

    static Signer signer(String alg) throws Exception {
        String kid = alg.toLowerCase() + "-" + RANDOM.nextInt(1_000_000);
        if (alg.startsWith("HS")) {
            return new Signer(Map.of(), data -> hmac("Hmac" + "SHA" + alg.substring(2), data));
        }
        if (alg.startsWith("RS") || alg.startsWith("PS")) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
            Map<String, Object> jwk = jwk("RSA", kid, "n", unsigned(pub.getModulus()), "e", unsigned(pub.getPublicExponent()));
            String hash = "SHA-" + alg.substring(2);
            return new Signer(jwk, data -> jdk(alg.startsWith("PS") ? "RSASSA-PSS" : "SHA" + alg.substring(2) + "withRSA",
                    alg.startsWith("PS") ? new PSSParameterSpec(hash, "MGF1", new MGF1ParameterSpec(hash), Integer.parseInt(alg.substring(2)) / 8, 1) : null,
                    pair, data));
        }
        if (alg.equals("ES256K")) {
            AsymmetricCipherKeyPair pair = secp256k1();
            ECPublicKeyParameters pub = (ECPublicKeyParameters) pair.getPublic();
            Map<String, Object> jwk = jwk("EC", kid, "crv", "secp256k1",
                    "x", fixed(pub.getQ().getAffineXCoord().toBigInteger(), 32), "y", fixed(pub.getQ().getAffineYCoord().toBigInteger(), 32));
            return new Signer(jwk, data -> {
                ECDSASigner ecdsa = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
                ecdsa.init(true, pair.getPrivate());
                BigInteger[] rs = ecdsa.generateSignature(sha("SHA-256", data));
                return concat(fixed(rs[0], 32), fixed(rs[1], 32));
            });
        }
        if (alg.startsWith("ES")) {
            String curve = alg.equals("ES256") ? "P-256" : alg.equals("ES384") ? "P-384" : "P-521";
            KeyPair pair = ec(curve);
            int size = alg.equals("ES512") ? 66 : Integer.parseInt(alg.substring(2)) / 8;
            ECPublicKey pub = (ECPublicKey) pair.getPublic();
            Map<String, Object> jwk = jwk("EC", kid, "crv", curve, "x", fixed(pub.getW().getAffineX(), size), "y", fixed(pub.getW().getAffineY(), size));
            return new Signer(jwk, data -> jdk("SHA" + alg.substring(2) + "withECDSAinP1363Format", null, pair, data));
        }
        if (alg.equals("EdDSA") || alg.equals("Ed25519")) {
            // EdDSA here is Ed448 (the curve comes from the key); Ed25519 is the other alg.
            String curve = alg.equals("Ed25519") ? "Ed25519" : "Ed448";
            KeyPair pair = KeyPairGenerator.getInstance(curve).generateKeyPair();
            Map<String, Object> jwk = jwk("OKP", kid, "crv", curve, "x", rawEd(pair, curve));
            return new Signer(jwk, data -> jdk(curve, null, pair, data));
        }
        if (alg.startsWith("SLH-DSA")) {
            SLHDSAParameters parameters = alg.contains("SHAKE") ? SLHDSAParameters.shake_128s : SLHDSAParameters.sha2_128s;
            SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
            generator.init(new SLHDSAKeyGenerationParameters(RANDOM, parameters));
            AsymmetricCipherKeyPair pair = generator.generateKeyPair();
            Map<String, Object> jwk = jwk("AKP", kid, "alg", alg, "pub", ((SLHDSAPublicKeyParameters) pair.getPublic()).getEncoded());
            return new Signer(jwk, data -> {
                SLHDSASigner slh = new SLHDSASigner();
                slh.init(true, pair.getPrivate());
                try {
                    return slh.generateSignature(data);
                } catch (Exception err) {
                    throw new IllegalStateException(err);
                }
            });
        }
        if (alg.startsWith("ML-DSA-") && alg.length() == 9) {
            AsymmetricCipherKeyPair pair = mlDsa(alg);
            Map<String, Object> jwk = jwk("AKP", kid, "alg", alg, "pub", ((MLDSAPublicKeyParameters) pair.getPublic()).getEncoded());
            return new Signer(jwk, data -> mlDsaSign(pair, new byte[0], data));
        }
        return composite(alg, kid);
    }

    // Composite (draft-ietf-jose-pq-composite-sigs-07 form): pub = ML-DSA || 0x04||x||y (or the
    // Ed key), signature = ML-DSA(M', ctx = Label) || DER ECDSA(M') (or EdDSA(M')).
    private static Signer composite(String alg, String kid) throws Exception {
        String mlName = alg.substring(0, 9);
        String trad = alg.substring(10);
        String label = switch (alg) {
            case "ML-DSA-44-ES256" -> "COMPSIG-MLDSA44-ECDSA-P256-SHA256";
            case "ML-DSA-65-ES256" -> "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
            case "ML-DSA-65-ES384" -> "COMPSIG-MLDSA65-ECDSA-P384-SHA512";
            case "ML-DSA-87-ES384" -> "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
            case "ML-DSA-44-Ed25519" -> "COMPSIG-MLDSA44-Ed25519-SHA512";
            case "ML-DSA-65-Ed25519" -> "COMPSIG-MLDSA65-Ed25519-SHA512";
            case "ML-DSA-87-Ed448" -> "COMPSIG-MLDSA87-Ed448-SHAKE256";
            default -> throw new IllegalArgumentException("no test signer for " + alg);
        };
        AsymmetricCipherKeyPair ml = mlDsa(mlName);
        byte[] mlPub = ((MLDSAPublicKeyParameters) ml.getPublic()).getEncoded();
        KeyPair pair;
        byte[] tradPub;
        String jca;
        if (trad.startsWith("ES")) {
            String curve = trad.equals("ES256") ? "P-256" : "P-384";
            int size = trad.equals("ES256") ? 32 : 48;
            pair = ec(curve);
            ECPublicKey pub = (ECPublicKey) pair.getPublic();
            tradPub = concat(new byte[] {4}, concat(fixed(pub.getW().getAffineX(), size), fixed(pub.getW().getAffineY(), size)));
            jca = "SHA" + trad.substring(2) + "withECDSA";
        } else {
            pair = KeyPairGenerator.getInstance(trad).generateKeyPair();
            tradPub = Codec.b64UrlDecode(rawEd(pair, trad), "x");
            jca = trad;
        }
        Map<String, Object> jwk = jwk("AKP", kid, "alg", alg, "pub", concat(mlPub, tradPub));
        KeyPair traditional = pair;
        return new Signer(jwk, data -> {
            byte[] message = JwsAlgorithms.compositeMessage(alg, data);
            byte[] mlSig = mlDsaSign(ml, label.getBytes(StandardCharsets.US_ASCII), message);
            return concat(mlSig, jdk(jca, null, traditional, message));
        });
    }

    private static AsymmetricCipherKeyPair mlDsa(String alg) {
        MLDSAParameters parameters = switch (alg) {
            case "ML-DSA-44" -> MLDSAParameters.ml_dsa_44;
            case "ML-DSA-65" -> MLDSAParameters.ml_dsa_65;
            default -> MLDSAParameters.ml_dsa_87;
        };
        MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
        generator.init(new MLDSAKeyGenerationParameters(RANDOM, parameters));
        return generator.generateKeyPair();
    }

    private static byte[] mlDsaSign(AsymmetricCipherKeyPair pair, byte[] context, byte[] data) {
        MLDSASigner signer = new MLDSASigner();
        MLDSAPrivateKeyParameters key = (MLDSAPrivateKeyParameters) pair.getPrivate();
        signer.init(true, context.length == 0 ? key : new ParametersWithContext(key, context));
        signer.update(data, 0, data.length);
        try {
            return signer.generateSignature();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static AsymmetricCipherKeyPair secp256k1() {
        X9ECParameters curve = CustomNamedCurves.getByName("secp256k1");
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(new ECDomainParameters(curve), RANDOM));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        assertTrue(pair.getPrivate() instanceof ECPrivateKeyParameters);
        return pair;
    }

    private static KeyPair ec(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(switch (curve) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            default -> "secp521r1";
        }));
        return generator.generateKeyPair();
    }

    private static String rawEd(KeyPair pair, String curve) {
        byte[] spki = pair.getPublic().getEncoded();
        int length = curve.equals("Ed448") ? 57 : 32;
        return Codec.b64UrlEncode(Arrays.copyOfRange(spki, spki.length - length, spki.length));
    }

    private static byte[] jdk(String algorithm, PSSParameterSpec pss, KeyPair pair, byte[] data) {
        try {
            Signature signature = Signature.getInstance(algorithm);
            if (pss != null) signature.setParameter(pss);
            signature.initSign(pair.getPrivate());
            signature.update(data);
            return signature.sign();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static byte[] hmac(String name, byte[] data) {
        return hmac(name, SECRET, data);
    }

    private static byte[] hmac(String name, String secret, byte[] data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance(name);
            mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), name));
            return mac.doFinal(data);
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static byte[] sha(String name, byte[] data) {
        try {
            return java.security.MessageDigest.getInstance(name).digest(data);
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static Map<String, Object> jwk(String kty, String kid, Object... pairs) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", kty);
        for (int i = 0; i < pairs.length; i += 2) {
            Object value = pairs[i + 1];
            jwk.put((String) pairs[i], value instanceof byte[] raw ? Codec.b64UrlEncode(raw) : value);
        }
        jwk.put("kid", kid);
        jwk.put("use", "sig");
        return jwk;
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] raw = value.toByteArray();
        return raw.length > 1 && raw[0] == 0 ? Arrays.copyOfRange(raw, 1, raw.length) : raw;
    }

    private static byte[] fixed(BigInteger value, int size) {
        byte[] raw = unsigned(value);
        byte[] out = new byte[size];
        System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }

    private static byte[] concat(byte[] left, byte[] right) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(left);
        out.writeBytes(right);
        return out.toByteArray();
    }
}
