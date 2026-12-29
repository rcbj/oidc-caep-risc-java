// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.agreement.X448Agreement;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * HPKE (RFC 9180, base mode) as JOSE uses it (draft-ietf-jose-hpke-encrypt):
 * the receiver side, and the sender side for tests and key checks.
 *
 * <p>KEMs: DHKEM(P-256, P-384, P-521, X25519, X448) with HKDF; ML-KEM-512/768/1024
 * (FIPS 203, 64-octet d||z private key); X-Wing (draft-connolly-cfrg-xwing-kem);
 * MLKEM768-P256 and MLKEM1024-P384 (draft-irtf-cfrg-hybrid-kems). KDFs: HKDF-SHA256/384/512
 * (two-stage) and SHAKE256 (one-stage, draft-ietf-hpke-pq). AEADs: AES-128-GCM,
 * AES-256-GCM, ChaCha20-Poly1305. Written from the specifications; Bouncy Castle
 * supplies ML-KEM, X25519/X448, the curves, SHA-3 and SHAKE.
 *
 * <p>This is an {@code iya} engine (see {@link AlgorithmTable}): no released JOSE library
 * implements the HPKE JWE draft. It is public only so the library's own packages can
 * reach it; it is not part of the library's API.
 */
public final class Hpke {
    private static final byte[] HPKE_V1 = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] XWING_LABEL = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
    private static final SecureRandom RANDOM = new SecureRandom();

    /** One JOSE HPKE algorithm: the KEM, KDF and AEAD ids. */
    public record Suite(String alg, int kem, int kdf, int aead) {
        public int nk() {
            return aead == 1 ? 16 : 32;
        }
    }

    public static final Map<String, Suite> SUITES = new LinkedHashMap<>();

    static {
        suite("HPKE-0", 0x0010, 1, 1);
        suite("HPKE-1", 0x0011, 2, 2);
        suite("HPKE-2", 0x0012, 3, 2);
        suite("HPKE-3", 0x0020, 1, 1);
        suite("HPKE-4", 0x0020, 1, 3);
        suite("HPKE-5", 0x0021, 3, 2);
        suite("HPKE-6", 0x0021, 3, 3);
        suite("HPKE-7", 0x0010, 1, 2);
        suite("HPKE-8", 0x0050, 0x11, 2);
        suite("HPKE-9", 0x0050, 0x11, 3);
        suite("HPKE-10", 0x647a, 0x11, 2);
        suite("HPKE-11", 0x647a, 0x11, 3);
        suite("HPKE-12", 0x0051, 0x11, 2);
        suite("HPKE-13", 0x0051, 0x11, 3);
        suite("HPKE-14", 0x0040, 0x11, 1);
        suite("HPKE-15", 0x0041, 0x11, 2);
        suite("HPKE-16", 0x0042, 0x11, 2);
    }

    private Hpke() {}

    private static void suite(String alg, int kem, int kdf, int aead) {
        SUITES.put(alg, new Suite(alg, kem, kdf, aead));
    }

    /** The suite of an Integrated ({@code HPKE-n}) or Key Encryption ({@code HPKE-n-KE}) alg; null for none. */
    public static Suite suiteOf(String alg) {
        if (alg == null) return null;
        if (alg.endsWith("-KE")) {
            if ("HPKE-4-KE".equals(alg) || "HPKE-6-KE".equals(alg)) return null;
            return SUITES.get(alg.substring(0, alg.length() - 3));
        }
        return SUITES.get(alg);
    }

    /** The JWK the suite's recipient key is: kty, and crv or the AKP alg. */
    public static String[] keyShape(Suite suite) {
        return switch (suite.kem) {
            case 0x0010 -> new String[] {"EC", "P-256"};
            case 0x0011 -> new String[] {"EC", "P-384"};
            case 0x0012 -> new String[] {"EC", "P-521"};
            case 0x0020 -> new String[] {"OKP", "X25519"};
            case 0x0021 -> new String[] {"OKP", "X448"};
            default -> new String[] {"AKP", null};
        };
    }

    // ---- KEMs ----------------------------------------------------------------

    /** The KEM shared secret for the encapsulated key {@code enc} and the recipient's private JWK. */
    public static byte[] decap(Suite suite, byte[] enc, Map<String, ?> jwk) throws Exception {
        switch (suite.kem) {
            case 0x0010: case 0x0011: case 0x0012: {
                String crv = keyShape(suite)[1];
                X9ECParameters curve = curve(crv);
                BigInteger d = new BigInteger(1, member(jwk, "d"));
                ECPoint pkE = curve.getCurve().decodePoint(enc);
                if (pkE.isInfinity() || enc[0] != 0x04) throw new IllegalArgumentException("enc is not an uncompressed point");
                ECPoint shared = pkE.multiply(d).normalize();
                if (shared.isInfinity()) throw new IllegalArgumentException("the shared point is the identity");
                int size = fieldSize(crv);
                byte[] dh = fixed(shared.getAffineXCoord().toBigInteger(), size);
                byte[] pkRm = new FixedPointCombMultiplier().multiply(curve.getG(), d).normalize().getEncoded(false);
                return dhkemSecret(suite.kem, dh, concat(enc, pkRm));
            }
            case 0x0020: {
                X25519PrivateKeyParameters sk = new X25519PrivateKeyParameters(member(jwk, "d"));
                byte[] dh = new byte[32];
                X25519Agreement agreement = new X25519Agreement();
                agreement.init(sk);
                agreement.calculateAgreement(new X25519PublicKeyParameters(enc), dh, 0);
                return dhkemSecret(suite.kem, dh, concat(enc, sk.generatePublicKey().getEncoded()));
            }
            case 0x0021: {
                X448PrivateKeyParameters sk = new X448PrivateKeyParameters(member(jwk, "d"));
                byte[] dh = new byte[56];
                X448Agreement agreement = new X448Agreement();
                agreement.init(sk);
                agreement.calculateAgreement(new X448PublicKeyParameters(enc), dh, 0);
                return dhkemSecret(suite.kem, dh, concat(enc, sk.generatePublicKey().getEncoded()));
            }
            case 0x0040: case 0x0041: case 0x0042:
                return mlKemDecap(mlKem(suite.kem), member(jwk, "priv"), enc);
            case 0x647a: {
                byte[] seed = member(jwk, "priv");
                if (seed.length != 32) throw new IllegalArgumentException("an X-Wing priv is a 32-octet seed");
                byte[] expanded = shake256(seed, 96);
                byte[] ctM = Arrays.copyOfRange(enc, 0, 1088);
                byte[] ctX = Arrays.copyOfRange(enc, 1088, enc.length);
                if (ctX.length != 32) throw new IllegalArgumentException("an X-Wing ciphertext is 1120 octets");
                byte[] ssM = mlKemDecap(MLKEMParameters.ml_kem_768, Arrays.copyOfRange(expanded, 0, 64), ctM);
                X25519PrivateKeyParameters skX = new X25519PrivateKeyParameters(Arrays.copyOfRange(expanded, 64, 96));
                byte[] ssX = new byte[32];
                X25519Agreement agreement = new X25519Agreement();
                agreement.init(skX);
                agreement.calculateAgreement(new X25519PublicKeyParameters(ctX), ssX, 0);
                return sha3(ssM, ssX, ctX, skX.generatePublicKey().getEncoded(), XWING_LABEL);
            }
            case 0x0050: case 0x0051: {
                boolean p256 = suite.kem == 0x0050;
                byte[] seed = member(jwk, "priv");
                if (seed.length != 32) throw new IllegalArgumentException("a hybrid KEM priv is a 32-octet seed");
                MLKEMParameters parameters = p256 ? MLKEMParameters.ml_kem_768 : MLKEMParameters.ml_kem_1024;
                int ctPq = p256 ? 1088 : 1568;
                String crv = p256 ? "P-256" : "P-384";
                byte[] expanded = shake256(seed, 64 + (p256 ? 128 : 48));
                BigInteger d = randomScalar(Arrays.copyOfRange(expanded, 64, expanded.length), crv);
                X9ECParameters curve = curve(crv);
                byte[] ctT = Arrays.copyOfRange(enc, ctPq, enc.length);
                ECPoint pkE = curve.getCurve().decodePoint(ctT);
                if (ctT[0] != 0x04 || pkE.isInfinity()) throw new IllegalArgumentException("the hybrid ciphertext's point is not uncompressed");
                ECPoint shared = pkE.multiply(d).normalize();
                byte[] ssT = fixed(shared.getAffineXCoord().toBigInteger(), fieldSize(crv));
                byte[] ekT = new FixedPointCombMultiplier().multiply(curve.getG(), d).normalize().getEncoded(false);
                byte[] ssPq = mlKemDecap(parameters, Arrays.copyOfRange(expanded, 0, 64), Arrays.copyOfRange(enc, 0, ctPq));
                return sha3(ssPq, ssT, ctT, ekT, (p256 ? "MLKEM768-P256" : "MLKEM1024-P384").getBytes(StandardCharsets.US_ASCII));
            }
            default:
                throw new IllegalArgumentException("unknown KEM");
        }
    }

    /** The public key bytes (JWK {@code pub}) of an AKP PQ HPKE private seed. */
    public static byte[] akpPublic(Suite suite, byte[] priv) {
        switch (suite.kem) {
            case 0x0040: case 0x0041: case 0x0042:
                return new MLKEMPrivateKeyParameters(mlKem(suite.kem), priv).getPublicKey();
            case 0x647a: {
                byte[] expanded = shake256(priv, 96);
                byte[] pkM = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Arrays.copyOfRange(expanded, 0, 64)).getPublicKey();
                byte[] pkX = new X25519PrivateKeyParameters(Arrays.copyOfRange(expanded, 64, 96)).generatePublicKey().getEncoded();
                return concat(pkM, pkX);
            }
            default: {
                boolean p256 = suite.kem == 0x0050;
                String crv = p256 ? "P-256" : "P-384";
                byte[] expanded = shake256(priv, 64 + (p256 ? 128 : 48));
                MLKEMParameters parameters = p256 ? MLKEMParameters.ml_kem_768 : MLKEMParameters.ml_kem_1024;
                byte[] pkPq = new MLKEMPrivateKeyParameters(parameters, Arrays.copyOfRange(expanded, 0, 64)).getPublicKey();
                BigInteger d = randomScalar(Arrays.copyOfRange(expanded, 64, expanded.length), crv);
                return concat(pkPq, new FixedPointCombMultiplier().multiply(curve(crv).getG(), d).normalize().getEncoded(false));
            }
        }
    }

    /** The private seed length of an AKP HPKE key: 64 for ML-KEM, 32 for the hybrids. */
    public static int akpSeedLength(Suite suite) {
        return suite.kem >= 0x0040 && suite.kem <= 0x0042 ? 64 : 32;
    }

    private static byte[] dhkemSecret(int kem, byte[] dh, byte[] kemContext) throws Exception {
        String hmac = switch (kem) {
            case 0x0011 -> "HmacSHA384";
            case 0x0012, 0x0021 -> "HmacSHA512";
            default -> "HmacSHA256";
        };
        byte[] suiteId = concat("KEM".getBytes(StandardCharsets.US_ASCII), i2osp(kem, 2));
        int nSecret = Mac.getInstance(hmac).getMacLength();
        byte[] prk = labeledExtract(hmac, suiteId, new byte[0], "eae_prk", dh);
        return labeledExpand(hmac, suiteId, prk, "shared_secret", kemContext, nSecret);
    }

    private static BigInteger randomScalar(byte[] bytes, String crv) {
        int n = fieldSize(crv);
        BigInteger order = curve(crv).getN();
        for (int start = 0; start + n <= bytes.length; start += n) {
            BigInteger sk = new BigInteger(1, Arrays.copyOfRange(bytes, start, start + n));
            if (sk.signum() != 0 && sk.compareTo(order) < 0) return sk;
        }
        throw new IllegalArgumentException("rejection sampling failed");
    }

    private static byte[] mlKemDecap(MLKEMParameters parameters, byte[] seed, byte[] ct) {
        if (seed.length != 64) throw new IllegalArgumentException("an ML-KEM private key is the 64-octet seed d || z");
        MLKEMPrivateKeyParameters key = new MLKEMPrivateKeyParameters(parameters, seed);
        MLKEMExtractor extractor = new MLKEMExtractor(key);
        if (ct.length != extractor.getEncapsulationLength()) throw new IllegalArgumentException("the ML-KEM ciphertext is the wrong length");
        return extractor.extractSecret(ct);
    }

    public static MLKEMParameters mlKem(int kem) {
        return switch (kem) {
            case 0x0040 -> MLKEMParameters.ml_kem_512;
            case 0x0041 -> MLKEMParameters.ml_kem_768;
            default -> MLKEMParameters.ml_kem_1024;
        };
    }

    // ---- key schedule and AEAD -----------------------------------------------

    /** HPKE single-shot Open in base mode (empty psk). */
    public static byte[] open(Suite suite, byte[] sharedSecret, byte[] info, byte[] aad, byte[] ciphertext) throws Exception {
        byte[][] keyNonce = keySchedule(suite, sharedSecret, info);
        return aead(suite, false, keyNonce[0], keyNonce[1], aad, ciphertext);
    }

    /** HPKE single-shot Seal in base mode, given the KEM's shared secret (tests encapsulate themselves). */
    public static byte[] seal(Suite suite, byte[] sharedSecret, byte[] info, byte[] aad, byte[] plaintext) throws Exception {
        byte[][] keyNonce = keySchedule(suite, sharedSecret, info);
        return aead(suite, true, keyNonce[0], keyNonce[1], aad, plaintext);
    }

    private static byte[][] keySchedule(Suite suite, byte[] sharedSecret, byte[] info) throws Exception {
        byte[] suiteId = concat("HPKE".getBytes(StandardCharsets.US_ASCII), i2osp(suite.kem, 2), i2osp(suite.kdf, 2), i2osp(suite.aead, 2));
        int nk = suite.nk();
        int nn = 12;
        byte[] mode = {0};
        if (suite.kdf == 0x11) {
            int nh = 64;
            byte[] secrets = concat(lengthPrefixed(new byte[0]), lengthPrefixed(sharedSecret));
            byte[] context = concat(mode, lengthPrefixed(new byte[0]), lengthPrefixed(info));
            int length = nk + nn + nh;
            byte[] labeled = concat(secrets, HPKE_V1, suiteId, lengthPrefixed("secret".getBytes(StandardCharsets.US_ASCII)), i2osp(length, 2), context);
            byte[] secret = shake256(labeled, length);
            return new byte[][] {Arrays.copyOfRange(secret, 0, nk), Arrays.copyOfRange(secret, nk, nk + nn)};
        }
        String hmac = switch (suite.kdf) {
            case 2 -> "HmacSHA384";
            case 3 -> "HmacSHA512";
            default -> "HmacSHA256";
        };
        byte[] pskIdHash = labeledExtract(hmac, suiteId, new byte[0], "psk_id_hash", new byte[0]);
        byte[] infoHash = labeledExtract(hmac, suiteId, new byte[0], "info_hash", info);
        byte[] context = concat(mode, pskIdHash, infoHash);
        byte[] secret = labeledExtract(hmac, suiteId, sharedSecret, "secret", new byte[0]);
        return new byte[][] {
            labeledExpand(hmac, suiteId, secret, "key", context, nk),
            labeledExpand(hmac, suiteId, secret, "base_nonce", context, nn)
        };
    }

    private static byte[] aead(Suite suite, boolean encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input) throws Exception {
        int mode = encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE;
        Cipher cipher;
        if (suite.aead == 3) {
            cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
        } else {
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        }
        cipher.updateAAD(aad);
        return cipher.doFinal(input);
    }

    private static byte[] labeledExtract(String hmac, byte[] suiteId, byte[] salt, String label, byte[] ikm) throws Exception {
        Mac mac = Mac.getInstance(hmac);
        byte[] key = salt.length == 0 ? new byte[mac.getMacLength()] : salt;
        mac.init(new SecretKeySpec(key, hmac));
        return mac.doFinal(concat(HPKE_V1, suiteId, label.getBytes(StandardCharsets.US_ASCII), ikm));
    }

    private static byte[] labeledExpand(String hmac, byte[] suiteId, byte[] prk, String label, byte[] info, int length) throws Exception {
        return hkdfExpand(hmac, prk, concat(i2osp(length, 2), HPKE_V1, suiteId, label.getBytes(StandardCharsets.US_ASCII), info), length);
    }

    public static byte[] hkdfExpand(String hmac, byte[] prk, byte[] info, int length) throws Exception {
        Mac mac = Mac.getInstance(hmac);
        mac.init(new SecretKeySpec(prk, hmac));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] previous = new byte[0];
        for (int i = 1; out.size() < length; i++) {
            mac.update(previous);
            mac.update(info);
            mac.update((byte) i);
            previous = mac.doFinal();
            out.writeBytes(previous);
        }
        return Arrays.copyOf(out.toByteArray(), length);
    }

    // ---- helpers ---------------------------------------------------------------

    public static X9ECParameters curve(String crv) {
        return CustomNamedCurves.getByName(switch (crv) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            default -> "secp521r1";
        });
    }

    public static byte[] shake256(byte[] input, int length) {
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(input, 0, input.length);
        byte[] out = new byte[length];
        shake.doFinal(out, 0, length);
        return out;
    }

    private static byte[] sha3(byte[]... parts) {
        SHA3Digest digest = new SHA3Digest(256);
        for (byte[] part : parts) digest.update(part, 0, part.length);
        byte[] out = new byte[32];
        digest.doFinal(out, 0);
        return out;
    }

    private static byte[] lengthPrefixed(byte[] value) {
        return concat(i2osp(value.length, 2), value);
    }

    public static byte[] i2osp(long value, int length) {
        byte[] out = new byte[length];
        for (int i = length - 1; i >= 0; i--) {
            out[i] = (byte) value;
            value >>>= 8;
        }
        return out;
    }

    public static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.writeBytes(part);
        return out.toByteArray();
    }

    public static byte[] random(int length) {
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    /** @return the octet size of a P-curve's field element (32 for anything else) */
    public static int fieldSize(String crv) {
        return switch (crv) {
            case "P-384" -> 48;
            case "P-521" -> 66;
            default -> 32;
        };
    }

    /** @return the unsigned big-endian value left-padded or cut to {@code size} octets */
    public static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[size];
        int copy = Math.min(raw.length, size);
        System.arraycopy(raw, raw.length - copy, out, size - copy, copy);
        return out;
    }

    /** @return a base64url JWK member's octets */
    public static byte[] member(Map<String, ?> jwk, String name) {
        Object value = jwk.get(name);
        if (!(value instanceof String text)) throw new IllegalArgumentException("the JWK has no " + name);
        if (!text.matches("[A-Za-z0-9_-]*")) throw new IllegalArgumentException("not base64url");
        return java.util.Base64.getUrlDecoder().decode(text);
    }
}
