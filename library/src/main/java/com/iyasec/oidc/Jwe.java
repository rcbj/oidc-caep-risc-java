// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.agreement.X448Agreement;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.macs.KMAC;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Decryption of compact JWE (RFC 7516) addressed to this client: encrypted ID
 * Tokens and UserInfo responses.
 *
 * <p>Key management: RSA-OAEP-256; ECDH-ES and ECDH-ES+A128KW/A192KW/A256KW
 * (P-256, P-384, P-521, X25519, X448); ML-KEM-512/768/1024 direct and
 * ML-KEM-512+A128KW, ML-KEM-768+A192KW, ML-KEM-1024+A256KW
 * (draft-ietf-jose-pqc-kem-05 as iya-sts implements it: header {@code ek}, KMAC256
 * key derivation, 64-octet d||z private key); HPKE-0 to HPKE-16 Integrated and
 * HPKE-n-KE (draft-ietf-jose-hpke-encrypt-22; not HPKE-4-KE and HPKE-6-KE).
 * Content: A128GCM, A192GCM, A256GCM; A128CBC-HS256, A192CBC-HS384 and
 * A256CBC-HS512 only when CBC is allowed. Refused: RSA1_5, RSA-OAEP (SHA-1),
 * {@code dir}, PBES2, A*KW and A*GCMKW, {@code zip}, {@code crit}.
 *
 * <p>Every failure after the header is read is the one error
 * {@link #FAILED}, whatever went wrong, so a caller learns nothing about why.
 */
public final class Jwe {
    /** The one message for a JWE that fails to decrypt. */
    public static final String FAILED = "the encrypted token could not be decrypted";

    /** Every key management algorithm this library decrypts. */
    public static final List<String> KEY_MANAGEMENT;
    /** Every content encryption algorithm (the CBC ones only with the opt-in). */
    public static final List<String> CONTENT = List.of("A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512");
    /** The ML-KEM algorithms. */
    public static final List<String> ML_KEM = List.of("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
            "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW");

    private static final SecureRandom RANDOM = new SecureRandom();

    static {
        List<String> all = new ArrayList<>(List.of("RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"));
        all.addAll(ML_KEM);
        for (String suite : Hpke.SUITES.keySet()) all.add(suite);
        for (String suite : Hpke.SUITES.keySet()) if (!"HPKE-4".equals(suite) && !"HPKE-6".equals(suite)) all.add(suite + "-KE");
        KEY_MANAGEMENT = List.copyOf(all);
    }

    private Jwe() {}

    /** @return whether the token has the five parts of a compact JWE */
    public static boolean isJwe(String token) {
        if (token == null) return false;
        int dots = 0;
        for (int i = 0; i < token.length(); i++) if (token.charAt(i) == '.') dots++;
        return dots == 4;
    }

    /**
     * Decrypts a nested JWT (signed, then encrypted) and returns the inner compact
     * JWS, which the caller must then verify. A plaintext that is not a compact JWS
     * (an unsigned or a non-JWT payload) is refused.
     *
     * @param token the compact JWE
     * @param keys the client's private decryption JWKs
     * @param allowCbc whether A*CBC-HS* content encryption is accepted
     * @return the inner JWS
     */
    public static String decryptNested(String token, List<Map<String, Object>> keys, boolean allowCbc) {
        byte[] plaintext = decrypt(token, keys, allowCbc);
        String inner = new String(plaintext, StandardCharsets.US_ASCII);
        String[] parts = inner.split("\\.", -1);
        if (parts.length != 3 || parts[2].isEmpty() || !inner.matches("[A-Za-z0-9_.-]+")) {
            throw new OidcError("validation", "the encrypted token does not hold a signed JWT (nested JWS); an unsigned token is refused");
        }
        return inner;
    }

    /**
     * Decrypts a compact JWE.
     *
     * @param token the compact JWE
     * @param keys the client's private decryption JWKs
     * @param allowCbc whether A*CBC-HS* content encryption is accepted
     * @return the plaintext
     */
    public static byte[] decrypt(String token, List<Map<String, Object>> keys, boolean allowCbc) {
        if (!isJwe(token)) throw new OidcError("validation", "the token is not a compact JWE");
        String[] parts = token.split("\\.", -1);
        Map<String, Object> header;
        try {
            header = Jsons.map(Jsons.read(new String(b64u(parts[0]), StandardCharsets.UTF_8)));
        } catch (Exception err) {
            Caught.warn(err);
            throw new OidcError("validation", FAILED);
        }
        if (header == null || !(header.get("alg") instanceof String alg)) throw new OidcError("validation", FAILED);
        if (header.containsKey("zip")) throw new OidcError("validation", "the encrypted token uses zip, which is refused");
        if (header.containsKey("crit")) throw new OidcError("validation", "the encrypted token has a crit header, which is refused");
        if (!KEY_MANAGEMENT.contains(alg)) throw new OidcError("validation", "the JWE alg " + alg + " is not accepted (" + String.join(", ", KEY_MANAGEMENT) + ")");
        Hpke.Suite suite = Hpke.suiteOf(alg);
        boolean integrated = suite != null && !alg.endsWith("-KE");
        String enc = header.get("enc") instanceof String value ? value : null;
        if (integrated) {
            if (enc != null) throw new OidcError("validation", "an Integrated HPKE JWE has no enc");
        } else {
            if (enc == null || !CONTENT.contains(enc)) throw new OidcError("validation", "the JWE enc " + enc + " is not accepted");
            if (enc.contains("CBC") && !allowCbc) {
                throw new OidcError("validation", "the JWE enc " + enc + " is CBC, which is refused unless allowCbcJwe is on");
            }
        }
        List<Map<String, Object>> candidates = candidates(keys, alg, header);
        if (candidates.isEmpty()) throw new OidcError("validation", "no decryption key fits the JWE alg " + alg);
        byte[] aad = parts[0].getBytes(StandardCharsets.US_ASCII);
        for (Map<String, Object> key : candidates) {
            try {
                byte[] encryptedKey = b64u(parts[1]);
                byte[] iv = b64u(parts[2]);
                byte[] ciphertext = b64u(parts[3]);
                byte[] tag = b64u(parts[4]);
                if (integrated) {
                    if (iv.length != 0 || tag.length != 0) throw new IllegalArgumentException("Integrated HPKE has no IV and no tag");
                    byte[] shared = Hpke.decap(suite, encryptedKey, key);
                    return Hpke.open(suite, shared, new byte[0], aad, ciphertext);
                }
                byte[] cek = contentKey(alg, enc, header, key, encryptedKey);
                return content(enc, cek, iv, aad, ciphertext, tag);
            } catch (Exception err) {
                // The next candidate key may open it; the caller sees only FAILED.
                Caught.warn(err);
            }
        }
        throw new OidcError("validation", FAILED);
    }

    private static List<Map<String, Object>> candidates(List<Map<String, Object>> keys, String alg, Map<String, Object> header) {
        List<Map<String, Object>> fitting = new ArrayList<>();
        if (keys == null) return fitting;
        for (Map<String, Object> key : keys) if (fits(key, alg)) fitting.add(key);
        Object kid = header.get("kid");
        if (kid instanceof String id) {
            List<Map<String, Object>> named = new ArrayList<>();
            for (Map<String, Object> key : fitting) if (id.equals(key.get("kid"))) named.add(key);
            for (Map<String, Object> key : fitting) if (!id.equals(key.get("kid"))) named.add(key);
            return named;
        }
        return fitting;
    }

    /** @return whether a private JWK can decrypt a JWE with this alg */
    public static boolean fits(Map<String, ?> key, String alg) {
        if (key == null || alg == null) return false;
        Object use = key.get("use");
        if (use != null && !"enc".equals(use)) return false;
        Object keyAlg = key.get("alg");
        if (keyAlg != null && !alg.equals(keyAlg)) return false;
        String kty = String.valueOf(key.get("kty"));
        String crv = key.get("crv") == null ? null : String.valueOf(key.get("crv"));
        if ("RSA-OAEP-256".equals(alg)) return "RSA".equals(kty) && key.get("d") != null;
        if (alg.startsWith("ECDH-ES")) {
            return key.get("d") != null && (("EC".equals(kty) && List.of("P-256", "P-384", "P-521").contains(crv))
                    || ("OKP".equals(kty) && ("X25519".equals(crv) || "X448".equals(crv))));
        }
        if (ML_KEM.contains(alg)) return "AKP".equals(kty) && alg.equals(keyAlg) && key.get("priv") != null;
        Hpke.Suite suite = Hpke.suiteOf(alg);
        if (suite == null) return false;
        String[] shape = Hpke.keyShape(suite);
        if ("AKP".equals(shape[0])) return "AKP".equals(kty) && alg.equals(keyAlg) && key.get("priv") != null;
        return shape[0].equals(kty) && shape[1].equals(crv) && key.get("d") != null;
    }

    private static byte[] contentKey(String alg, String enc, Map<String, Object> header, Map<String, Object> key, byte[] encryptedKey) throws Exception {
        int cekLength = cekLength(enc);
        if ("RSA-OAEP-256".equals(alg)) {
            RSAPrivateCrtKeyParameters rsa = rsaKey(key);
            OAEPEncoding oaep = new OAEPEncoding(new RSABlindedEngine(), new SHA256Digest(), new SHA256Digest(), null);
            oaep.init(false, new org.bouncycastle.crypto.params.ParametersWithRandom(rsa, RANDOM));
            byte[] cek = oaep.processBlock(encryptedKey, 0, encryptedKey.length);
            if (cek.length != cekLength) throw new IllegalArgumentException("CEK length");
            return cek;
        }
        if (alg.startsWith("ECDH-ES")) {
            byte[] z = ecdh(key, header.get("epk"));
            byte[] apu = header.get("apu") instanceof String value ? b64u(value) : new byte[0];
            byte[] apv = header.get("apv") instanceof String value ? b64u(value) : new byte[0];
            if ("ECDH-ES".equals(alg)) {
                if (encryptedKey.length != 0) throw new IllegalArgumentException("direct agreement has no encrypted key");
                return concatKdf(z, enc, apu, apv, cekLength);
            }
            int kekLength = Integer.parseInt(alg.substring(alg.length() - 5, alg.length() - 2)) / 8;
            return unwrap(concatKdf(z, alg, apu, apv, kekLength), encryptedKey, cekLength);
        }
        if (ML_KEM.contains(alg)) {
            byte[] ek = header.get("ek") instanceof String value ? b64u(value) : null;
            if (ek == null) throw new IllegalArgumentException("no ek");
            String base = alg.contains("+") ? alg.substring(0, alg.indexOf('+')) : alg;
            int kem = switch (base) {
                case "ML-KEM-512" -> 0x0040;
                case "ML-KEM-768" -> 0x0041;
                default -> 0x0042;
            };
            byte[] seed = member(key, "priv");
            if (seed.length != 64) throw new IllegalArgumentException("an ML-KEM priv is the 64-octet seed d || z");
            byte[] ss = new org.bouncycastle.crypto.kems.MLKEMExtractor(new MLKEMPrivateKeyParameters(Hpke.mlKem(kem), seed)).extractSecret(ek);
            if (!alg.contains("+")) {
                if (encryptedKey.length != 0) throw new IllegalArgumentException("direct ML-KEM has no encrypted key");
                return mlKemKdf(ss, enc, cekLength);
            }
            int kekLength = Integer.parseInt(alg.substring(alg.length() - 5, alg.length() - 2)) / 8;
            return unwrap(mlKemKdf(ss, alg, kekLength), encryptedKey, cekLength);
        }
        // HPKE-n-KE: the CEK is HPKE-sealed with empty aad and the Recipient_structure as info.
        Hpke.Suite suite = Hpke.suiteOf(alg);
        byte[] ek = header.get("ek") instanceof String value ? b64u(value) : null;
        if (ek == null) throw new IllegalArgumentException("no ek");
        byte[] shared = Hpke.decap(suite, ek, key);
        byte[] cek = Hpke.open(suite, shared, recipientInfo(enc), new byte[0], encryptedKey);
        if (cek.length != cekLength) throw new IllegalArgumentException("CEK length");
        return cek;
    }

    /** "JOSE-HPKE rcpt" || 0xFF || enc || 0xFF (recipient_extra_info empty). */
    static byte[] recipientInfo(String enc) {
        return Hpke.concat("JOSE-HPKE rcpt".getBytes(StandardCharsets.US_ASCII), new byte[] {(byte) 0xff},
                enc.getBytes(StandardCharsets.US_ASCII), new byte[] {(byte) 0xff});
    }

    /**
     * The ML-KEM JWE key derivation: KMAC256(key = SS, X, L, S = "") with
     * X = uint32be(len(AlgorithmID)) || AlgorithmID || uint32be(L * 8).
     */
    static byte[] mlKemKdf(byte[] sharedSecret, String algorithmId, int length) {
        byte[] id = algorithmId.getBytes(StandardCharsets.US_ASCII);
        byte[] x = Hpke.concat(Hpke.i2osp(id.length, 4), id, Hpke.i2osp(length * 8L, 4));
        KMAC kmac = new KMAC(256, new byte[0]);
        kmac.init(new KeyParameter(sharedSecret));
        kmac.update(x, 0, x.length);
        byte[] out = new byte[length];
        kmac.doFinal(out, 0, length);
        return out;
    }

    /** RFC 7518 section 4.6.2 Concat KDF with SHA-256. */
    static byte[] concatKdf(byte[] z, String algorithmId, byte[] apu, byte[] apv, int length) throws Exception {
        byte[] id = algorithmId.getBytes(StandardCharsets.US_ASCII);
        byte[] other = Hpke.concat(Hpke.i2osp(id.length, 4), id, Hpke.i2osp(apu.length, 4), apu,
                Hpke.i2osp(apv.length, 4), apv, Hpke.i2osp(length * 8L, 4));
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] out = new byte[0];
        for (int counter = 1; out.length < length; counter++) {
            sha256.update(Hpke.i2osp(counter, 4));
            sha256.update(z);
            sha256.update(other);
            out = Hpke.concat(out, sha256.digest());
        }
        return Arrays.copyOf(out, length);
    }

    private static byte[] ecdh(Map<String, Object> key, Object epkValue) throws Exception {
        Map<String, Object> epk = Jsons.map(epkValue);
        if (epk == null) throw new IllegalArgumentException("no epk");
        String crv = String.valueOf(key.get("crv"));
        if (!crv.equals(epk.get("crv")) || !String.valueOf(key.get("kty")).equals(epk.get("kty"))) {
            throw new IllegalArgumentException("the epk is not on the key's curve");
        }
        switch (crv) {
            case "X25519": {
                byte[] z = new byte[32];
                X25519Agreement agreement = new X25519Agreement();
                agreement.init(new X25519PrivateKeyParameters(member(key, "d")));
                agreement.calculateAgreement(new X25519PublicKeyParameters(member(epk, "x")), z, 0);
                return z;
            }
            case "X448": {
                byte[] z = new byte[56];
                X448Agreement agreement = new X448Agreement();
                agreement.init(new X448PrivateKeyParameters(member(key, "d")));
                agreement.calculateAgreement(new X448PublicKeyParameters(member(epk, "x")), z, 0);
                return z;
            }
            default: {
                X9ECParameters curve = Hpke.curve(crv);
                int size = ClientKey.fieldSize(crv);
                byte[] x = member(epk, "x");
                byte[] y = member(epk, "y");
                if (x.length != size || y.length != size) throw new IllegalArgumentException("epk coordinate length");
                ECPoint point = curve.getCurve().validatePoint(new BigInteger(1, x), new BigInteger(1, y));
                ECPoint shared = point.multiply(new BigInteger(1, member(key, "d"))).normalize();
                if (shared.isInfinity()) throw new IllegalArgumentException("identity");
                return ClientKey.fixed(shared.getAffineXCoord().toBigInteger(), size);
            }
        }
    }

    private static byte[] unwrap(byte[] kek, byte[] wrapped, int cekLength) throws Exception {
        Cipher cipher = Cipher.getInstance("AESWrap");
        cipher.init(Cipher.UNWRAP_MODE, new SecretKeySpec(kek, "AES"));
        byte[] cek = cipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY).getEncoded();
        if (cek.length != cekLength) throw new IllegalArgumentException("CEK length");
        return cek;
    }

    private static byte[] content(String enc, byte[] cek, byte[] iv, byte[] aad, byte[] ciphertext, byte[] tag) throws Exception {
        if (enc.endsWith("GCM")) {
            if (iv.length != 12 || tag.length != 16) throw new IllegalArgumentException("GCM IV or tag length");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(Hpke.concat(ciphertext, tag));
        }
        // RFC 7518 section 5.2: MAC_KEY || ENC_KEY, tag = the first half of the HMAC.
        int half = cek.length / 2;
        String hmac = "HmacSHA" + (half * 8 * 2 == 256 ? 256 : half * 8 * 2 == 384 ? 384 : 512);
        if (iv.length != 16 || tag.length != half) throw new IllegalArgumentException("CBC IV or tag length");
        Mac mac = Mac.getInstance(hmac);
        mac.init(new SecretKeySpec(Arrays.copyOfRange(cek, 0, half), hmac));
        mac.update(aad);
        mac.update(iv);
        mac.update(ciphertext);
        mac.update(Hpke.i2osp(aad.length * 8L, 8));
        byte[] expected = Arrays.copyOf(mac.doFinal(), half);
        if (!MessageDigest.isEqual(expected, tag)) throw new IllegalArgumentException("CBC-HMAC tag");
        // The tag is checked before any decryption, so the padding check below is no oracle.
        if (ciphertext.length == 0 || ciphertext.length % 16 != 0) throw new IllegalArgumentException("CBC length");
        org.bouncycastle.crypto.BlockCipher cbc = org.bouncycastle.crypto.modes.CBCBlockCipher.newInstance(org.bouncycastle.crypto.engines.AESEngine.newInstance());
        cbc.init(false, new org.bouncycastle.crypto.params.ParametersWithIV(new org.bouncycastle.crypto.params.KeyParameter(Arrays.copyOfRange(cek, half, cek.length)), iv));
        byte[] padded = new byte[ciphertext.length];
        for (int offset = 0; offset < ciphertext.length; offset += 16) cbc.processBlock(ciphertext, offset, padded, offset);
        int pad = padded[padded.length - 1] & 0xff;
        if (pad < 1 || pad > 16) throw new IllegalArgumentException("CBC padding");
        for (int i = padded.length - pad; i < padded.length; i++) {
            if ((padded[i] & 0xff) != pad) throw new IllegalArgumentException("CBC padding");
        }
        return Arrays.copyOf(padded, padded.length - pad);
    }

    static int cekLength(String enc) {
        return switch (enc) {
            case "A128GCM" -> 16;
            case "A192GCM" -> 24;
            case "A256GCM", "A128CBC-HS256" -> 32;
            case "A192CBC-HS384" -> 48;
            case "A256CBC-HS512" -> 64;
            default -> throw new IllegalArgumentException("enc");
        };
    }

    private static RSAPrivateCrtKeyParameters rsaKey(Map<String, Object> key) {
        BigInteger n = new BigInteger(1, member(key, "n"));
        if (n.bitLength() < ClientKey.MIN_RSA_BITS) throw new IllegalArgumentException("RSA key below 2048 bits");
        return new RSAPrivateCrtKeyParameters(n, new BigInteger(1, member(key, "e")), new BigInteger(1, member(key, "d")),
                new BigInteger(1, member(key, "p")), new BigInteger(1, member(key, "q")), new BigInteger(1, member(key, "dp")),
                new BigInteger(1, member(key, "dq")), new BigInteger(1, member(key, "qi")));
    }

    // ---- keys -----------------------------------------------------------------

    /**
     * Checks a private decryption JWK when it is configured: a key management
     * algorithm it fits, its private member, and RSA of at least 2048 bits. AKP keys
     * must carry {@code alg}; a key's {@code use}, if present, must be {@code enc}.
     *
     * @param key the private JWK
     */
    public static void checkKey(Map<String, ?> key) {
        if (key == null) throw new OidcError("config", "a decryption key is not a JWK object");
        String kid = key.get("kid") == null ? "(no kid)" : String.valueOf(key.get("kid"));
        boolean any = false;
        for (String alg : KEY_MANAGEMENT) if (fits(key, alg)) any = true;
        if (!any) {
            throw new OidcError("config", "the decryption key " + kid + " fits no accepted JWE alg (an RSA, EC P-256/384/521 or OKP X25519/X448 key with d, or an AKP key with its alg and priv; use must be enc)");
        }
        if ("RSA".equals(key.get("kty"))) {
            int bits = new BigInteger(1, member(key, "n")).bitLength();
            if (bits < ClientKey.MIN_RSA_BITS) {
                throw new OidcError("config", "the RSA decryption key " + kid + " is " + bits + " bits; at least " + ClientKey.MIN_RSA_BITS + " are required");
            }
        }
        if ("AKP".equals(key.get("kty"))) {
            String alg = String.valueOf(key.get("alg"));
            Hpke.Suite suite = Hpke.suiteOf(alg);
            int expected = suite == null ? 64 : Hpke.akpSeedLength(suite);
            if (member(key, "priv").length != expected) {
                throw new OidcError("config", "the " + alg + " decryption key " + kid + " needs a " + expected + "-octet priv seed");
            }
        }
    }

    /**
     * Generates a private decryption JWK for one key management algorithm, with
     * {@code use: "enc"}, the {@code alg}, and a {@code kid} derived from its thumbprint.
     * RSA-OAEP-256 makes a 3072-bit RSA key; ECDH-ES* a P-256 key (with no {@code alg},
     * so one key serves all four); ML-KEM and the PQ HPKE suites an AKP key; the
     * classical HPKE suites an EC or OKP key on the suite's curve.
     *
     * @param alg a key management algorithm in {@link #KEY_MANAGEMENT}
     * @return the private JWK; {@link #publicJwk} gives the half to register
     */
    public static Map<String, Object> generateKey(String alg) {
        if (!KEY_MANAGEMENT.contains(alg)) throw new OidcError("config", "the JWE alg " + alg + " is not one this library decrypts");
        Map<String, Object> out = new LinkedHashMap<>();
        if ("RSA-OAEP-256".equals(alg)) {
            RSAKeyPairGenerator generator = new RSAKeyPairGenerator();
            generator.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), RANDOM, 3072, 112));
            RSAPrivateCrtKeyParameters rsa = (RSAPrivateCrtKeyParameters) generator.generateKeyPair().getPrivate();
            out.put("kty", "RSA");
            out.put("n", uint(rsa.getModulus()));
            out.put("e", uint(rsa.getPublicExponent()));
            out.put("d", uint(rsa.getExponent()));
            out.put("p", uint(rsa.getP()));
            out.put("q", uint(rsa.getQ()));
            out.put("dp", uint(rsa.getDP()));
            out.put("dq", uint(rsa.getDQ()));
            out.put("qi", uint(rsa.getQInv()));
        } else if (alg.startsWith("ECDH-ES")) {
            ec(out, "P-256");
        } else {
            Hpke.Suite suite = Hpke.suiteOf(alg);
            String[] shape = suite == null ? new String[] {"AKP", null} : Hpke.keyShape(suite);
            if ("EC".equals(shape[0])) ec(out, shape[1]);
            else if ("OKP".equals(shape[0])) {
                out.put("kty", "OKP");
                out.put("crv", shape[1]);
                if ("X25519".equals(shape[1])) {
                    X25519PrivateKeyParameters key = new X25519PrivateKeyParameters(RANDOM);
                    out.put("x", Codec.b64UrlEncode(key.generatePublicKey().getEncoded()));
                    out.put("d", Codec.b64UrlEncode(key.getEncoded()));
                } else {
                    X448PrivateKeyParameters key = new X448PrivateKeyParameters(RANDOM);
                    out.put("x", Codec.b64UrlEncode(key.generatePublicKey().getEncoded()));
                    out.put("d", Codec.b64UrlEncode(key.getEncoded()));
                }
            } else {
                byte[] priv;
                byte[] pub;
                if (suite == null) {
                    priv = Hpke.random(64);
                    String base = alg.contains("+") ? alg.substring(0, alg.indexOf('+')) : alg;
                    int kem = "ML-KEM-512".equals(base) ? 0x0040 : "ML-KEM-768".equals(base) ? 0x0041 : 0x0042;
                    pub = new MLKEMPrivateKeyParameters(Hpke.mlKem(kem), priv).getPublicKey();
                } else {
                    priv = Hpke.random(Hpke.akpSeedLength(suite));
                    pub = Hpke.akpPublic(suite, priv);
                }
                out.put("kty", "AKP");
                out.put("pub", Codec.b64UrlEncode(pub));
                out.put("priv", Codec.b64UrlEncode(priv));
            }
        }
        out.put("use", "enc");
        if (!alg.startsWith("ECDH-ES") && !"RSA-OAEP-256".equals(alg)) out.put("alg", alg);
        else if ("RSA-OAEP-256".equals(alg)) out.put("alg", alg);
        Map<String, Object> pub = publicJwk(out);
        String thumb = Codec.b64UrlEncode(Codec.sha256(Jsons.write(new java.util.TreeMap<>(pub)).getBytes(StandardCharsets.UTF_8)));
        out.put("kid", "enc-" + alg.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "") + "-" + thumb.substring(0, 12));
        return out;
    }

    /**
     * The public half of a decryption JWK, to register with the provider
     * ({@code jwks} or {@code jwks_uri}).
     *
     * @param key the private JWK
     * @return the JWK without {@code d}, {@code p}, {@code q}, {@code dp}, {@code dq}, {@code qi} or {@code priv}
     */
    public static Map<String, Object> publicJwk(Map<String, ?> key) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, ?> entry : key.entrySet()) {
            if (!List.of("d", "p", "q", "dp", "dq", "qi", "priv", "oth", "k").contains(entry.getKey())) out.put(entry.getKey(), entry.getValue());
        }
        return out;
    }

    private static void ec(Map<String, Object> out, String crv) {
        X9ECParameters curve = Hpke.curve(crv);
        BigInteger d;
        do {
            d = new BigInteger(curve.getN().bitLength(), RANDOM);
        } while (d.signum() == 0 || d.compareTo(curve.getN()) >= 0);
        ECPoint q = new FixedPointCombMultiplier().multiply(curve.getG(), d).normalize();
        int size = ClientKey.fieldSize(crv);
        out.put("kty", "EC");
        out.put("crv", crv);
        out.put("x", Codec.b64UrlEncode(ClientKey.fixed(q.getAffineXCoord().toBigInteger(), size)));
        out.put("y", Codec.b64UrlEncode(ClientKey.fixed(q.getAffineYCoord().toBigInteger(), size)));
        out.put("d", Codec.b64UrlEncode(ClientKey.fixed(d, size)));
    }

    private static String uint(BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) raw = Arrays.copyOfRange(raw, 1, raw.length);
        return Codec.b64UrlEncode(raw);
    }

    static byte[] member(Map<String, ?> jwk, String name) {
        Object value = jwk.get(name);
        if (!(value instanceof String text)) throw new IllegalArgumentException("the JWK has no " + name);
        return b64u(text);
    }

    private static byte[] b64u(String text) {
        if (!text.matches("[A-Za-z0-9_-]*")) throw new IllegalArgumentException("not base64url");
        return Base64.getUrlDecoder().decode(text);
    }
}
