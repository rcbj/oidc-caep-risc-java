// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import com.iyasec.oidc.crypto.AlgorithmTable;
import com.iyasec.oidc.crypto.Hpke;
import com.iyasec.oidc.crypto.IyaJoseProvider;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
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
 * <p>The checks above are this class's and apply whoever decrypts;
 * {@link AlgorithmTable} then names the provider. Nimbus JOSE+JWT decrypts RSA-OAEP-256
 * and ECDH-ES(+A*KW) on the P-curves, and the content of every JWE but Integrated
 * HPKE. This library's own code ({@link IyaJoseProvider}) derives the content key for
 * ECDH-ES on X25519 and X448, ML-KEM and HPKE-n-KE, and opens Integrated HPKE.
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
        if (!integrated && !partsFit(alg, enc, parts)) throw new OidcError("validation", FAILED);
        if (!agreementFits(header)) throw new OidcError("validation", FAILED);
        for (Map<String, Object> key : candidates) {
            try {
                if ("RSA".equals(key.get("kty")) && new BigInteger(1, member(key, "n")).bitLength() < ClientKey.MIN_RSA_BITS) {
                    throw new IllegalArgumentException("RSA key below 2048 bits");
                }
                strictMembers(key);
                if (header.get("epk") instanceof Map<?, ?> epk) strictMembers(epk);
                String crv = key.get("crv") instanceof String value ? value : null;
                AlgorithmTable.Row row = AlgorithmTable.jweAlg(alg, crv);
                if (row == null || (!integrated && AlgorithmTable.jweEnc(enc) == null)) throw new IllegalArgumentException("no provider");
                return AlgorithmTable.provider(row).decrypt(token, key, header);
            } catch (Exception err) {
                // The next candidate key may open it; the caller sees only FAILED.
                Caught.warn(err);
            }
        }
        throw new OidcError("validation", FAILED);
    }

    // The part lengths this library has always required, checked before either provider
    // runs: a direct algorithm has no encrypted key and a wrapping one has one, GCM a
    // 96-bit IV and a 128-bit tag, CBC a 128-bit IV and a tag half the key's length.
    private static boolean partsFit(String alg, String enc, String[] parts) {
        try {
            byte[] encryptedKey = b64u(parts[1]);
            byte[] iv = b64u(parts[2]);
            b64u(parts[3]);
            byte[] tag = b64u(parts[4]);
            boolean direct = "ECDH-ES".equals(alg) || (ML_KEM.contains(alg) && !alg.contains("+"));
            if (direct != (encryptedKey.length == 0)) return false;
            if (enc.endsWith("GCM")) return iv.length == 12 && tag.length == 16;
            return iv.length == 16 && tag.length == cekLength(enc) / 2;
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    // ECDH-ES: apu and apv are decoded strictly, and an EC epk's x and y are the curve's
    // full length (RFC 7518 section 6.2.1.2), before a provider reads them its own way.
    private static boolean agreementFits(Map<String, Object> header) {
        try {
            for (String name : List.of("apu", "apv")) {
                if (header.containsKey(name)) {
                    if (!(header.get(name) instanceof String value)) return false;
                    b64u(value);
                }
            }
            if (!header.containsKey("epk")) return true;
            if (!(header.get("epk") instanceof Map<?, ?> epk)) return false;
            if ("EC".equals(epk.get("kty"))) {
                String crv = String.valueOf(epk.get("crv"));
                if (!List.of("P-256", "P-384", "P-521").contains(crv)) return false;
                int size = Hpke.fieldSize(crv);
                if (!(epk.get("x") instanceof String x) || !(epk.get("y") instanceof String y)) return false;
                return b64u(x).length == size && b64u(y).length == size;
            }
            return true;
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    // Every base64url member is decoded strictly here, before a provider decodes it its own way.
    private static void strictMembers(Map<?, ?> jwk) {
        for (String name : List.of("n", "e", "d", "p", "q", "dp", "dq", "qi", "x", "y", "pub", "priv")) {
            if (jwk.get(name) != null) b64u(String.valueOf(jwk.get(name)));
        }
    }

    private static int cekLength(String enc) {
        return switch (enc) {
            case "A128GCM" -> 16;
            case "A192GCM" -> 24;
            case "A256GCM", "A128CBC-HS256" -> 32;
            case "A192CBC-HS384" -> 48;
            default -> 64;
        };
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

    /**
     * The ML-KEM JWE key derivation ({@link IyaJoseProvider#mlKemKdf}).
     */
    static byte[] mlKemKdf(byte[] sharedSecret, String algorithmId, int length) {
        return IyaJoseProvider.mlKemKdf(sharedSecret, algorithmId, length);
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
        int size = Hpke.fieldSize(crv);
        out.put("kty", "EC");
        out.put("crv", crv);
        out.put("x", Codec.b64UrlEncode(Hpke.fixed(q.getAffineXCoord().toBigInteger(), size)));
        out.put("y", Codec.b64UrlEncode(Hpke.fixed(q.getAffineYCoord().toBigInteger(), size)));
        out.put("d", Codec.b64UrlEncode(Hpke.fixed(d, size)));
    }

    private static String uint(BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) raw = Arrays.copyOfRange(raw, 1, raw.length);
        return Codec.b64UrlEncode(raw);
    }

    static byte[] member(Map<String, ?> jwk, String name) {
        return Hpke.member(jwk, name);
    }

    private static byte[] b64u(String text) {
        return Codec.b64UrlDecode(text, "a JWE part");
    }
}
