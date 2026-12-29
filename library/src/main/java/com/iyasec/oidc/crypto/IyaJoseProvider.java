// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

import com.iyasec.oidc.Caught;
import com.iyasec.oidc.Codec;
import com.nimbusds.jose.CriticalHeaderParamsAware;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.impl.ContentCryptoProvider;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jca.JWEJCAContext;
import com.nimbusds.jose.util.Base64URL;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.agreement.X448Agreement;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.macs.KMAC;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed448Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;

/**
 * The {@link Provider#IYA} rows: this library's own code, moved here unchanged from
 * {@code JwsAlgorithms}, {@code ClientKey} and {@code Jwe}, for what released Nimbus
 * JOSE+JWT does not support. JWS: EdDSA (Ed25519 and Ed448) and {@code Ed25519}, ML-DSA
 * (FIPS 204), SLH-DSA (FIPS 205) and the composite signatures
 * (draft-ietf-jose-pq-composite-sigs, -07 and -03). JWE key management: ECDH-ES and
 * ECDH-ES+A*KW on X25519 and X448, ML-KEM (draft-ietf-jose-pqc-kem as iya-sts implements
 * it) and HPKE (draft-ietf-jose-hpke-encrypt, {@link Hpke}).
 *
 * <p>Each plugs into Nimbus where Nimbus has an extension point: a JWS verifier is a
 * Nimbus {@link JWSVerifier} (so Nimbus parses the token and applies {@code crit}), and a
 * JWE key management algorithm is a Nimbus {@link JWEDecrypter} that hands its content
 * key to Nimbus's content decryption. Integrated HPKE has no {@code enc}, which Nimbus's
 * JWE header requires, so it is decrypted here before Nimbus is called.
 *
 * <p>Bouncy Castle's lightweight API supplies ML-DSA, SLH-DSA, ML-KEM, KMAC, X25519 and
 * X448, and EdDSA signing; no security provider is registered. Nothing here holds state
 * between calls.
 */
public final class IyaJoseProvider implements JoseProvider {
    /** The one instance. */
    public static final IyaJoseProvider INSTANCE = new IyaJoseProvider();

    private static final SecureRandom RANDOM = new SecureRandom();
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

    private IyaJoseProvider() {}

    @Override
    public Provider kind() {
        return Provider.IYA;
    }

    // ---- JWS: verify --------------------------------------------------------------

    @Override
    public JWSVerifier verifier(Map<String, ?> jwk, String alg) {
        return new Verifier(jwk, alg);
    }

    /** A Nimbus verifier over this class's own algorithms; refuses any {@code crit}. */
    private static final class Verifier implements JWSVerifier, CriticalHeaderParamsAware {
        private final Map<String, ?> jwk;
        private final String alg;
        private final CriticalHeaderParamsDeferral crit = new CriticalHeaderParamsDeferral();
        private final JCAContext context = new JCAContext();

        Verifier(Map<String, ?> jwk, String alg) {
            this.jwk = jwk;
            this.alg = alg;
        }

        @Override
        public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature) {
            if (!alg.equals(header.getAlgorithm().getName()) || !crit.headerPasses(header)) return false;
            return verifyRaw(jwk, alg, signingInput, signature.decode());
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Set.of(JWSAlgorithm.parse(alg));
        }

        @Override
        public JCAContext getJCAContext() {
            return context;
        }

        @Override
        public Set<String> getProcessedCriticalHeaderParams() {
            return crit.getProcessedCriticalHeaderParams();
        }

        @Override
        public Set<String> getDeferredCriticalHeaderParams() {
            return crit.getDeferredCriticalHeaderParams();
        }
    }

    /**
     * Verifies one of this class's JWS algorithms over its signing input with a public
     * JWK the caller has checked fits the algorithm.
     *
     * @return true only when the signature verifies; a malformed key or signature is false
     */
    private static boolean verifyRaw(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        try {
            boolean edwards = "EdDSA".equals(alg) || "Ed25519".equals(alg);
            if (edwards != "OKP".equals(text(jwk.get("kty")))) return false;
            if ("Ed25519".equals(alg) && !"Ed25519".equals(text(jwk.get("crv")))) return false;
            if (!edwards && !"AKP".equals(text(jwk.get("kty")))) return false;
            if (edwards) return eddsa(text(jwk.get("crv")), b64u(jwk.get("x")), input, signature);
            byte[] pub = b64u(jwk.get("pub"));
            if (ML_DSA.containsKey(alg)) return verifyMlDsa(alg, pub, new byte[0], input, signature);
            if (SLH_DSA.containsKey(alg)) return verifySlhDsa(alg, pub, input, signature);
            if (COMPOSITES.containsKey(alg)) return composite(alg, pub, input, signature);
            return false;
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
        if (der && ecdsa(crv, x, y, hash, "", message, signature)) return true;
        return signature.length == 2 * size && ecdsa(crv, x, y, hash, "inP1363Format", message, signature);
    }

    private static boolean ecdsa(String crv, byte[] x, byte[] y, String hash, String format, byte[] input, byte[] signature) {
        try {
            BigInteger bx = new BigInteger(1, x);
            BigInteger by = new BigInteger(1, y);
            // Throws when the point is not on the curve.
            CustomNamedCurves.getByName(curveName(crv)).getCurve().validatePoint(bx, by);
            Signature verifier = Signature.getInstance(hash.replace("-", "") + "withECDSA" + format);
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

    /** Ed25519 with a JDK key (the {@code JwsCrypto} API). */
    public static boolean verifyJdkEd25519(PublicKey key, byte[] input, byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(key);
        verifier.update(input);
        return verifier.verify(signature);
    }

    /** Ed25519 with a JDK key (the {@code JwsCrypto} API). */
    public static byte[] signJdkEd25519(PrivateKey key, byte[] input) throws Exception {
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(key);
        signature.update(input);
        return signature.sign();
    }

    // ---- JWS: sign ----------------------------------------------------------------

    @Override
    public byte[] sign(SigningKey signingKey, String alg, byte[] input) throws Exception {
        AsymmetricKeyParameter key = signingKey.key();
        AsymmetricKeyParameter traditional = signingKey.traditional();
        if (key instanceof Ed25519PrivateKeyParameters || key instanceof Ed448PrivateKeyParameters) return eddsa(key, input);
        if (key instanceof SLHDSAPrivateKeyParameters) {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(true, new ParametersWithRandom(key, RANDOM));
            return signer.generateSignature(input);
        }
        if (traditional == null) return mlDsa((MLDSAPrivateKeyParameters) key, null, input);
        Composite composite = COMPOSITES.get(alg);
        if (composite == null) throw new IllegalArgumentException(alg + " is not a composite algorithm");
        byte[] message = compositeMessage(alg, input);
        byte[] label = composite.label.getBytes(StandardCharsets.US_ASCII);
        byte[] first = mlDsa((MLDSAPrivateKeyParameters) key, label, message);
        byte[] second = traditional instanceof ECPrivateKeyParameters ec
                ? ecdsaSign(ec, composite.traditional, message, !signingKey.draft03())
                : eddsa(traditional, message);
        byte[] out = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, out, first.length, second.length);
        return out;
    }

    private static byte[] mlDsa(MLDSAPrivateKeyParameters key, byte[] context, byte[] message) throws Exception {
        MLDSASigner signer = new MLDSASigner();
        org.bouncycastle.crypto.CipherParameters parameters = new ParametersWithRandom(key, RANDOM);
        if (context != null) parameters = new ParametersWithContext(parameters, context);
        signer.init(true, parameters);
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    private static byte[] eddsa(AsymmetricKeyParameter key, byte[] message) {
        org.bouncycastle.crypto.Signer signer = key instanceof Ed25519PrivateKeyParameters ? new Ed25519Signer() : new Ed448Signer(new byte[0]);
        signer.init(true, key);
        signer.update(message, 0, message.length);
        try {
            return signer.generateSignature();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    /** ECDSA with the curve's hash (SHA-256/384/512): r||s, or DER for a -07 composite. */
    private static byte[] ecdsaSign(ECPrivateKeyParameters key, String curve, byte[] message, boolean der) throws Exception {
        String hash = switch (curve) {
            case "P-384" -> "SHA-384";
            case "P-521" -> "SHA-512";
            default -> "SHA-256";
        };
        byte[] digest = MessageDigest.getInstance(hash).digest(message);
        ECDSASigner signer = new ECDSASigner();
        signer.init(true, new ParametersWithRandom(key, RANDOM));
        BigInteger[] rs = signer.generateSignature(digest);
        if (der) return new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[] {new ASN1Integer(rs[0]), new ASN1Integer(rs[1])}).getEncoded();
        int size = fieldSize(curve);
        byte[] out = new byte[2 * size];
        System.arraycopy(Hpke.fixed(rs[0], size), 0, out, 0, size);
        System.arraycopy(Hpke.fixed(rs[1], size), 0, out, size, size);
        return out;
    }

    // ---- JWE ----------------------------------------------------------------------

    @Override
    public byte[] decrypt(String token, Map<String, Object> key, Map<String, Object> header) throws Exception {
        String alg = String.valueOf(header.get("alg"));
        Hpke.Suite suite = Hpke.suiteOf(alg);
        if (suite != null && !alg.endsWith("-KE")) {
            // Integrated HPKE: no enc, no IV, no tag; Nimbus's JWE header needs an enc.
            String[] parts = token.split("\\.", -1);
            byte[] iv = b64u(parts[2]);
            byte[] tag = b64u(parts[4]);
            if (iv.length != 0 || tag.length != 0) throw new IllegalArgumentException("Integrated HPKE has no IV and no tag");
            byte[] shared = Hpke.decap(suite, b64u(parts[1]), key);
            return Hpke.open(suite, shared, new byte[0], parts[0].getBytes(StandardCharsets.US_ASCII), b64u(parts[3]));
        }
        JWEObject jwe = JWEObject.parse(token);
        jwe.decrypt(new Decrypter(key, header));
        return jwe.getPayload().toBytes();
    }

    /** A Nimbus decrypter whose content key comes from this class; Nimbus decrypts the content. */
    private static final class Decrypter implements JWEDecrypter {
        private final Map<String, Object> key;
        private final Map<String, Object> header;
        private final JWEJCAContext context = new JWEJCAContext();

        Decrypter(Map<String, Object> key, Map<String, Object> header) {
            this.key = key;
            this.header = header;
        }

        @Override
        public byte[] decrypt(JWEHeader jweHeader, Base64URL encryptedKey, Base64URL iv, Base64URL cipherText,
                              Base64URL authTag, byte[] aad) throws JOSEException {
            String alg = jweHeader.getAlgorithm().getName();
            String enc = jweHeader.getEncryptionMethod().getName();
            if (!alg.equals(header.get("alg")) || !enc.equals(header.get("enc"))) throw new JOSEException("header");
            byte[] cek;
            try {
                cek = contentKey(alg, enc, header, key, encryptedKey == null ? new byte[0] : encryptedKey.decode());
            } catch (Exception err) {
                throw new JOSEException("the content key could not be derived", err);
            }
            return ContentCryptoProvider.decrypt(jweHeader, aad, encryptedKey, iv, cipherText, authTag,
                    new SecretKeySpec(cek, "AES"), context, JWEObject.MAX_COMPRESSED_CIPHER_TEXT_LENGTH);
        }

        @Override
        public Set<JWEAlgorithm> supportedJWEAlgorithms() {
            return Set.of(JWEAlgorithm.parse(String.valueOf(header.get("alg"))));
        }

        @Override
        public Set<EncryptionMethod> supportedEncryptionMethods() {
            return ContentCryptoProvider.SUPPORTED_ENCRYPTION_METHODS;
        }

        @Override
        public JWEJCAContext getJCAContext() {
            return context;
        }
    }

    private static byte[] contentKey(String alg, String enc, Map<String, Object> header, Map<String, Object> key, byte[] encryptedKey) throws Exception {
        int cekLength = cekLength(enc);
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
        if (alg.startsWith("ML-KEM-")) {
            byte[] ek = header.get("ek") instanceof String value ? b64u(value) : null;
            if (ek == null) throw new IllegalArgumentException("no ek");
            String base = alg.contains("+") ? alg.substring(0, alg.indexOf('+')) : alg;
            int kem = switch (base) {
                case "ML-KEM-512" -> 0x0040;
                case "ML-KEM-768" -> 0x0041;
                default -> 0x0042;
            };
            byte[] seed = Hpke.member(key, "priv");
            if (seed.length != 64) throw new IllegalArgumentException("an ML-KEM priv is the 64-octet seed d || z");
            byte[] ss = new MLKEMExtractor(new MLKEMPrivateKeyParameters(Hpke.mlKem(kem), seed)).extractSecret(ek);
            if (!alg.contains("+")) {
                if (encryptedKey.length != 0) throw new IllegalArgumentException("direct ML-KEM has no encrypted key");
                return mlKemKdf(ss, enc, cekLength);
            }
            int kekLength = Integer.parseInt(alg.substring(alg.length() - 5, alg.length() - 2)) / 8;
            return unwrap(mlKemKdf(ss, alg, kekLength), encryptedKey, cekLength);
        }
        // HPKE-n-KE: the CEK is HPKE-sealed with empty aad and the Recipient_structure as info.
        Hpke.Suite suite = Hpke.suiteOf(alg);
        if (suite == null) throw new IllegalArgumentException("not an IYA JWE alg");
        byte[] ek = header.get("ek") instanceof String value ? b64u(value) : null;
        if (ek == null) throw new IllegalArgumentException("no ek");
        byte[] shared = Hpke.decap(suite, ek, key);
        byte[] cek = Hpke.open(suite, shared, recipientInfo(enc), new byte[0], encryptedKey);
        if (cek.length != cekLength) throw new IllegalArgumentException("CEK length");
        return cek;
    }

    /** "JOSE-HPKE rcpt" || 0xFF || enc || 0xFF (recipient_extra_info empty). */
    public static byte[] recipientInfo(String enc) {
        return Hpke.concat("JOSE-HPKE rcpt".getBytes(StandardCharsets.US_ASCII), new byte[] {(byte) 0xff},
                enc.getBytes(StandardCharsets.US_ASCII), new byte[] {(byte) 0xff});
    }

    /**
     * The ML-KEM JWE key derivation: KMAC256(key = SS, X, L, S = "") with
     * X = uint32be(len(AlgorithmID)) || AlgorithmID || uint32be(L * 8).
     */
    public static byte[] mlKemKdf(byte[] sharedSecret, String algorithmId, int length) {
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

    // X25519 and X448 only: ECDH on the P-curves is Nimbus's.
    private static byte[] ecdh(Map<String, Object> key, Object epkValue) {
        if (!(epkValue instanceof Map<?, ?> raw)) throw new IllegalArgumentException("no epk");
        @SuppressWarnings("unchecked")
        Map<String, Object> epk = (Map<String, Object>) raw;
        String crv = String.valueOf(key.get("crv"));
        if (!crv.equals(epk.get("crv")) || !String.valueOf(key.get("kty")).equals(epk.get("kty"))) {
            throw new IllegalArgumentException("the epk is not on the key's curve");
        }
        switch (crv) {
            case "X25519": {
                byte[] z = new byte[32];
                X25519Agreement agreement = new X25519Agreement();
                agreement.init(new X25519PrivateKeyParameters(Hpke.member(key, "d")));
                agreement.calculateAgreement(new X25519PublicKeyParameters(Hpke.member(epk, "x")), z, 0);
                return z;
            }
            case "X448": {
                byte[] z = new byte[56];
                X448Agreement agreement = new X448Agreement();
                agreement.init(new X448PrivateKeyParameters(Hpke.member(key, "d")));
                agreement.calculateAgreement(new X448PublicKeyParameters(Hpke.member(epk, "x")), z, 0);
                return z;
            }
            default:
                throw new IllegalArgumentException("ECDH on " + crv + " is not an IYA row");
        }
    }

    private static byte[] unwrap(byte[] kek, byte[] wrapped, int cekLength) throws Exception {
        Cipher cipher = Cipher.getInstance("AESWrap");
        cipher.init(Cipher.UNWRAP_MODE, new SecretKeySpec(kek, "AES"));
        byte[] cek = cipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY).getEncoded();
        if (cek.length != cekLength) throw new IllegalArgumentException("CEK length");
        return cek;
    }

    private static int cekLength(String enc) {
        return switch (enc) {
            case "A128GCM" -> 16;
            case "A192GCM" -> 24;
            case "A256GCM", "A128CBC-HS256" -> 32;
            case "A192CBC-HS384" -> 48;
            case "A256CBC-HS512" -> 64;
            default -> throw new IllegalArgumentException("enc");
        };
    }

    // ---- helpers ------------------------------------------------------------------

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
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    private static byte[] b64u(Object value) {
        if (!(value instanceof String text)) throw new IllegalArgumentException("a key member is not base64url");
        return Codec.b64UrlDecode(text, "a key member");
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
