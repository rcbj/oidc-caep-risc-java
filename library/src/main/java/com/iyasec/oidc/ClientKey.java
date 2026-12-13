// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed448Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.PSSSigner;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A private key this library signs JWS with (DPoP proofs, {@code private_key_jwt}
 * client assertions), and the algorithms it can sign.
 *
 * <p>The algorithm comes from the key: RSA signs RS256/384/512 and PS256/384/512
 * (2048 bits or more), EC signs the one algorithm of its curve, named by the
 * curve's OID (P-256 ES256, P-384 ES384, P-521 ES512, secp256k1 ES256K; other
 * curves are refused), Ed25519 and Ed448 sign EdDSA, and an AKP key (RFC 9964)
 * signs its one {@code alg}: ML-DSA-44/65/87, SLH-DSA-SHA2-128s,
 * SLH-DSA-SHAKE-128s, or one of the seven composites. X25519 and X448 are
 * key-agreement keys and are refused.
 *
 * <p>Keys are read from PKCS#8 PEM ({@code BEGIN PRIVATE KEY}; SEC 1
 * {@code BEGIN EC PRIVATE KEY} too) or from a private JWK. Composite keys are
 * JWK only: {@code priv} is the 32-octet ML-DSA seed followed by the
 * traditional private key (an RFC 5915 ECPrivateKey for the -07 ECDSA form,
 * the bare scalar for -03, the RFC 8032 key for EdDSA). Signatures are made
 * with Bouncy Castle's lightweight API; ML-DSA, SLH-DSA and ECDSA are hedged.
 */
public final class ClientKey {
    /** Every algorithm a key can sign with, in the order a key's own list is offered. */
    public static final List<String> ALGORITHMS = List.of(
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
            "ES256", "ES384", "ES512", "ES256K", "EdDSA",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
            "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
            "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448");

    /** The smallest RSA modulus this library signs with, in bits. */
    public static final int MIN_RSA_BITS = 2048;

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final Map<String, MLDSAParameters> ML_DSA = Map.of(
            "ML-DSA-44", MLDSAParameters.ml_dsa_44,
            "ML-DSA-65", MLDSAParameters.ml_dsa_65,
            "ML-DSA-87", MLDSAParameters.ml_dsa_87);
    private static final Map<String, Integer> ML_DSA_PUB = Map.of("ML-DSA-44", 1312, "ML-DSA-65", 1952, "ML-DSA-87", 2592);
    private static final Map<String, SLHDSAParameters> SLH_DSA = Map.of(
            "SLH-DSA-SHA2-128s", SLHDSAParameters.sha2_128s,
            "SLH-DSA-SHAKE-128s", SLHDSAParameters.shake_128s);

    private record Composite(String mlDsa, String traditional) {}

    private static final Map<String, Composite> COMPOSITES = Map.of(
            "ML-DSA-44-ES256", new Composite("ML-DSA-44", "P-256"),
            "ML-DSA-65-ES256", new Composite("ML-DSA-65", "P-256"),
            "ML-DSA-65-ES384", new Composite("ML-DSA-65", "P-384"),
            "ML-DSA-87-ES384", new Composite("ML-DSA-87", "P-384"),
            "ML-DSA-44-Ed25519", new Composite("ML-DSA-44", "Ed25519"),
            "ML-DSA-65-Ed25519", new Composite("ML-DSA-65", "Ed25519"),
            "ML-DSA-87-Ed448", new Composite("ML-DSA-87", "Ed448"));

    private static final Map<String, ASN1ObjectIdentifier> CURVE_OIDS = Map.of(
            "P-256", SECObjectIdentifiers.secp256r1,
            "P-384", SECObjectIdentifiers.secp384r1,
            "P-521", SECObjectIdentifiers.secp521r1,
            "secp256k1", SECObjectIdentifiers.secp256k1);

    /** RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA or composite. */
    private final String type;
    /** The EC curve, the OKP curve, or the AKP alg. */
    private final String name;
    private final AsymmetricKeyParameter key;
    /** The composite's traditional half; {@link #key} is then its ML-DSA half. */
    private final AsymmetricKeyParameter traditional;
    /** A composite in the -03 ECDSA layout (x||y, r||s) instead of -07. */
    private final boolean draft03;
    private final Map<String, Object> publicJwk;

    private ClientKey(String type, String name, AsymmetricKeyParameter key, AsymmetricKeyParameter traditional, boolean draft03) {
        this.type = type;
        this.name = name;
        this.key = key;
        this.traditional = traditional;
        this.draft03 = draft03;
        this.publicJwk = java.util.Collections.unmodifiableMap(buildPublicJwk());
    }

    /**
     * Reads a private key: a PEM (PKCS#8, or SEC 1 for EC) or a private JWK as JSON text.
     *
     * @param text the PEM or the JWK
     * @return the key
     */
    public static ClientKey parse(String text) {
        if (text == null || text.isBlank()) throw new OidcError("config", "the signing key is empty");
        String trimmed = text.strip();
        if (trimmed.startsWith("{")) {
            Object parsed;
            try {
                parsed = Jsons.read(trimmed);
            } catch (Exception err) {
                Caught.error(err);
                throw new OidcError("config", "the signing key is not a JSON Web Key: " + err.getMessage(), err);
            }
            Map<String, Object> jwk = Jsons.map(parsed);
            if (jwk == null) throw new OidcError("config", "the signing key is not a JSON Web Key");
            return fromJwk(jwk);
        }
        return fromPem(trimmed);
    }

    /**
     * Reads a PEM private key: PKCS#8 ({@code BEGIN PRIVATE KEY}) of any supported
     * type, or SEC 1 ({@code BEGIN EC PRIVATE KEY}).
     *
     * @param pem the PEM text
     * @return the key
     */
    public static ClientKey fromPem(String pem) {
        if (pem == null || !pem.contains("-----BEGIN")) throw new OidcError("config", "the signing key is not a PEM private key");
        boolean sec1 = pem.contains("-----BEGIN EC PRIVATE KEY-----");
        if (!sec1 && !pem.contains("-----BEGIN PRIVATE KEY-----")) {
            throw new OidcError("config", "the signing key must be PKCS#8 (BEGIN PRIVATE KEY) or SEC 1 (BEGIN EC PRIVATE KEY)");
        }
        byte[] der;
        try {
            StringBuilder body = new StringBuilder();
            for (String line : pem.split("\\r?\\n")) {
                String trimmed = line.strip();
                if (trimmed.isEmpty() || trimmed.startsWith("-----") || trimmed.contains(":")) continue;
                body.append(trimmed);
            }
            der = Base64.getDecoder().decode(body.toString());
        } catch (IllegalArgumentException err) {
            Caught.error(err);
            throw new OidcError("config", "the signing key's PEM is not base64", err);
        }
        if (sec1) return fromSec1(der);
        return fromPkcs8(der);
    }

    /**
     * A JDK private key, by its PKCS#8 encoding.
     *
     * @param key the key
     * @return the signing key
     */
    public static ClientKey fromPrivateKey(PrivateKey key) {
        if (key == null || key.getEncoded() == null) throw new OidcError("config", "the signing key cannot be exported as PKCS#8");
        return fromPkcs8(key.getEncoded());
    }

    static ClientKey fromPkcs8(byte[] der) {
        AsymmetricKeyParameter parameter;
        try {
            PrivateKeyInfo info = PrivateKeyInfo.getInstance(der);
            AsymmetricKeyParameter read;
            try {
                read = org.bouncycastle.crypto.util.PrivateKeyFactory.createKey(info);
            } catch (Exception err) {
                // ML-DSA and SLH-DSA may be read by the post-quantum factory only.
                Caught.warn(err);
                read = org.bouncycastle.pqc.crypto.util.PrivateKeyFactory.createKey(info);
            }
            parameter = read;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("config", "the signing key could not be read as PKCS#8: " + err.getMessage(), err);
        }
        return of(parameter);
    }

    private static ClientKey fromSec1(byte[] der) {
        try {
            org.bouncycastle.asn1.sec.ECPrivateKey sec1 = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(der);
            // A SEC 1 key without parameters (as a PKCS#8 key carries it inside) is P-256,
            // as this library has always read it.
            ASN1ObjectIdentifier oid = sec1.getParametersObject() == null ? SECObjectIdentifiers.secp256r1
                    : sec1.getParametersObject() instanceof ASN1ObjectIdentifier named ? named : null;
            if (oid == null) throw new OidcError("config", "the EC signing key must name its curve by OID (explicit curve parameters are refused)");
            return of(new ECPrivateKeyParameters(sec1.getKey(), namedDomain(oid)));
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("config", "the signing key could not be read as SEC 1: " + err.getMessage(), err);
        }
    }

    private static ClientKey of(AsymmetricKeyParameter parameter) {
        if (parameter instanceof RSAKeyParameters rsa && rsa.isPrivate()) {
            checkRsa(rsa.getModulus());
            return new ClientKey("RSA", "RSA", rsa, null, false);
        }
        if (parameter instanceof ECPrivateKeyParameters ec) {
            String curve = curveOf(ec);
            return new ClientKey("EC", curve, new ECPrivateKeyParameters(ec.getD(), namedDomain(CURVE_OIDS.get(curve))), null, false);
        }
        if (parameter instanceof Ed25519PrivateKeyParameters) return new ClientKey("OKP", "Ed25519", parameter, null, false);
        if (parameter instanceof Ed448PrivateKeyParameters) return new ClientKey("OKP", "Ed448", parameter, null, false);
        if (parameter instanceof X25519PrivateKeyParameters || parameter instanceof X448PrivateKeyParameters) {
            throw new OidcError("config", "the signing key is an " + (parameter instanceof X25519PrivateKeyParameters ? "X25519" : "X448")
                    + " key: that is a key-agreement key and cannot sign");
        }
        if (parameter instanceof MLDSAPrivateKeyParameters ml) {
            return new ClientKey("AKP", mlDsaName(ml.getParameters()), ml, null, false);
        }
        if (parameter instanceof SLHDSAPrivateKeyParameters slh) {
            String alg = slh.getParameters() == SLHDSAParameters.sha2_128s ? "SLH-DSA-SHA2-128s"
                    : slh.getParameters() == SLHDSAParameters.shake_128s ? "SLH-DSA-SHAKE-128s" : null;
            if (alg == null) throw new OidcError("config", "the SLH-DSA parameter set " + slh.getParameters().getName() + " is not one iya-sts accepts (SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s)");
            return new ClientKey("AKP", alg, slh, null, false);
        }
        throw new OidcError("config", "the signing key type is not supported: " + (parameter == null ? "none" : parameter.getClass().getSimpleName()));
    }

    /**
     * Reads a private JWK: RSA, EC (P-256, P-384, P-521, secp256k1), OKP
     * (Ed25519, Ed448) or AKP (ML-DSA, SLH-DSA, composite).
     *
     * @param jwk the JWK, with its private members
     * @return the key
     */
    public static ClientKey fromJwk(Map<String, ?> jwk) {
        if (jwk == null) throw new OidcError("config", "the signing key JWK is missing");
        String kty = text(jwk.get("kty"));
        try {
            ClientKey out;
            switch (kty == null ? "" : kty) {
                case "RSA": {
                    BigInteger n = uint(jwk, "n");
                    BigInteger e = uint(jwk, "e");
                    BigInteger d = uint(jwk, "d");
                    checkRsa(n);
                    if (jwk.get("p") != null) {
                        out = new ClientKey("RSA", "RSA", new RSAPrivateCrtKeyParameters(n, e, d, uint(jwk, "p"), uint(jwk, "q"),
                                uint(jwk, "dp"), uint(jwk, "dq"), uint(jwk, "qi")), null, false);
                    } else {
                        out = new ClientKey("RSA", "RSA", new RSAKeyParameters(true, n, d), null, false);
                    }
                    break;
                }
                case "EC": {
                    String crv = text(jwk.get("crv"));
                    ASN1ObjectIdentifier oid = CURVE_OIDS.get(crv == null ? "" : crv);
                    if (oid == null) throw new OidcError("config", "the EC curve " + crv + " is not supported for signing (P-256, P-384, P-521, secp256k1)");
                    out = new ClientKey("EC", crv, new ECPrivateKeyParameters(uint(jwk, "d"), namedDomain(oid)), null, false);
                    break;
                }
                case "OKP": {
                    String crv = text(jwk.get("crv"));
                    byte[] d = bytes(jwk, "d");
                    if ("Ed25519".equals(crv) && d.length == 32) out = new ClientKey("OKP", crv, new Ed25519PrivateKeyParameters(d), null, false);
                    else if ("Ed448".equals(crv) && d.length == 57) out = new ClientKey("OKP", crv, new Ed448PrivateKeyParameters(d), null, false);
                    else if ("X25519".equals(crv) || "X448".equals(crv)) {
                        throw new OidcError("config", "the signing key is an " + crv + " key: that is a key-agreement key and cannot sign");
                    } else throw new OidcError("config", "the OKP key on " + crv + " is not an Ed25519 or Ed448 private key");
                    break;
                }
                case "AKP":
                    out = akp(jwk);
                    break;
                default:
                    throw new OidcError("config", "the signing key's kty " + kty + " is not supported");
            }
            Object pub = jwk.get("AKP".equals(kty) ? "pub" : "x");
            if (pub instanceof String given && !"RSA".equals(kty) && !given.equals(out.publicJwk.get("AKP".equals(kty) ? "pub" : "x"))) {
                throw new OidcError("config", "the signing key's public part does not match its private part");
            }
            return out;
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("config", "the signing key JWK could not be read: " + err.getMessage(), err);
        }
    }

    private static ClientKey akp(Map<String, ?> jwk) throws Exception {
        String alg = text(jwk.get("alg"));
        if (alg == null) throw new OidcError("config", "an AKP signing key must carry alg (RFC 9964)");
        byte[] priv = bytes(jwk, "priv");
        if (ML_DSA.containsKey(alg)) {
            if (priv.length != 32) throw new OidcError("config", "an " + alg + " priv must be the 32-octet seed");
            return new ClientKey("AKP", alg, new MLDSAPrivateKeyParameters(ML_DSA.get(alg), priv), null, false);
        }
        if (SLH_DSA.containsKey(alg)) {
            if (priv.length != 64) throw new OidcError("config", "an " + alg + " priv must be the 64-octet private key (SK.seed || SK.prf || PK.seed || PK.root)");
            return new ClientKey("AKP", alg, new SLHDSAPrivateKeyParameters(SLH_DSA.get(alg), priv), null, false);
        }
        Composite composite = COMPOSITES.get(alg);
        if (composite == null) throw new OidcError("config", "the AKP alg " + alg + " is not a signing algorithm this library offers");
        if (priv.length <= 32) throw new OidcError("config", "a composite priv is the 32-octet ML-DSA seed followed by the traditional private key");
        MLDSAPrivateKeyParameters ml = new MLDSAPrivateKeyParameters(ML_DSA.get(composite.mlDsa), Arrays.copyOfRange(priv, 0, 32));
        byte[] rest = Arrays.copyOfRange(priv, 32, priv.length);
        switch (composite.traditional) {
            case "Ed25519":
                if (rest.length != 32) throw new OidcError("config", "the Ed25519 half of " + alg + " must be 32 octets");
                return new ClientKey("AKP", alg, ml, new Ed25519PrivateKeyParameters(rest), false);
            case "Ed448":
                if (rest.length != 57) throw new OidcError("config", "the Ed448 half of " + alg + " must be 57 octets");
                return new ClientKey("AKP", alg, ml, new Ed448PrivateKeyParameters(rest), false);
            default: {
                int size = fieldSize(composite.traditional);
                ECNamedDomainParameters domain = namedDomain(CURVE_OIDS.get(composite.traditional));
                if (rest.length == size) {
                    return new ClientKey("AKP", alg, ml, new ECPrivateKeyParameters(new BigInteger(1, rest), domain), true);
                }
                org.bouncycastle.asn1.sec.ECPrivateKey sec1 = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(rest);
                if (sec1.getParametersObject() instanceof ASN1ObjectIdentifier oid && !oid.equals(domain.getName())) {
                    throw new OidcError("config", "the ECDSA half of " + alg + " is on the wrong curve");
                }
                boolean old = jwk.get("pub") instanceof String pub && b64u(pub).length == ML_DSA_PUB.get(composite.mlDsa) + 2 * size;
                return new ClientKey("AKP", alg, ml, new ECPrivateKeyParameters(sec1.getKey(), domain), old);
            }
        }
    }

    /**
     * A new key for an algorithm, held in memory.
     *
     * @param alg any algorithm in {@link #ALGORITHMS}; RSA keys are 3072 bits; EdDSA makes an Ed25519 key
     * @return the key
     */
    public static ClientKey generate(String alg) {
        try {
            switch (alg) {
                case "RS256": case "RS384": case "RS512": case "PS256": case "PS384": case "PS512": {
                    RSAKeyPairGenerator generator = new RSAKeyPairGenerator();
                    generator.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), RANDOM, 3072, 112));
                    return of(generator.generateKeyPair().getPrivate());
                }
                case "ES256": return of(ec("P-256").getPrivate());
                case "ES384": return of(ec("P-384").getPrivate());
                case "ES512": return of(ec("P-521").getPrivate());
                case "ES256K": return of(ec("secp256k1").getPrivate());
                case "EdDSA": return of(new Ed25519PrivateKeyParameters(RANDOM));
                default:
                    break;
            }
            if (ML_DSA.containsKey(alg)) {
                MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
                generator.init(new MLDSAKeyGenerationParameters(RANDOM, ML_DSA.get(alg)));
                return of(generator.generateKeyPair().getPrivate());
            }
            if (SLH_DSA.containsKey(alg)) {
                SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
                generator.init(new SLHDSAKeyGenerationParameters(RANDOM, SLH_DSA.get(alg)));
                return of(generator.generateKeyPair().getPrivate());
            }
            Composite composite = COMPOSITES.get(alg);
            if (composite != null) {
                byte[] seed = new byte[32];
                RANDOM.nextBytes(seed);
                MLDSAPrivateKeyParameters ml = new MLDSAPrivateKeyParameters(ML_DSA.get(composite.mlDsa), seed);
                AsymmetricKeyParameter trad = switch (composite.traditional) {
                    case "Ed25519" -> new Ed25519PrivateKeyParameters(RANDOM);
                    case "Ed448" -> new Ed448PrivateKeyParameters(RANDOM);
                    default -> ec(composite.traditional).getPrivate();
                };
                return new ClientKey("AKP", alg, ml, trad, false);
            }
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("config", "a " + alg + " key could not be generated: " + err.getMessage(), err);
        }
        throw new OidcError("config", "the algorithm " + alg + " is not one this library signs with (" + String.join(", ", ALGORITHMS) + ")");
    }

    /**
     * Same as {@link #generate(String)}, also returning the private JWK so the key
     * can be kept.
     *
     * @return the private JWK of this key
     */
    public Map<String, Object> privateJwk() {
        Map<String, Object> out = new LinkedHashMap<>(publicJwk);
        switch (type) {
            case "RSA": {
                if (key instanceof RSAPrivateCrtKeyParameters crt) {
                    out.put("d", uintB64(crt.getExponent()));
                    out.put("p", uintB64(crt.getP()));
                    out.put("q", uintB64(crt.getQ()));
                    out.put("dp", uintB64(crt.getDP()));
                    out.put("dq", uintB64(crt.getDQ()));
                    out.put("qi", uintB64(crt.getQInv()));
                } else {
                    out.put("d", uintB64(((RSAKeyParameters) key).getExponent()));
                }
                break;
            }
            case "EC":
                out.put("d", Codec.b64UrlEncode(fixed(((ECPrivateKeyParameters) key).getD(), fieldSize(name))));
                break;
            case "OKP":
                out.put("d", Codec.b64UrlEncode(key instanceof Ed25519PrivateKeyParameters ed
                        ? ed.getEncoded() : ((Ed448PrivateKeyParameters) key).getEncoded()));
                break;
            default: {
                if (key instanceof SLHDSAPrivateKeyParameters slh) {
                    out.put("priv", Codec.b64UrlEncode(slh.getEncoded()));
                    break;
                }
                byte[] seed = ((MLDSAPrivateKeyParameters) key).getSeed();
                if (traditional == null) {
                    out.put("priv", Codec.b64UrlEncode(seed));
                    break;
                }
                byte[] trad;
                if (traditional instanceof Ed25519PrivateKeyParameters ed) trad = ed.getEncoded();
                else if (traditional instanceof Ed448PrivateKeyParameters ed) trad = ed.getEncoded();
                else {
                    ECPrivateKeyParameters ec = (ECPrivateKeyParameters) traditional;
                    int size = fieldSize(COMPOSITES.get(name).traditional);
                    try {
                        trad = draft03 ? fixed(ec.getD(), size)
                                : new org.bouncycastle.asn1.sec.ECPrivateKey(size * 8, ec.getD(),
                                        ((ECNamedDomainParameters) ec.getParameters()).getName()).getEncoded();
                    } catch (java.io.IOException err) {
                        throw new IllegalStateException(err);
                    }
                }
                byte[] priv = Arrays.copyOf(seed, seed.length + trad.length);
                System.arraycopy(trad, 0, priv, seed.length, trad.length);
                out.put("priv", Codec.b64UrlEncode(priv));
            }
        }
        return out;
    }

    /**
     * The algorithms this key can sign, the first being its default: RS256 for RSA,
     * the curve's ES* for EC, EdDSA for Ed25519/Ed448, and the {@code alg} of an AKP key.
     *
     * @return the algorithms
     */
    public List<String> algorithms() {
        return switch (type) {
            case "RSA" -> List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512");
            case "EC" -> List.of(switch (name) {
                case "P-256" -> "ES256";
                case "P-384" -> "ES384";
                case "P-521" -> "ES512";
                default -> "ES256K";
            });
            case "OKP" -> List.of("EdDSA");
            default -> List.of(name);
        };
    }

    /**
     * The algorithm to sign with: the requested one, which must fit this key and be in
     * the provider's list; or, with none requested, the first of this key's
     * algorithms the provider lists.
     *
     * @param requested the configured algorithm, or null
     * @param advertised the provider's {@code *_alg_values_supported}, or null when it publishes none
     * @param what the configuration option and the metadata name, for the error
     * @return the algorithm
     */
    public String choose(String requested, List<String> advertised, String what) {
        List<String> own = algorithms();
        if (requested != null && !requested.isEmpty()) {
            if ("Ed25519".equals(requested) || "Ed448".equals(requested)) {
                throw new OidcError("config", what + " " + requested + " is an RFC 9864 name, which iya-sts refuses in JOSE; use EdDSA (the key's crv decides the curve)");
            }
            if (!own.contains(requested)) {
                throw new OidcError("config", what + " " + requested + " does not fit the key: " + describe() + " signs " + String.join(", ", own));
            }
            if (advertised != null && !advertised.isEmpty() && !advertised.contains(requested)) {
                throw new OidcError("config", what + " " + requested + " is not in the provider's list (" + String.join(", ", advertised) + ")");
            }
            return requested;
        }
        for (String alg : own) if (advertised == null || advertised.isEmpty() || advertised.contains(alg)) return alg;
        throw new OidcError("config", "the provider accepts none of the algorithms " + describe() + " signs (" + String.join(", ", own)
                + "); it lists " + String.join(", ", advertised));
    }

    /** @return a short description of the key, e.g. "an EC P-256 key" */
    public String describe() {
        return switch (type) {
            case "RSA" -> "an RSA key";
            case "EC" -> "an EC " + name + " key";
            case "OKP" -> "an " + name + " key";
            default -> "an AKP " + name + " key";
        };
    }

    /** @return the curve of an EC or OKP key, or null */
    public String curve() {
        return "EC".equals(type) || "OKP".equals(type) ? name : null;
    }

    /**
     * The public key as a JWK: {@code kty} and its public members only, plus
     * {@code alg} for an AKP key (RFC 9964 requires it).
     *
     * @return the public JWK
     */
    public Map<String, Object> publicJwk() {
        return publicJwk;
    }

    /**
     * The RFC 7638 SHA-256 thumbprint of the public key (for AKP: {@code alg}, {@code kty}, {@code pub}).
     *
     * @return the base64url thumbprint
     */
    public String thumbprint() {
        Map<String, Object> members = new java.util.TreeMap<>();
        for (String member : switch (type) {
            case "RSA" -> List.of("e", "kty", "n");
            case "EC" -> List.of("crv", "kty", "x", "y");
            case "OKP" -> List.of("crv", "kty", "x");
            default -> List.of("alg", "kty", "pub");
        }) members.put(member, publicJwk.get(member));
        return Codec.b64UrlEncode(Codec.sha256(Jsons.write(members).getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Signs a JWS signing input.
     *
     * @param alg one of {@link #algorithms()}
     * @param input the signing input
     * @return the JWS signature octets (ECDSA as r||s)
     */
    public byte[] sign(String alg, byte[] input) {
        if (!algorithms().contains(alg)) throw new OidcError("config", alg + " does not fit " + describe());
        try {
            switch (type) {
                case "RSA": {
                    Digest digest = digest(alg);
                    org.bouncycastle.crypto.Signer signer = alg.startsWith("PS")
                            ? new PSSSigner(new RSABlindedEngine(), digest, digest(alg), digest.getDigestSize())
                            : new RSADigestSigner(digest);
                    signer.init(true, new ParametersWithRandom(key, RANDOM));
                    signer.update(input, 0, input.length);
                    return signer.generateSignature();
                }
                case "EC":
                    return ecdsa((ECPrivateKeyParameters) key, name, input, false);
                case "OKP":
                    return eddsa(key, input);
                default:
                    break;
            }
            if (key instanceof SLHDSAPrivateKeyParameters) {
                SLHDSASigner signer = new SLHDSASigner();
                signer.init(true, new ParametersWithRandom(key, RANDOM));
                return signer.generateSignature(input);
            }
            if (traditional == null) return mlDsa((MLDSAPrivateKeyParameters) key, null, input);
            byte[] message = JwsAlgorithms.compositeMessage(alg, input);
            byte[] label = compositeLabel(alg);
            byte[] first = mlDsa((MLDSAPrivateKeyParameters) key, label, message);
            byte[] second = traditional instanceof ECPrivateKeyParameters ec
                    ? ecdsa(ec, COMPOSITES.get(alg).traditional, message, !draft03)
                    : eddsa(traditional, message);
            byte[] out = Arrays.copyOf(first, first.length + second.length);
            System.arraycopy(second, 0, out, first.length, second.length);
            return out;
        } catch (OidcError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("protocol", "a " + alg + " signature could not be made: " + err.getMessage(), err);
        }
    }

    /**
     * Signs a compact JWS.
     *
     * @param header the protected header; its {@code alg} is set to {@code alg}
     * @param payload the claims
     * @param alg the algorithm
     * @return the compact JWS
     */
    public String signCompact(Map<String, Object> header, Map<String, Object> payload, String alg) {
        Map<String, Object> protectedHeader = new LinkedHashMap<>(header);
        protectedHeader.put("alg", alg);
        String input = Codec.b64UrlEncode(Jsons.write(protectedHeader).getBytes(StandardCharsets.UTF_8))
                + "." + Codec.b64UrlEncode(Jsons.write(payload).getBytes(StandardCharsets.UTF_8));
        return input + "." + Codec.b64UrlEncode(sign(alg, input.getBytes(StandardCharsets.US_ASCII)));
    }

    private static byte[] compositeLabel(String alg) {
        String label = switch (alg) {
            case "ML-DSA-44-ES256" -> "COMPSIG-MLDSA44-ECDSA-P256-SHA256";
            case "ML-DSA-65-ES256" -> "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
            case "ML-DSA-65-ES384" -> "COMPSIG-MLDSA65-ECDSA-P384-SHA512";
            case "ML-DSA-87-ES384" -> "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
            case "ML-DSA-44-Ed25519" -> "COMPSIG-MLDSA44-Ed25519-SHA512";
            case "ML-DSA-65-Ed25519" -> "COMPSIG-MLDSA65-Ed25519-SHA512";
            default -> "COMPSIG-MLDSA87-Ed448-SHAKE256";
        };
        return label.getBytes(StandardCharsets.US_ASCII);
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

    /** ECDSA with the curve's hash (SHA-256/384/512; SHA-256 for secp256k1): r||s, or DER for a -07 composite. */
    private static byte[] ecdsa(ECPrivateKeyParameters key, String curve, byte[] message, boolean der) throws Exception {
        String hash = switch (curve) {
            case "P-384" -> "SHA-384";
            case "P-521" -> "SHA-512";
            default -> "SHA-256";
        };
        byte[] digest = java.security.MessageDigest.getInstance(hash).digest(message);
        ECDSASigner signer = new ECDSASigner();
        signer.init(true, new ParametersWithRandom(key, RANDOM));
        BigInteger[] rs = signer.generateSignature(digest);
        if (der) return new DERSequence(new org.bouncycastle.asn1.ASN1Encodable[] {new ASN1Integer(rs[0]), new ASN1Integer(rs[1])}).getEncoded();
        int size = fieldSize(curve);
        byte[] out = new byte[2 * size];
        System.arraycopy(fixed(rs[0], size), 0, out, 0, size);
        System.arraycopy(fixed(rs[1], size), 0, out, size, size);
        return out;
    }

    private Map<String, Object> buildPublicJwk() {
        Map<String, Object> out = new LinkedHashMap<>();
        switch (type) {
            case "RSA": {
                RSAKeyParameters rsa = (RSAKeyParameters) key;
                BigInteger e = rsa instanceof RSAPrivateCrtKeyParameters crt ? crt.getPublicExponent() : null;
                if (e == null) throw new OidcError("config", "an RSA signing key needs its public exponent (a JWK with e, or PKCS#8)");
                out.put("kty", "RSA");
                out.put("n", uintB64(rsa.getModulus()));
                out.put("e", uintB64(e));
                break;
            }
            case "EC": {
                ECPoint q = ecPublic((ECPrivateKeyParameters) key);
                int size = fieldSize(name);
                out.put("kty", "EC");
                out.put("crv", name);
                out.put("x", Codec.b64UrlEncode(fixed(q.getAffineXCoord().toBigInteger(), size)));
                out.put("y", Codec.b64UrlEncode(fixed(q.getAffineYCoord().toBigInteger(), size)));
                break;
            }
            case "OKP":
                out.put("kty", "OKP");
                out.put("crv", name);
                out.put("x", Codec.b64UrlEncode(okpPublic(key)));
                break;
            default: {
                out.put("kty", "AKP");
                out.put("alg", name);
                byte[] pub;
                if (key instanceof SLHDSAPrivateKeyParameters slh) pub = slh.getEncodedPublicKey();
                else pub = ((MLDSAPrivateKeyParameters) key).getPublicKey();
                if (traditional != null) {
                    byte[] trad;
                    if (traditional instanceof ECPrivateKeyParameters ec) {
                        int size = fieldSize(COMPOSITES.get(name).traditional);
                        ECPoint q = ecPublic(ec);
                        byte[] xy = new byte[2 * size];
                        System.arraycopy(fixed(q.getAffineXCoord().toBigInteger(), size), 0, xy, 0, size);
                        System.arraycopy(fixed(q.getAffineYCoord().toBigInteger(), size), 0, xy, size, size);
                        if (draft03) trad = xy;
                        else {
                            trad = new byte[2 * size + 1];
                            trad[0] = 0x04;
                            System.arraycopy(xy, 0, trad, 1, xy.length);
                        }
                    } else {
                        trad = okpPublic(traditional);
                    }
                    byte[] joined = Arrays.copyOf(pub, pub.length + trad.length);
                    System.arraycopy(trad, 0, joined, pub.length, trad.length);
                    pub = joined;
                }
                out.put("pub", Codec.b64UrlEncode(pub));
            }
        }
        return out;
    }

    private static byte[] okpPublic(AsymmetricKeyParameter key) {
        return key instanceof Ed25519PrivateKeyParameters ed ? ed.generatePublicKey().getEncoded()
                : ((Ed448PrivateKeyParameters) key).generatePublicKey().getEncoded();
    }

    private static ECPoint ecPublic(ECPrivateKeyParameters key) {
        return new FixedPointCombMultiplier().multiply(key.getParameters().getG(), key.getD()).normalize();
    }

    private static AsymmetricCipherKeyPair ec(String curve) {
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(namedDomain(CURVE_OIDS.get(curve)), RANDOM));
        return generator.generateKeyPair();
    }

    private static String curveOf(ECPrivateKeyParameters key) {
        if (key.getParameters() instanceof ECNamedDomainParameters named) {
            for (Map.Entry<String, ASN1ObjectIdentifier> entry : CURVE_OIDS.entrySet()) {
                if (entry.getValue().equals(named.getName())) return entry.getKey();
            }
            throw new OidcError("config", "the EC curve " + named.getName().getId()
                    + " is not supported for signing (P-256, P-384, P-521, secp256k1; brainpool and other curves are refused)");
        }
        throw new OidcError("config", "the EC signing key must name its curve by OID (explicit curve parameters are refused)");
    }

    private static ECNamedDomainParameters namedDomain(ASN1ObjectIdentifier oid) {
        X9ECParameters curve = CustomNamedCurves.getByOID(oid);
        if (curve == null) curve = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid);
        if (curve == null || !CURVE_OIDS.containsValue(oid)) {
            throw new OidcError("config", "the EC curve " + oid.getId() + " is not supported for signing (P-256, P-384, P-521, secp256k1)");
        }
        return new ECNamedDomainParameters(oid, curve);
    }

    private static String mlDsaName(MLDSAParameters parameters) {
        if (parameters == MLDSAParameters.ml_dsa_44) return "ML-DSA-44";
        if (parameters == MLDSAParameters.ml_dsa_65) return "ML-DSA-65";
        if (parameters == MLDSAParameters.ml_dsa_87) return "ML-DSA-87";
        throw new OidcError("config", "the ML-DSA key is HashML-DSA or an unknown parameter set; pure ML-DSA-44/65/87 only");
    }

    private static void checkRsa(BigInteger modulus) {
        if (modulus.bitLength() < MIN_RSA_BITS) {
            throw new OidcError("config", "the RSA signing key is " + modulus.bitLength() + " bits; at least " + MIN_RSA_BITS + " are required (3072 recommended)");
        }
    }

    private static Digest digest(String alg) {
        if (alg.endsWith("384")) return new SHA384Digest();
        if (alg.endsWith("512")) return new SHA512Digest();
        return new SHA256Digest();
    }

    static int fieldSize(String crv) {
        return switch (crv) {
            case "P-384" -> 48;
            case "P-521" -> 66;
            default -> 32;
        };
    }

    static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[size];
        int copy = Math.min(raw.length, size);
        System.arraycopy(raw, raw.length - copy, out, size - copy, copy);
        return out;
    }

    private static String uintB64(BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) raw = Arrays.copyOfRange(raw, 1, raw.length);
        return Codec.b64UrlEncode(raw);
    }

    private static BigInteger uint(Map<String, ?> jwk, String member) {
        return new BigInteger(1, bytes(jwk, member));
    }

    private static byte[] bytes(Map<String, ?> jwk, String member) {
        Object value = jwk.get(member);
        if (!(value instanceof String text)) throw new OidcError("config", "the JWK has no " + member);
        return b64u(text);
    }

    private static byte[] b64u(String text) {
        if (!text.matches("[A-Za-z0-9_-]*")) throw new OidcError("config", "a JWK member is not base64url");
        return Base64.getUrlDecoder().decode(text);
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }

    /** @return every algorithm in {@link #ALGORITHMS} grouped by nothing; a copy for callers */
    static List<String> all() {
        return new ArrayList<>(ALGORITHMS);
    }

    @Override
    public String toString() {
        return "ClientKey[" + describe() + "]";
    }

    /** Unused import guard for X9ObjectIdentifiers on some compilers. */
    @SuppressWarnings("unused")
    private static final ASN1ObjectIdentifier P256 = X9ObjectIdentifiers.prime256v1;
}
