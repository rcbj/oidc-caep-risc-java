// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The {@link Provider#STANDARD} rows, on Nimbus JOSE+JWT: RSASSA-PKCS1-v1_5, RSASSA-PSS,
 * ECDSA (P-256, P-384, P-521, secp256k1), HMAC, RSA-OAEP-256, ECDH-ES and ECDH-ES+A*KW on
 * the P-curves, and every content encryption algorithm.
 *
 * <p>secp256k1 (ES256K) is not in the JDK, so its key and signature objects come from a
 * Bouncy Castle provider instance handed to Nimbus's JCA context for that one call. The
 * instance is never added to {@code java.security.Security}, as before. Nimbus's
 * verifiers, signers and decrypters are created per call and shared with no other
 * thread.
 */
public final class NimbusJoseProvider implements JoseProvider {
    /** The one instance. */
    public static final NimbusJoseProvider INSTANCE = new NimbusJoseProvider();

    private static final java.security.Provider BC = new BouncyCastleProvider();

    private NimbusJoseProvider() {}

    @Override
    public Provider kind() {
        return Provider.STANDARD;
    }

    @Override
    public JWSVerifier verifier(Map<String, ?> jwk, String alg) throws Exception {
        String kty = String.valueOf(jwk.get("kty"));
        if ("RSA".equals(kty)) return new RSASSAVerifier(RSAKey.parse(members(jwk, "kty", "n", "e")));
        if ("EC".equals(kty)) {
            ECKey key = ECKey.parse(members(jwk, "kty", "crv", "x", "y"));
            if (Curve.SECP256K1.equals(key.getCurve())) {
                ECDSAVerifier verifier = new ECDSAVerifier(key.toECPublicKey(BC));
                verifier.getJCAContext().setProvider(BC);
                return verifier;
            }
            return new ECDSAVerifier(key);
        }
        throw new IllegalArgumentException("the key type " + kty + " is not a STANDARD JWS key");
    }

    @Override
    public byte[] sign(SigningKey key, String alg, byte[] signingInput) throws Exception {
        Map<String, Object> jwk = key.privateJwk();
        String kty = String.valueOf(jwk.get("kty"));
        JWSSigner signer;
        if ("RSA".equals(kty)) {
            signer = new RSASSASigner(RSAKey.parse(members(jwk, "kty", "n", "e", "d", "p", "q", "dp", "dq", "qi")));
        } else if ("EC".equals(kty)) {
            ECKey ec = ECKey.parse(members(jwk, "kty", "crv", "x", "y", "d"));
            if (Curve.SECP256K1.equals(ec.getCurve())) {
                ECDSASigner secp = new ECDSASigner(ec.toECPrivateKey(BC), Curve.SECP256K1);
                secp.getJCAContext().setProvider(BC);
                signer = secp;
            } else {
                signer = new ECDSASigner(ec);
            }
        } else {
            throw new IllegalArgumentException("the key type " + kty + " is not a STANDARD JWS key");
        }
        return signer.sign(header(alg), signingInput).decode();
    }

    @Override
    public byte[] decrypt(String token, Map<String, Object> key, Map<String, Object> header) throws Exception {
        String kty = String.valueOf(key.get("kty"));
        JWEDecrypter decrypter;
        if ("RSA".equals(kty)) {
            decrypter = new RSADecrypter(RSAKey.parse(members(key, "kty", "n", "e", "d", "p", "q", "dp", "dq", "qi")));
        } else if ("EC".equals(kty)) {
            decrypter = new ECDHDecrypter(ECKey.parse(withPublicPoint(key)));
        } else {
            throw new IllegalArgumentException("the key type " + kty + " is not a STANDARD JWE key");
        }
        JWEObject jwe = JWEObject.parse(token);
        jwe.decrypt(decrypter);
        return jwe.getPayload().toBytes();
    }

    /** Verifies an HMAC with a secret the caller has checked is long enough. */
    public static boolean verifyHmac(byte[] secret, String alg, byte[] input, byte[] signature) throws Exception {
        return new MACVerifier(secret).verify(header(alg), input, Base64URL.encode(signature));
    }

    /** @return an HMAC over the input */
    public static byte[] signHmac(byte[] secret, String alg, byte[] input) throws Exception {
        return new MACSigner(secret).sign(header(alg), input).decode();
    }

    /** RS*, PS* or ES* with a JDK private key. */
    public static byte[] signJdk(PrivateKey key, String alg, byte[] input) throws Exception {
        JWSSigner signer = key instanceof ECPrivateKey ec ? new ECDSASigner(ec) : new RSASSASigner(key);
        return signer.sign(header(alg), input).decode();
    }

    /** RS*, PS* or ES* with a JDK public key. */
    public static boolean verifyJdk(PublicKey key, String alg, byte[] input, byte[] signature) throws Exception {
        JWSVerifier verifier;
        if (key instanceof RSAPublicKey rsa) verifier = new RSASSAVerifier(rsa);
        else if (key instanceof ECPublicKey ec) verifier = new ECDSAVerifier(ec);
        else return false;
        return verifier.verify(header(alg), input, Base64URL.encode(signature));
    }

    static JWSHeader header(String alg) {
        return new JWSHeader(JWSAlgorithm.parse(alg));
    }

    // Only the members the key needs, so an unrelated member Nimbus would check
    // (x5c, key_ops) changes nothing the policy above already decided.
    private static Map<String, Object> members(Map<String, ?> jwk, String... names) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String name : names) if (jwk.get(name) != null) out.put(name, jwk.get(name));
        return out;
    }

    // A private EC JWK may hold only d; Nimbus needs the public point too.
    private static Map<String, Object> withPublicPoint(Map<String, ?> key) {
        Map<String, Object> out = members(key, "kty", "crv", "x", "y", "d");
        if (out.get("x") != null && out.get("y") != null) return out;
        String crv = String.valueOf(key.get("crv"));
        int size = Hpke.fieldSize(crv);
        org.bouncycastle.math.ec.ECPoint q = new org.bouncycastle.math.ec.FixedPointCombMultiplier()
                .multiply(Hpke.curve(crv).getG(), new java.math.BigInteger(1, Hpke.member(key, "d"))).normalize();
        out.put("x", Base64URL.encode(Hpke.fixed(q.getAffineXCoord().toBigInteger(), size)).toString());
        out.put("y", Base64URL.encode(Hpke.fixed(q.getAffineYCoord().toBigInteger(), size)).toString());
        return out;
    }
}
