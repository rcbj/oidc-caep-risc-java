// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the library signs (issue #79): a DPoP proof and a {@code private_key_jwt} client
 * assertion with every algorithm {@link ClientKey} offers, each verified by the library's
 * own verifier ({@link JwsAlgorithms#verify}); key loading (PKCS#8 and JWK, composites in
 * both encodings); and the key checks (RSA minimum, curve by OID, key-agreement keys).
 *
 * <p>With {@code OUTBOUND_ARTIFACTS} set to a directory, each signed artifact is also
 * written there in the iya-sts harness input format (sig-interop-vectors/OUTBOUND_SPEC.md
 * section 11), so iya-sts's own verifiers can be run over it.
 */
class SigningAlgorithmsTest {
    private static final String ISSUER = "https://as.example.test";
    private static final String TOKEN = ISSUER + "/oauth2/token";
    private static final String CLIENT = "outbound-client";

    private static String[] parts(String jws) {
        return jws.split("\\.", -1);
    }

    private static Map<String, Object> header(String jws) {
        return Jsons.map(Jsons.read(new String(Codec.b64UrlDecode(parts(jws)[0], "h"), StandardCharsets.UTF_8)));
    }

    private static boolean verifies(String jws, Map<String, Object> jwk) {
        String[] p = parts(jws);
        return JwsAlgorithms.verify(jwk, String.valueOf(header(jws).get("alg")),
                (p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII), Codec.b64UrlDecode(p[2], "s"));
    }

    private static String assertion(ClientKey key, String alg) {
        Map<String, Object> config = new HashMap<>();
        config.put("tokenEndpointAuthMethod", "private_key_jwt");
        config.put("clientId", CLIENT);
        Map<String, Object> body = new LinkedHashMap<>();
        ClientAuth.apply(config, key, alg, body, new LinkedHashMap<>(), ISSUER);
        return String.valueOf(body.get("client_assertion"));
    }

    /** Every algorithm offered for signing has a passing sign-and-verify test (the guard). */
    @Test
    void everyOfferedAlgorithmSignsAndVerifies() throws Exception {
        List<String> failed = new ArrayList<>();
        Path out = System.getenv("OUTBOUND_ARTIFACTS") == null ? null : Path.of(System.getenv("OUTBOUND_ARTIFACTS"));
        for (String alg : ClientKey.ALGORITHMS) {
            ClientKey key = ClientKey.generate(alg);
            assertTrue(key.algorithms().contains(alg), alg);
            String assertion = assertion(key, alg);
            if (!alg.equals(header(assertion).get("alg")) || !verifies(assertion, key.publicJwk())) failed.add("assertion " + alg);
            Dpop dpop = Dpop.of(key, alg);
            String proof = dpop.proof("POST", TOKEN, null);
            Map<String, Object> proofHeader = header(proof);
            if (!"dpop+jwt".equals(proofHeader.get("typ")) || !verifies(proof, Jsons.map(proofHeader.get("jwk")))) failed.add("dpop " + alg);
            assertFalse(Jsons.map(proofHeader.get("jwk")).containsKey("d"));
            assertFalse(Jsons.map(proofHeader.get("jwk")).containsKey("priv"));
            // The thumbprint is RFC 7638's (AKP: alg, kty, pub).
            assertEquals(Codec.b64UrlEncode(Codec.sha256(Jsons.write(new java.util.TreeMap<>(thumbMembers(key.publicJwk()))).getBytes(StandardCharsets.UTF_8))), dpop.thumbprint());
            if (out != null) {
                write(out, "dpop--" + alg, byMode(alg, dpopArtifact(proof)));
                write(out, "client-assertion--" + alg, byMode(alg, assertionArtifact(assertion, key.publicJwk())));
            }
        }
        assertEquals(List.of(), failed);
    }

    private static Map<String, Object> thumbMembers(Map<String, Object> jwk) {
        Map<String, Object> out = new LinkedHashMap<>();
        List<String> names = switch (String.valueOf(jwk.get("kty"))) {
            case "RSA" -> List.of("e", "kty", "n");
            case "EC" -> List.of("crv", "kty", "x", "y");
            case "OKP" -> List.of("crv", "kty", "x");
            default -> List.of("alg", "kty", "pub");
        };
        for (String name : names) out.put(name, jwk.get(name));
        return out;
    }

    @Test
    void compositesSignInBothEncodingsAndRoundTripThroughTheirJwk() {
        for (String alg : List.of("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
                "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")) {
            ClientKey generated = ClientKey.generate(alg);
            Map<String, Object> jwk = generated.privateJwk();
            ClientKey loaded = ClientKey.fromJwk(jwk);
            assertEquals(generated.publicJwk(), loaded.publicJwk(), alg);
            assertTrue(verifies(assertion(loaded, alg), generated.publicJwk()), alg);
            if (alg.contains("-ES")) {
                // -07: 0x04 || x || y in pub. The -03 layout: x || y and the bare scalar.
                byte[] pub = Codec.b64UrlDecode(String.valueOf(jwk.get("pub")), "pub");
                int field = alg.endsWith("ES384") ? 48 : 32;
                int mlPub = pub.length - (2 * field + 1);
                assertEquals(0x04, pub[mlPub]);
                byte[] priv = Codec.b64UrlDecode(String.valueOf(jwk.get("priv")), "priv");
                org.bouncycastle.asn1.sec.ECPrivateKey sec1 = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(java.util.Arrays.copyOfRange(priv, 32, priv.length));
                byte[] scalar = ClientKey.fixed(sec1.getKey(), field);
                byte[] oldPub = new byte[mlPub + 2 * field];
                System.arraycopy(pub, 0, oldPub, 0, mlPub);
                System.arraycopy(pub, mlPub + 1, oldPub, mlPub, 2 * field);
                byte[] oldPriv = new byte[32 + field];
                System.arraycopy(priv, 0, oldPriv, 0, 32);
                System.arraycopy(scalar, 0, oldPriv, 32, field);
                Map<String, Object> draft03 = new LinkedHashMap<>(jwk);
                draft03.put("pub", Codec.b64UrlEncode(oldPub));
                draft03.put("priv", Codec.b64UrlEncode(oldPriv));
                ClientKey old = ClientKey.fromJwk(draft03);
                assertEquals(Codec.b64UrlEncode(oldPub), old.publicJwk().get("pub"));
                String signed = assertion(old, alg);
                byte[] signature = Codec.b64UrlDecode(parts(signed)[2], "s");
                int mlSig = alg.startsWith("ML-DSA-44") ? 2420 : alg.startsWith("ML-DSA-65") ? 3309 : 4627;
                assertEquals(mlSig + 2 * field, signature.length, alg + ": a -03 ECDSA half is r || s");
                assertTrue(verifies(signed, old.publicJwk()), alg + " -03");
            }
        }
    }

    @Test
    void readsPkcs8PemOfEveryKeyType() throws Exception {
        for (String alg : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")) {
            ClientKey generated = ClientKey.generate(alg);
            Map<String, Object> jwk = generated.privateJwk();
            org.bouncycastle.crypto.params.AsymmetricKeyParameter parameter = alg.startsWith("ML")
                    ? new org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters(
                            alg.endsWith("44") ? org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_44
                                    : alg.endsWith("65") ? org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65
                                    : org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_87,
                            Codec.b64UrlDecode(String.valueOf(jwk.get("priv")), "priv"))
                    : new org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters(
                            alg.contains("SHA2") ? org.bouncycastle.crypto.params.SLHDSAParameters.sha2_128s
                                    : org.bouncycastle.crypto.params.SLHDSAParameters.shake_128s,
                            Codec.b64UrlDecode(String.valueOf(jwk.get("priv")), "priv"));
            byte[] der;
            try {
                der = org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(parameter).getEncoded();
            } catch (java.io.IOException err) {
                der = org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(parameter).getEncoded();
            }
            ClientKey fromPem = ClientKey.fromPem(pem("PRIVATE KEY", der));
            assertEquals(List.of(alg), fromPem.algorithms());
            assertEquals(generated.publicJwk(), fromPem.publicJwk(), alg);
            assertTrue(verifies(assertion(fromPem, alg), generated.publicJwk()), alg);
        }
        for (String[] jdk : new String[][] {{"RSA", "RS256"}, {"Ed25519", "EdDSA"}, {"Ed448", "EdDSA"}}) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(jdk[0]);
            if ("RSA".equals(jdk[0])) generator.initialize(2048);
            ClientKey key = ClientKey.fromPem(pem("PRIVATE KEY", generator.generateKeyPair().getPrivate().getEncoded()));
            assertEquals(jdk[1], key.algorithms().get(0));
            assertTrue(verifies(assertion(key, jdk[1]), key.publicJwk()), jdk[0]);
        }
    }

    @Test
    void curvesAreNamedByOidNeverBySize() throws Exception {
        ClientKey k1 = ClientKey.fromPem(pem("PRIVATE KEY", ecPkcs8(SECObjectIdentifiers.secp256k1)));
        assertEquals(List.of("ES256K"), k1.algorithms(), "secp256k1 signs ES256K, never ES256");
        assertEquals("secp256k1", k1.publicJwk().get("crv"));
        assertTrue(verifies(assertion(k1, "ES256K"), k1.publicJwk()));
        OidcError brainpool = assertThrows(OidcError.class,
                () -> ClientKey.fromPem(pem("PRIVATE KEY", ecPkcs8(TeleTrusTObjectIdentifiers.brainpoolP256r1))));
        assertTrue(brainpool.getMessage().contains("brainpool"), brainpool.getMessage());
        OidcError legacy = assertThrows(OidcError.class, () -> JwsCrypto.loadPrivateKey(pem("PRIVATE KEY", ecPkcs8(SECObjectIdentifiers.secp256k1)), "ES256"));
        assertTrue(legacy.getMessage().contains("does not match ES256"), legacy.getMessage());
    }

    @Test
    void refusesShortRsaAndKeyAgreementKeys() throws Exception {
        byte[] weak = weakRsaPkcs8();
        OidcError small = assertThrows(OidcError.class, () -> ClientKey.fromPem(pem("PRIVATE KEY", weak)));
        assertTrue(small.getMessage().contains("1024 bits; at least 2048"), small.getMessage());
        for (String curve : List.of("X25519", "X448")) {
            byte[] der = KeyPairGenerator.getInstance(curve).generateKeyPair().getPrivate().getEncoded();
            OidcError agreement = assertThrows(OidcError.class, () -> ClientKey.fromPem(pem("PRIVATE KEY", der)));
            assertTrue(agreement.getMessage().contains("key-agreement key"), agreement.getMessage());
            Map<String, Object> jwk = new LinkedHashMap<>();
            jwk.put("kty", "OKP");
            jwk.put("crv", curve);
            jwk.put("d", Codec.b64UrlEncode(new byte["X25519".equals(curve) ? 32 : 56]));
            assertThrows(OidcError.class, () -> ClientKey.fromJwk(jwk));
        }
    }

    @Test
    void theRequestedAlgorithmMustFitTheKeyAndTheProvider() {
        ClientKey rsa = ClientKey.generate("RS256");
        assertEquals("RS256", rsa.choose(null, null, "privateKeyAlg"));
        assertEquals("PS256", rsa.choose(null, List.of("PS256", "ES256"), "privateKeyAlg"));
        assertEquals("PS512", rsa.choose("PS512", List.of("PS512"), "privateKeyAlg"));
        assertThrows(OidcError.class, () -> rsa.choose("ES256", null, "privateKeyAlg"));
        assertThrows(OidcError.class, () -> rsa.choose("PS384", List.of("RS256"), "privateKeyAlg"));
        OidcError rfc9864 = assertThrows(OidcError.class, () -> ClientKey.generate("EdDSA").choose("Ed25519", null, "dpopAlg"));
        assertTrue(rfc9864.getMessage().contains("RFC 9864"), rfc9864.getMessage());
        // Every RSA algorithm is reachable through the option, and verifies.
        for (String alg : rsa.algorithms()) assertTrue(verifies(assertion(rsa, alg), rsa.publicJwk()), alg);
    }

    @Test
    void dpopRefusesEd448UntilIyaSts2708() {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed448");
        jwk.put("d", Codec.b64UrlEncode(new SecureRandom().generateSeed(57)));
        ClientKey ed448 = ClientKey.fromJwk(jwk);
        OidcError err = assertThrows(OidcError.class, () -> Dpop.of(ed448, "EdDSA"));
        assertTrue(err.getMessage().contains("rcbj/iya-sts#2708"), err.getMessage());
        // A client assertion takes Ed448.
        assertTrue(verifies(assertion(ed448, "EdDSA"), ed448.publicJwk()));
    }

    /** A 1024-bit RSA key, made only to show that it is refused. */
    static byte[] weakRsaPkcs8() throws Exception {
        org.bouncycastle.crypto.generators.RSAKeyPairGenerator generator = new org.bouncycastle.crypto.generators.RSAKeyPairGenerator();
        generator.init(new org.bouncycastle.crypto.params.RSAKeyGenerationParameters(java.math.BigInteger.valueOf(65537), new SecureRandom(), 1024, 80));
        return org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(generator.generateKeyPair().getPrivate()).getEncoded();
    }

    private static byte[] ecPkcs8(org.bouncycastle.asn1.ASN1ObjectIdentifier oid) throws Exception {
        X9ECParameters curve = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid);
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(new ECNamedDomainParameters(oid, curve), new SecureRandom()));
        PrivateKeyInfo info = org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(generator.generateKeyPair().getPrivate());
        return info.getEncoded();
    }

    static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    /** ES256K is accepted in product mode only where the realm lists it (OUTBOUND_SPEC.md section 2). */
    private static Map<String, Object> byMode(String alg, Map<String, Object> artifact) {
        if (!"ES256K".equals(alg)) return artifact;
        artifact.remove("expect");
        artifact.put("expect_by_mode", Map.of("development", "accepted", "product", "refused"));
        return artifact;
    }

    private static Map<String, Object> dpopArtifact(String proof) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", "dpop");
        out.put("htm", "POST");
        out.put("htu", TOKEN);
        out.put("proof", proof);
        out.put("expect", "accepted");
        return out;
    }

    private static Map<String, Object> assertionArtifact(String assertion, Map<String, Object> jwk) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", "client_assertion");
        out.put("method", "private_key_jwt");
        out.put("client_id", CLIENT);
        out.put("client_jwks", Map.of("keys", List.of(jwk)));
        out.put("audiences", List.of(ISSUER, TOKEN));
        out.put("assertion", assertion);
        out.put("expect", "accepted");
        return out;
    }

    static void write(Path dir, String name, Map<String, Object> artifact) throws Exception {
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(name + ".json"), Jsons.write(artifact));
    }
}
