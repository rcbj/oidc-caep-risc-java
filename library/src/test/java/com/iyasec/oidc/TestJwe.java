// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A test-only JWE encryptor, standing in for the provider: RSA-OAEP-256 or ML-KEM-768
 * (direct) with A256GCM, nested ({@code cty: "JWT"}). The library itself encrypts nothing.
 */
final class TestJwe {
    private static final SecureRandom RANDOM = new SecureRandom();

    private TestJwe() {}

    static String encrypt(Map<String, Object> recipient, String plaintext) throws Exception {
        String alg = "AKP".equals(recipient.get("kty")) ? "ML-KEM-768" : "RSA-OAEP-256";
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("enc", "A256GCM");
        header.put("typ", "JWT");
        header.put("cty", "JWT");
        if (recipient.get("kid") != null) header.put("kid", recipient.get("kid"));
        byte[] cek;
        byte[] encryptedKey;
        if ("ML-KEM-768".equals(alg)) {
            MLKEMPublicKeyParameters pub = new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, Codec.b64UrlDecode(String.valueOf(recipient.get("pub")), "pub"));
            SecretWithEncapsulation kem = new MLKEMGenerator(RANDOM).generateEncapsulated(pub);
            header.put("ek", Codec.b64UrlEncode(kem.getEncapsulation()));
            cek = Jwe.mlKemKdf(kem.getSecret(), "A256GCM", 32);
            encryptedKey = new byte[0];
        } else {
            cek = new byte[32];
            RANDOM.nextBytes(cek);
            Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPPadding");
            oaep.init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                    new BigInteger(1, Codec.b64UrlDecode(String.valueOf(recipient.get("n")), "n")),
                    new BigInteger(1, Codec.b64UrlDecode(String.valueOf(recipient.get("e")), "e")))),
                    new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
            encryptedKey = oaep.doFinal(cek);
        }
        String protectedHeader = Codec.b64UrlEncode(Jsons.write(header).getBytes(StandardCharsets.UTF_8));
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
        gcm.updateAAD(protectedHeader.getBytes(StandardCharsets.US_ASCII));
        byte[] sealed = gcm.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        byte[] ciphertext = Arrays.copyOf(sealed, sealed.length - 16);
        byte[] tag = Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length);
        return protectedHeader + "." + Codec.b64UrlEncode(encryptedKey) + "." + Codec.b64UrlEncode(iv)
                + "." + Codec.b64UrlEncode(ciphertext) + "." + Codec.b64UrlEncode(tag);
    }
}
