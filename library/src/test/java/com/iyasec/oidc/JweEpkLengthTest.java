// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * An ECDH-ES {@code epk} on a P-curve carries x and y at the curve's full length
 * (RFC 7518 section 6.2.1.2): the same point with a leading zero octet left off is refused.
 */
class JweEpkLengthTest {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final X9ECParameters P256 = CustomNamedCurves.getByName("secp256r1");

    private static byte[] fixed(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

    /** A direct ECDH-ES / A256GCM JWE whose epk x is written with {@code xLength} octets. */
    private static String jwe(Map<String, Object> recipient, BigInteger d, ECPoint q, int xLength) throws Exception {
        ECPoint pub = P256.getCurve().validatePoint(
                new BigInteger(1, Codec.b64UrlDecode(String.valueOf(recipient.get("x")), "x")),
                new BigInteger(1, Codec.b64UrlDecode(String.valueOf(recipient.get("y")), "y")));
        byte[] z = fixed(pub.multiply(d).normalize().getAffineXCoord().toBigInteger());
        byte[] enc = "A256GCM".getBytes(StandardCharsets.US_ASCII);
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update(new byte[] {0, 0, 0, 1});
        sha.update(z);
        sha.update(ByteBuffer.allocate(4).putInt(enc.length).array());
        sha.update(enc);
        sha.update(new byte[8]);
        sha.update(ByteBuffer.allocate(4).putInt(256).array());
        byte[] cek = sha.digest();
        byte[] x = fixed(q.getAffineXCoord().toBigInteger());
        Map<String, Object> epk = new LinkedHashMap<>();
        epk.put("kty", "EC");
        epk.put("crv", "P-256");
        epk.put("x", Codec.b64UrlEncode(Arrays.copyOfRange(x, 32 - xLength, 32)));
        epk.put("y", Codec.b64UrlEncode(fixed(q.getAffineYCoord().toBigInteger())));
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ECDH-ES");
        header.put("enc", "A256GCM");
        header.put("epk", epk);
        String protectedHeader = Codec.b64UrlEncode(Jsons.write(header).getBytes(StandardCharsets.UTF_8));
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
        gcm.updateAAD(protectedHeader.getBytes(StandardCharsets.US_ASCII));
        byte[] sealed = gcm.doFinal("hello".getBytes(StandardCharsets.UTF_8));
        return protectedHeader + ".." + Codec.b64UrlEncode(iv) + "." + Codec.b64UrlEncode(Arrays.copyOf(sealed, sealed.length - 16))
                + "." + Codec.b64UrlEncode(Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length));
    }

    @Test
    void aShortEpkCoordinateIsRefused() throws Exception {
        Map<String, Object> recipient = Jwe.generateKey("ECDH-ES");
        BigInteger d;
        ECPoint q;
        // An ephemeral key whose x has a leading zero octet (about one in 256).
        do {
            d = new BigInteger(256, RANDOM).mod(P256.getN());
            q = P256.getG().multiply(d).normalize();
        } while (d.signum() == 0 || fixed(q.getAffineXCoord().toBigInteger())[0] != 0);
        assertEquals("hello", new String(Jwe.decrypt(jwe(recipient, d, q, 32), List.of(recipient), false), StandardCharsets.UTF_8));
        String shortX = jwe(recipient, d, q, 31);
        OidcError err = assertThrows(OidcError.class, () -> Jwe.decrypt(shortX, List.of(recipient), false));
        assertEquals(Jwe.FAILED, err.getMessage());
    }
}
