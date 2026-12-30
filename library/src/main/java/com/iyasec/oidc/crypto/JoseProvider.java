// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

import com.nimbusds.jose.JWSVerifier;

import java.util.Map;

/**
 * The cryptography under the library's JOSE policy: verify, sign and decrypt. Both
 * implementations work through Nimbus JOSE+JWT's own types, so Nimbus parses the
 * compact serialization (headers, {@code crit}, the signing input, the JWE parts) for
 * every algorithm; {@link IyaJoseProvider} plugs in as a Nimbus {@link JWSVerifier} and
 * {@code JWEDecrypter}. The policy (which algorithm, which key, the RSA and HMAC
 * minimums, the refusals, the error messages) is the caller's and is checked before
 * either provider runs. {@link AlgorithmTable} is the only place one is chosen.
 */
public interface JoseProvider {
    /** @return which provider this is */
    Provider kind();

    /**
     * @param jwk a public JWK the caller has already checked fits {@code alg}
     * @param alg the JWS algorithm
     * @return a Nimbus verifier for that key and algorithm
     * @throws Exception when the key cannot be read
     */
    JWSVerifier verifier(Map<String, ?> jwk, String alg) throws Exception;

    /**
     * @param key the private key
     * @param alg the JWS algorithm, one the key signs
     * @param signingInput the JWS signing input
     * @return the JWS signature octets (ECDSA as r||s)
     * @throws Exception when it cannot sign
     */
    byte[] sign(SigningKey key, String alg, byte[] signingInput) throws Exception;

    /**
     * @param token a compact JWE whose header the caller has already checked
     * @param key a private JWK that fits the header's {@code alg}
     * @param header the header, as the caller parsed it
     * @return the plaintext
     * @throws Exception on any failure (the caller turns it into its one uniform error)
     */
    byte[] decrypt(String token, Map<String, Object> key, Map<String, Object> header) throws Exception;
}
