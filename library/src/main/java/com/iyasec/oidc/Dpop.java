// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * DPoP (RFC 9449): one key pair and the proofs it signs.
 *
 * <p>The key is generated when the relying party is created (ES256 on P-256 unless
 * {@code dpopAlg} names another algorithm) and is held in memory only, unless the
 * configuration names a private key ({@code dpopKey}: PKCS#8 or SEC 1 PEM, or a
 * private JWK). Every algorithm {@link ClientKey} signs is offered: RS/PS/ES
 * 256-512, ES256K, EdDSA on Ed25519, ML-DSA-44/65/87, SLH-DSA-SHA2-128s,
 * SLH-DSA-SHAKE-128s and the seven composites. EdDSA on Ed448 is refused until
 * iya-sts accepts it (rcbj/iya-sts#2708). The latest {@code DPoP-Nonce} each
 * server gave is remembered per origin and sent on the next proof to that origin.
 */
public final class Dpop {
    /** The default proof algorithm: a generated key is P-256 and signs ES256. */
    public static final String ALG = "ES256";

    private final ClientKey key;
    private final String alg;
    private final Map<String, Object> jwk;
    private final String thumbprint;
    private final Map<String, String> nonces = new ConcurrentHashMap<>();

    private Dpop(ClientKey key, String alg) {
        if ("EdDSA".equals(alg) && "Ed448".equals(key.curve())) {
            throw new OidcError("config", "a DPoP proof with an Ed448 key is refused by iya-sts until rcbj/iya-sts#2708 is fixed; use Ed25519 or another algorithm");
        }
        if (!key.algorithms().contains(alg)) throw new OidcError("config", "the DPoP alg " + alg + " does not fit " + key.describe());
        this.key = key;
        this.alg = alg;
        this.jwk = key.publicJwk();
        this.thumbprint = key.thumbprint();
    }

    /**
     * A new P-256 key pair, held in memory only.
     *
     * @return a DPoP signer with a fresh P-256 key (ES256)
     */
    public static Dpop generate() {
        return generate(ALG);
    }

    /**
     * A new key pair for an algorithm, held in memory only.
     *
     * @param alg any algorithm {@link ClientKey#ALGORITHMS} lists
     * @return a DPoP signer with a fresh key
     */
    public static Dpop generate(String alg) {
        return new Dpop(ClientKey.generate(alg), alg);
    }

    /**
     * A signer for a private key in PEM: PKCS#8 ({@code BEGIN PRIVATE KEY}) of any
     * supported type, or SEC 1 ({@code BEGIN EC PRIVATE KEY}). The key's default
     * algorithm is used.
     *
     * @param pem the private key
     * @return a DPoP signer with that key
     */
    public static Dpop fromPem(String pem) {
        if (pem == null || !pem.contains("-----BEGIN")) throw new OidcError("config", "dpopKey is not a PEM private key");
        ClientKey key = ClientKey.fromPem(pem);
        return new Dpop(key, key.algorithms().get(0));
    }

    /**
     * A signer for a key and an algorithm chosen from it.
     *
     * @param key the key
     * @param alg one of the key's algorithms
     * @return a DPoP signer
     */
    public static Dpop of(ClientKey key, String alg) {
        return new Dpop(key, alg);
    }

    /**
     * The algorithm every proof is signed with.
     *
     * @return the JWS alg
     */
    public String alg() {
        return alg;
    }

    /**
     * The key the proofs are signed with.
     *
     * @return the key
     */
    public ClientKey key() {
        return key;
    }

    /**
     * The JWK SHA-256 thumbprint (RFC 7638) of the public key: the value of
     * {@code dpop_jkt}.
     *
     * @return the base64url thumbprint
     */
    public String thumbprint() {
        return thumbprint;
    }

    /**
     * The public key as a JWK, as it goes in each proof's header.
     *
     * @return the public JWK
     */
    public Map<String, Object> jwk() {
        return jwk;
    }

    /**
     * A proof for one request. The nonce last remembered for the URL's origin
     * is included.
     *
     * @param method the HTTP method
     * @param url the request URL; its query and fragment are left out of {@code htu}
     * @param accessToken the access token the request presents, or null on a
     *        request to the authorization server; when given, the proof carries
     *        {@code ath}
     * @return the compact JWS for the {@code DPoP} header
     */
    public String proof(String method, String url, String accessToken) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("alg", alg);
        header.put("jwk", jwk);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("jti", UUID.randomUUID().toString());
        payload.put("htm", method.toUpperCase(Locale.ROOT));
        payload.put("htu", htu(url));
        payload.put("iat", System.currentTimeMillis() / 1000);
        String nonce = nonce(url);
        if (nonce != null) payload.put("nonce", nonce);
        if (accessToken != null && !accessToken.isEmpty()) {
            payload.put("ath", Codec.b64UrlEncode(Codec.sha256(accessToken.getBytes(StandardCharsets.US_ASCII))));
        }
        return key.signCompact(header, payload, alg);
    }

    /**
     * Remember the latest nonce a server gave.
     *
     * @param url any URL on that server
     * @param nonce the {@code DPoP-Nonce} value; null or empty is ignored
     */
    public void rememberNonce(String url, String nonce) {
        if (nonce == null || nonce.isEmpty()) return;
        String origin = origin(url);
        if (origin != null) nonces.put(origin, nonce);
    }

    /**
     * The nonce remembered for a server.
     *
     * @param url any URL on that server
     * @return the nonce, or null
     */
    public String nonce(String url) {
        String origin = origin(url);
        return origin == null ? null : nonces.get(origin);
    }

    /**
     * The {@code htu} of a URL: scheme, authority and path, with no query or
     * fragment.
     *
     * @param url the request URL
     * @return the htu value
     */
    public static String htu(String url) {
        URI uri = URI.create(url);
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        return uri.getScheme().toLowerCase(Locale.ROOT) + "://" + uri.getRawAuthority().toLowerCase(Locale.ROOT) + path;
    }

    static String origin(String url) {
        try {
            URI uri = URI.create(url);
            if (uri.getScheme() == null || uri.getRawAuthority() == null) return null;
            return uri.getScheme().toLowerCase(Locale.ROOT) + "://" + uri.getRawAuthority().toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException err) {
            Caught.warn(err);
            return null;
        }
    }
}
