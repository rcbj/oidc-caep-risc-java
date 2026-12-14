// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Client authentication on a token or pushed-authorization request. */
public final class ClientAuth {
    private ClientAuth() {}

    /**
     * Applies the configured client authentication. A JDK private key is read as
     * {@link ClientKey}; the algorithm is {@code privateKeyAlg}, or the key's default.
     *
     * @param config the configuration
     * @param key the {@code private_key_jwt} key, or null for the secret methods
     * @param body the form fields, to which the credentials are added
     * @param headers the request headers, to which Basic credentials are added
     * @param audience the assertion's {@code aud}
     */
    public static void apply(Map<String, Object> config, PrivateKey key, Map<String, Object> body, Map<String, String> headers, String audience) {
        ClientKey clientKey = key == null ? null : ClientKey.fromPrivateKey(key);
        String alg = clientKey == null ? null : clientKey.choose(string(config.get("privateKeyAlg")), null, "privateKeyAlg");
        apply(config, clientKey, alg, body, headers, audience);
    }

    /**
     * Applies the configured client authentication; {@code private_key_jwt} signs the
     * assertion with {@code key} and {@code alg}.
     *
     * @param config the configuration
     * @param key the {@code private_key_jwt} key, or null for the secret methods
     * @param alg the assertion's algorithm, one of the key's
     * @param body the form fields, to which the credentials are added
     * @param headers the request headers, to which Basic credentials are added
     * @param audience the assertion's {@code aud}
     */
    public static void apply(Map<String, Object> config, ClientKey key, String alg, Map<String, Object> body, Map<String, String> headers, String audience) {
        String method = String.valueOf(config.get("tokenEndpointAuthMethod"));
        String clientId = String.valueOf(config.get("clientId"));
        if ("client_secret_basic".equals(method)) {
            String secret = config.get("clientSecret") == null ? "" : String.valueOf(config.get("clientSecret"));
            String raw = Codec.formEncode(clientId) + ":" + Codec.formEncode(secret);
            headers.put("authorization", "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8)));
            return;
        }
        if ("client_secret_post".equals(method)) {
            body.put("client_id", clientId);
            body.put("client_secret", config.get("clientSecret") == null ? "" : String.valueOf(config.get("clientSecret")));
            return;
        }
        if (key == null) throw new OidcError("config", "private_key_jwt has no signing key");
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        if (config.get("privateKeyKid") instanceof String kid && !kid.isEmpty()) header.put("kid", kid);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", clientId);
        payload.put("sub", clientId);
        payload.put("aud", audience);
        payload.put("jti", UUID.randomUUID().toString());
        payload.put("iat", now);
        payload.put("exp", now + 60);
        body.put("client_id", clientId);
        body.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        body.put("client_assertion", key.signCompact(header, payload, alg));
    }

    private static String string(Object value) {
        return value instanceof String text && !text.isEmpty() ? text : null;
    }
}
