// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

import java.util.Map;

/**
 * A private signing key as the providers need it: the private JWK for
 * {@link NimbusJoseProvider}, the Bouncy Castle key for {@link IyaJoseProvider}.
 * {@code com.iyasec.oidc.ClientKey} reads and checks the key; this is its view.
 */
public interface SigningKey {
    /** @return the private JWK */
    Map<String, Object> privateJwk();

    /** @return the key, or a composite's ML-DSA half */
    AsymmetricKeyParameter key();

    /** @return a composite's traditional half, or null */
    AsymmetricKeyParameter traditional();

    /** @return whether a composite uses the -03 ECDSA layout (x||y, r||s) instead of -07 */
    boolean draft03();
}
