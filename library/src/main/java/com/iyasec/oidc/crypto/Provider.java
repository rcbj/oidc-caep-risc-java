// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.crypto;

/** Who implements an algorithm: a released standard library, or this library's own code. */
public enum Provider {
    /** Nimbus JOSE+JWT ({@link NimbusJoseProvider}). */
    STANDARD,
    /**
     * This library's own implementation ({@link IyaJoseProvider}), for an algorithm no
     * released JOSE library supports yet: post-quantum, composite, and the draft JWE
     * key management algorithms.
     */
    IYA
}
