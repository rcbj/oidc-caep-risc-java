// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

/** How a secret appears in a {@code toString()}: whether it is there, never what it is. */
final class Redact {
    private Redact() {}

    static String of(String secret) {
        return secret == null ? "null" : "<redacted>";
    }
}
