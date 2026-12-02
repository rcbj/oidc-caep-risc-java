// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

/**
 * Whether the embedded PEP's package, {@code com.iyasec:iya-pep}, is on the
 * classpath. It is an optional dependency of this library, as the Rust
 * library's {@code pep} feature: a build without it works, and a {@code pep}
 * section is then refused. This class names no class of that package, so it
 * loads and runs without it.
 */
public final class PepSupport {
    /** The class whose presence means the package is installed. */
    static final String MARKER = "com.iyasec.pep.Pep";

    private PepSupport() {}

    /**
     * True when {@code com.iyasec:iya-pep} can be loaded.
     *
     * @return whether the embedded PEP is available
     */
    public static boolean available() {
        try {
            Class.forName(MARKER, false, PepSupport.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError err) {
            return false;
        }
    }

    /**
     * Refuses a {@code pep} section when the package is not installed.
     *
     * @throws OidcError {@code config}, naming how to enable it
     */
    static void require() {
        if (!available()) {
            throw new OidcError("config", "pep is configured, and this build has no embedded PEP: add the optional "
                    + "dependency com.iyasec:iya-pep to the application (docs/remote-pep.md)");
        }
    }
}
