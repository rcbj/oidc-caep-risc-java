// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * com.iyasec:iya-pep is optional. This loads the library's compiled classes
 * and its other dependencies in a class loader without that package, as an
 * application that never added it would, and checks that the library still
 * loads and works, and that a pep section is refused with a message naming
 * how to enable it (the Rust library's build without its pep feature).
 */
class NoPepClasspathTest {
    /** Classes used only once a PEP exists; they name the package's types. */
    private static final Set<String> PEP_ONLY = Set.of("com.iyasec.oidc.PepWiring");

    @Test
    void theLibraryWorksWithoutThePackageAndRefusesAPepSection() throws Exception {
        ClassLoader loader = new WithoutPep("com.iyasec.oidc.");
        assertThrows(ClassNotFoundException.class, () -> Class.forName(PepSupport.MARKER, false, loader));
        // Every class links (and so is verified) without the package.
        List<String> names = WithoutPep.libraryClasses(RelyingParty.class, PEP_ONLY);
        assertTrue(names.size() > 10, "found the library's classes: " + names);
        for (String name : names) {
            Class<?> loaded = Class.forName(name, true, loader);
            assertEquals(loader, loaded.getClassLoader(), name);
        }
        // Application code compiled against the library, run in that loader.
        Object said = Class.forName("com.iyasec.oidc.NoPepDriver", true, loader).getMethod("run").invoke(null);
        assertEquals(List.of(
                "available false",
                "pep null",
                "authorize https://idp.example/oauth2/authorize",
                "refused config: pep is configured, and this build has no embedded PEP: add the optional dependency "
                        + "com.iyasec:iya-pep to the application (docs/remote-pep.md)"), said);
        assertTrue(PepSupport.available(), "this test's own class path has the package");
    }

    static Map<String, Object> config(Object pep) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", "https://idp.example");
        metadata.put("authorization_endpoint", "https://idp.example/oauth2/authorize");
        metadata.put("token_endpoint", "https://idp.example/oauth2/token");
        metadata.put("jwks_uri", "https://idp.example/jwks");
        metadata.put("id_token_signing_alg_values_supported", List.of("RS256"));
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("issuer", "https://idp.example");
        doc.put("metadata", metadata);
        doc.put("clientId", "app");
        doc.put("clientSecret", "secret");
        doc.put("tokenEndpointAuthMethod", "client_secret_basic");
        doc.put("redirectUri", "https://app.example/callback");
        doc.put("dpop", "never");
        if (pep != null) doc.put("pep", pep);
        return doc;
    }
}
