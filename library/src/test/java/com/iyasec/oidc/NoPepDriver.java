// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * An application without com.iyasec:iya-pep, compiled against the library
 * as it would be. {@link NoPepClasspathTest} loads it in {@link WithoutPep}
 * and calls {@link #run}. It must name no class of the package.
 */
public final class NoPepDriver {
    private NoPepDriver() {}

    public static List<String> run() {
        List<String> out = new ArrayList<>();
        out.add("available " + PepSupport.available());
        RelyingParty plain = RelyingParty.create(NoPepClasspathTest.config(null));
        out.add("pep " + (plain.pep() == null ? "null" : "present"));
        String url = plain.authorize().url;
        out.add("authorize " + url.substring(0, url.indexOf('?')));
        plain.removeSession("s1");
        Map<String, Object> section = new LinkedHashMap<>();
        section.put("name", "pep-demo");
        section.put("assertionKey", "/nonexistent.pem");
        try {
            RelyingParty.create(NoPepClasspathTest.config(section));
            out.add("created");
        } catch (OidcError err) {
            out.add("refused " + err.code + ": " + err.getMessage());
        }
        return out;
    }
}
