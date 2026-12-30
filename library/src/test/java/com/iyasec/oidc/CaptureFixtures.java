// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

/** Captures in states other packages' tests need, built through the package's own methods. */
public final class CaptureFixtures {
    private CaptureFixtures() {}

    /** A complete capture holding one removed session whose owner is not known yet. */
    public static RelyingParty.UnreadableSessions withUnresolvedOwner(String slot) {
        RelyingParty.UnreadableSessions captured = new RelyingParty.UnreadableSessions();
        captured.noteListing(true);
        captured.put(slot, "g:fixture");
        captured.adopt(slot, new SessionTokens("someone", "at", "Bearer", null, null, 0, "openid"));
        return captured;
    }
}
