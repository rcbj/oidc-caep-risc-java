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
        SessionTokens stored = new SessionTokens("someone", "at", "Bearer", null, null, 0, "openid");
        if (!RelyingParty.UnreadableSessions.reserve(RelyingParty.UnreadableSessions.sizeOf(stored))) {
            throw new IllegalStateException("the reserve for kept bytes is full");
        }
        captured.keepUnresolved(slot, stored);
        return captured;
    }

    /** How many removed sessions a capture keeps bytes for. */
    public static int unresolvedCount(RelyingParty.UnreadableSessions captured) {
        return captured.unresolvedSnapshot().size();
    }
}
