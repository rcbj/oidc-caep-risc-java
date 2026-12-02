// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.demo;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.oidc.RelyingParty;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The signed-in home's three tabs. The HTML builders take no live relying party. */
class HomeTabsTest {
    @Test
    void signedInHomeHasIdentityEventsAndPolicyTabs() {
        RelyingParty.Login login = new RelyingParty.Login();
        login.subject = "sub-1";
        login.issuer = "https://idp.example";
        login.email = "ada@example";
        login.name = "Ada Lovelace";
        login.tokenType = "Bearer";
        login.claims = Map.of("username", "ada");

        String home = Demo.signedInHtml(login, "ok", "identity", null);
        assertTabs(home, "identity");
        assertTrue(home.contains("<h1>Signed in as ada</h1>"), home);
        assertFalse(home.contains("Signed in as sub-"), home);
        assertTrue(home.contains(">Subject</th>") && home.contains("sub-1"), home);
        assertTrue(home.contains("href=\"/attribute-protected\"") && home.contains("href=\"/orders/42\""), home);
        assertTrue(home.contains("action=\"/logout\""), home);
        assertTrue(home.contains("data-tab=\"identity\""), home);
        assertTrue(home.contains("id=\"signal-count\"></span>"), home);

        List<Map<String, String>> recorded = List.of(
                Map.of("type", "https://schemas.openid.net/secevent/caep/event-type/session-revoked", "jti", "j-1"),
                Map.of("type", "https://schemas.openid.net/secevent/ssf/event-type/verification", "jti", "j-2"));
        String events = Demo.eventsPanel(recorded, "listening", "sent");
        assertTrue(events.contains("action=\"/signals/verify\""), events);
        assertTrue(events.contains(">Request verification event</button>"), events);
        assertTrue(events.contains("class=\"log-item\""), events);
        assertTrue(events.indexOf("j-2") < events.indexOf("j-1"), events);
        assertTrue(events.contains("A verification event was requested; it appears below when the transmitter sends it."), events);
        assertFalse(events.contains("verification event requested"), events);
        String eventsPage = Demo.signedInHtml(login, "ok", "events", "sent");
        assertTabs(eventsPage, "events");
        assertTrue(eventsPage.contains("data-tab=\"events\""), eventsPage);
        assertTrue(eventsPage.contains(">Request verification event</button>"), eventsPage);

        String none = Demo.policyPanel(null);
        assertTrue(none.contains("<h2>Policy enforcement</h2>"), none);
        assertTrue(none.contains("No policy enforcement point is configured."), none);
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("name", "demo");
        status.put("mode", "CENTRAL");
        status.put("decisions", 4);
        status.put("allowed", 3);
        status.put("refused", 1);
        String panel = Demo.policyPanel(status);
        assertTrue(panel.startsWith("<h2>Policy enforcement</h2><details class=\"card pane\" id=\"pep-decisions\" open>"), panel);
        assertTrue(panel.contains("id=\"pep-decisions\""), panel);
        assertTrue(panel.contains("id=\"pep-cached-policy\""), panel);
        assertTrue(panel.contains("id=\"pep-the-pep\""), panel);
        assertTrue(panel.contains("id=\"pep-control-plane\""), panel);
        assertTrue(panel.contains("<th>Decisions</th><td>4</td>"), panel);
        assertTrue(panel.contains("<th>Allowed</th><td>3</td>"), panel);
        assertTrue(panel.contains("<th>Denied</th><td>1</td>"), panel);
        assertTrue(panel.contains("<th>Policies held</th><td>— (central mode: iya-sts decides)</td>"), panel);
        assertFalse(panel.contains("No policy enforcement point is configured."), panel);
        String unread = Demo.policyPanel(Map.of("error", "status could not be read"));
        assertTrue(unread.contains("id=\"pep-problems\""), unread);
        assertTrue(unread.contains("<p class=\"problem\">status could not be read</p>"), unread);
        assertTrue(unread.contains("id=\"pep-decisions\""), unread);
        assertFalse(unread.contains("No policy enforcement point is configured."), unread);
    }

    private static void assertTabs(String page, String active) {
        assertTrue(page.contains("<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"), page);
        assertTrue(page.contains(">Identity</a>"), page);
        assertTrue(page.contains("CAEP &amp; RISC events"), page);
        assertTrue(page.contains(">Policy enforcement</a>"), page);
        assertTrue(page.contains("href=\"/?tab=identity\""), page);
        assertTrue(page.contains("href=\"/?tab=events\""), page);
        assertTrue(page.contains("href=\"/?tab=pep\""), page);
        assertTrue(page.contains("href=\"/?tab=" + active + "\" aria-selected=\"true\""), page);
    }
}
