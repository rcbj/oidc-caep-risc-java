// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.demo;

import com.iyasec.oidc.Caught;
import com.iyasec.oidc.Config;
import com.iyasec.oidc.Jsons;
import com.iyasec.oidc.OidcError;
import com.iyasec.oidc.RelyingParty;
import com.iyasec.oidc.ssf.MemorySessionIndex;
import com.iyasec.oidc.ssf.SignalsReceiver;
import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

/** Demo. GET /healthz, GET /live-status, GET /, GET /login, GET /callback, POST /logout, POST /signals/verify, and the PEP's /attribute-protected and /orders/&lt;id&gt;. */
public final class Demo {
    private static final Path ROOT = Path.of("").toAbsolutePath();
    private static final byte[] SECRET = secret();
    private static final Map<String, Session> SESSIONS = new ConcurrentHashMap<>();
    private static final List<Map<String, String>> LIVE_EVENTS = new CopyOnWriteArrayList<>();
    private static final SecureRandom RANDOM = new SecureRandom();
    /** How long a sign-in started at /login may take to come back to /callback. */
    private static final long TXN_LIFETIME_MS = 600_000;
    /** The state of every transaction that reached /callback, until it expires. */
    private static final Map<String, Long> USED_STATES = new ConcurrentHashMap<>();
    private static final int MAX_PENDING_STATES = 100_000;
    private static volatile RelyingParty rp;
    private static volatile String receiverState = "";
    private static volatile SignalsReceiver receiver;
    private static volatile boolean secureCookies = true;
    private static volatile String configPath = ROOT.resolve("demo/oidc.json").toString();
    private static volatile String publicUrl;

    private Demo() {}

    public static void main(String[] args) throws Exception {
        for (int i = 0; i < args.length; i++) {
            if ("--config".equals(args[i]) && i + 1 < args.length) configPath = args[++i];
            else if ("--public-url".equals(args[i]) && i + 1 < args.length) publicUrl = args[++i].replaceAll("/+$", "");
        }
        if (System.getenv("OIDC_CONFIG") != null && !System.getenv("OIDC_CONFIG").isEmpty()) configPath = System.getenv("OIDC_CONFIG");
        int port = port();
        try {
            Map<String, Object> raw = loadRaw();
            applyRedirects(raw, port);
            URI redirect = URI.create(String.valueOf(raw.getOrDefault("redirectUri", raw.getOrDefault("redirect_uri", "http://localhost/"))));
            secureCookies = "https".equals(redirect.getScheme()) || "localhost".equals(redirect.getHost()) || "127.0.0.1".equals(redirect.getHost());
        } catch (Exception err) {
            Caught.error(err);
            System.err.println("cannot read configuration: " + err);
        }
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/", Demo::route);
        server.setExecutor(Executors.newCachedThreadPool());
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (receiver != null) receiver.stop();
            if (rp != null && rp.pep() != null) {
                try {
                    rp.pep().stop();
                } catch (Exception err) {
                    Caught.error(err);
                }
            }
            server.stop(0);
        }));
        server.start();
        System.out.println("oidc-caep-risc demo on port " + port);
    }

    private static void route(HttpExchange exchange) throws IOException {
        try {
            exchange.getRequestBody().readAllBytes();
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("/live-status".equals(path) && "GET".equals(method)) {
                liveStatus(exchange);
                return;
            }
            if ("/healthz".equals(path)) {
                send(exchange, 200, "ok".getBytes(StandardCharsets.UTF_8), "text/plain", null);
                return;
            }
            if ("/styles.css".equals(path)) {
                send(exchange, 200, Files.readAllBytes(ROOT.resolve("demo/public/styles.css")), "text/css; charset=utf-8", null);
                return;
            }
            if ("/app.js".equals(path)) {
                send(exchange, 200, Files.readAllBytes(ROOT.resolve("demo/public/app.js")), "text/javascript; charset=utf-8", null);
                return;
            }
            if ("/menu.js".equals(path)) {
                send(exchange, 200, Files.readAllBytes(ROOT.resolve("demo/public/menu.js")), "text/javascript; charset=utf-8", null);
                return;
            }
            if ("/".equals(path) && "GET".equals(method)) {
                home(exchange);
                return;
            }
            if ("/login".equals(path) && "GET".equals(method)) {
                login(exchange);
                return;
            }
            if ("/callback".equals(path) && "GET".equals(method)) {
                callback(exchange);
                return;
            }
            if ("/logout".equals(path) && "POST".equals(method)) {
                logout(exchange);
                return;
            }
            if ("/signals/verify".equals(path) && "POST".equals(method)) {
                verifySignals(exchange);
                return;
            }
            if ("/attribute-protected".equals(path)) {
                attributeProtected(exchange);
                return;
            }
            if (path.startsWith("/orders/")) {
                String id = path.substring("/orders/".length());
                if (!id.isEmpty() && !id.contains("/")) {
                    order(exchange, id);
                    return;
                }
            }
            send(exchange, 404, page("Not found", "<h1>Not found</h1>"), "text/html; charset=utf-8", null);
        } catch (Exception err) {
            Caught.error(err);
            err.printStackTrace();
            try {
                send(exchange, 500, page("Error", "<h1>Something went wrong</h1><p class=\"problem\">" + esc(err) + "</p><p><a href=\"/\">Home</a></p>"), "text/html; charset=utf-8", null);
            } catch (Exception ignored) {
                // The response was already started.
            }
        }
    }

    private static void home(HttpExchange exchange) throws IOException {
        Session session = session(exchange);
        String problem = null;
        RelyingParty party = null;
        try {
            party = rp();
        } catch (Exception err) {
            Caught.error(err);
            problem = "The relying party is not configured yet: " + err + ". Run scripts/configure_iya_sts.py.";
        }
        if (session != null) {
            RelyingParty.Login login = session.login;
            Map<String, String> asked = query(exchange.getRequestURI().getRawQuery());
            // UserInfo is fetched for the identity tab the same way it was on the single page.
            String body = signedInHtml(login, userinfo(party, session), asked.get("tab"), asked.get("verify"));
            send(exchange, 200, pageFor("Signed in", body, login), "text/html; charset=utf-8", null);
            return;
        }
        String issuer = party == null ? "" : " of " + esc(party.metadata().get("issuer"));
        String problemHtml = problem == null ? "" : "<p class=\"problem\">" + esc(problem) + "</p>";
        String body = "<h1>Sign in with OpenID Connect</h1>" + problemHtml
                + "<p>This application is a confidential client" + issuer
                + ". It sends the browser to the authorization endpoint (Authorization Code, PKCE S256) and takes the tokens on the back channel.</p>"
                + "<p class=\"buttons\"><a class=\"button primary\" href=\"/login\">Sign in with OpenID Connect</a></p>";
        send(exchange, 200, page("Sign in", body), "text/html; charset=utf-8", null);
    }

    private static void liveStatus(HttpExchange exchange) throws IOException {
        Session session = session(exchange);
        String subject = null;
        if (session != null) {
            String who = displayName(session.login);
            if (!who.isEmpty()) subject = who;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("signedIn", session != null);
        body.put("subject", subject);
        if (session != null) {
            body.put("tokenType", session.login.tokenType);
            body.put("userinfo", session.userinfo);
        }
        body.put("receiver", receiverState);
        body.put("events", List.copyOf(LIVE_EVENTS));
        if (rp != null && rp.pep() != null) {
            try {
                body.put("pep", Jsons.MAPPER.convertValue(rp.pep().status(), Object.class));
            } catch (IllegalArgumentException err) {
                Caught.warn(err);
            }
        }
        send(exchange, 200, Jsons.write(body).getBytes(StandardCharsets.UTF_8), "application/json", null);
    }

    /** GET is {@code read}; any other method is {@code write}. 401 when signed out. */
    private static void order(HttpExchange exchange, String id) throws IOException {
        String action = "GET".equals(exchange.getRequestMethod()) ? "read" : "write";
        decidePage(exchange, Access.of(action, "order", id), true, id, action);
    }

    /** {@code read} on {@code attribute-protected} {@code attr1}. 401 when signed out. */
    private static void attributeProtected(HttpExchange exchange) throws IOException {
        decidePage(exchange, Access.of("read", "attribute-protected", "attr1"), false, null, "read");
    }

    private static void decidePage(HttpExchange exchange, Access access, boolean order, String id, String action) throws IOException {
        Session session = session(exchange);
        if (session == null) {
            send(exchange, 401, page("Sign in first", "<h1>Sign in first</h1><p><a href=\"/login\">Sign in</a></p>"), "text/html; charset=utf-8", null);
            return;
        }
        RelyingParty party;
        try {
            party = rp();
        } catch (RuntimeException err) {
            Caught.error(err);
            party = null;
        }
        if (party == null || party.pep() == null) {
            send(exchange, 403, pageFor("Not allowed", "<h1>Not allowed</h1><p class=\"problem\">No decision could be asked for.</p>", session.login), "text/html; charset=utf-8", null);
            return;
        }
        Map<String, Object> claims = userinfoClaims(party, session);
        Decision decision = party.decide(session.login, access, claims);
        int status = decision.httpStatus();
        RelyingParty.Login login = session.login;
        if (decision.isPermit()) {
            if (order) {
                send(exchange, status, pageFor("Order " + id, "<h1>Order " + esc(id) + "</h1><p>The PEP permitted <code>" + esc(action) + "</code>.</p>", login), "text/html; charset=utf-8", null);
            } else {
                send(exchange, status, pageFor("Allowed", "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>", login), "text/html; charset=utf-8", null);
            }
            return;
        }
        // A deny and any other PEP failure are both 403. The heading stays
        // "Not allowed"; the sentence says which decision it was.
        String why = decision.why() == null ? "" : decision.why();
        String detail;
        if (decision.kind() == Decision.Kind.DENY) {
            detail = order
                    ? "<h1>Not allowed</h1><p>The PEP denied <code>" + esc(action) + "</code> on order " + esc(id) + ": " + esc(why) + "</p>"
                    : "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + esc(why) + "</p>";
        } else {
            detail = "<h1>Not allowed</h1><p class=\"problem\">The PEP could not decide: " + esc(why) + "</p>";
        }
        send(exchange, status, pageFor("Not allowed", detail, login), "text/html; charset=utf-8", null);
    }

    private static void rememberEvent(Map<String, Object> event) {
        Map<String, String> row = new LinkedHashMap<>();
        Object type = event.get("type");
        Object jti = event.get("jti");
        row.put("type", type == null ? "" : String.valueOf(type));
        row.put("jti", jti == null ? "" : String.valueOf(jti));
        LIVE_EVENTS.add(row);
    }

    private static void login(HttpExchange exchange) throws IOException {
        // Only the two prompts the menu asks for; anything else is the ordinary sign-in.
        String prompt = query(exchange.getRequestURI().getRawQuery()).get("prompt");
        RelyingParty.AuthorizeOptions options = null;
        if ("login".equals(prompt) || "select_account".equals(prompt)) {
            options = new RelyingParty.AuthorizeOptions();
            options.prompt = prompt;
        }
        RelyingParty.Transaction request = rp().authorize(options);
        Map<String, Object> txn = new LinkedHashMap<>();
        txn.put("state", request.state);
        txn.put("exp", System.currentTimeMillis() + TXN_LIFETIME_MS);
        txn.put("nonce", request.nonce);
        txn.put("codeVerifier", request.codeVerifier);
        txn.put("redirectUri", request.redirectUri);
        if (request.acrValues != null) txn.put("acrValues", request.acrValues);
        redirect(exchange, 302, request.url, List.of(cookie("oidc_caep_risc_java_txn", seal(txn), "/callback", 600)));
    }

    private static void callback(HttpExchange exchange) throws IOException {
        RelyingParty party = rp();
        Map<String, String> query = query(exchange.getRequestURI().getRawQuery());
        Map<String, Object> txn = unseal(cookies(exchange).get("oidc_caep_risc_java_txn"));
        String clear = cookie("oidc_caep_risc_java_txn", "", "/callback", 0);
        try {
            if (txn == null) throw new OidcError("validation", "this callback is not a sign-in this browser started");
            if (!(txn.get("exp") instanceof Number exp) || exp.longValue() < System.currentTimeMillis()) {
                throw new OidcError("validation", "this sign-in took too long; start again");
            }
            // One sign-in, one session: a second callback for the same
            // transaction (the provider's page opened twice, a reload) is
            // refused before its code is exchanged, so it makes no session.
            consumeState(String.valueOf(txn.get("state")), exp.longValue());
            RelyingParty.Transaction transaction = new RelyingParty.Transaction();
            transaction.state = String.valueOf(txn.get("state"));
            transaction.nonce = String.valueOf(txn.get("nonce"));
            transaction.codeVerifier = String.valueOf(txn.get("codeVerifier"));
            transaction.redirectUri = String.valueOf(txn.get("redirectUri"));
            if (txn.get("acrValues") instanceof String acr) transaction.acrValues = acr;
            String sid = random();
            // The relying party keeps this sign-in's tokens under the same
            // identifier as the local session (its session cache).
            RelyingParty.Login login = party.complete(query, transaction, sid);
            SESSIONS.put(sid, new Session(sid, login, System.currentTimeMillis() + 8L * 3600 * 1000));
            // The browser keeps one session: the one this sign-in replaces ends.
            String replaced = cookies(exchange).get("oidc_caep_risc_java_sid");
            if (replaced != null && !replaced.equals(sid)) endSession(replaced);
            if (receiver != null) receiver.track(MemorySessionIndex.trackedFromLogin(sid, login, null));
            redirect(exchange, 303, "/", List.of(clear, cookie("oidc_caep_risc_java_sid", sid, "/", 8 * 3600)));
        } catch (Exception err) {
            Caught.error(err);
            String what = err instanceof OidcError oidc ? oidc.code + ": " + oidc.getMessage() : String.valueOf(err);
            send(exchange, 400, page("Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">" + esc(what) + "</p><p><a href=\"/\">Start again</a></p>"),
                    "text/html; charset=utf-8", List.of(clear));
        }
    }

    /** POST /signals/verify. Asks the receiver for a verification event, then returns to the events tab. */
    private static void verifySignals(HttpExchange exchange) throws IOException {
        if (session(exchange) == null) {
            redirect(exchange, 303, "/", null);
            return;
        }
        String outcome = "failed";
        SignalsReceiver current = receiver;
        if (current != null) {
            try {
                current.verify(random());
                outcome = "sent";
            } catch (RuntimeException err) {
                Caught.error(err);
                System.err.println("ssf: verification request refused: " + err.getMessage());
            }
        }
        redirect(exchange, 303, "/?tab=events&verify=" + outcome, null);
    }

    private static void logout(HttpExchange exchange) throws IOException {
        Session session = session(exchange);
        if (session != null) endSession(session.id);
        redirect(exchange, 303, "/", List.of(cookie("oidc_caep_risc_java_sid", "", "/", 0)));
    }

    /** Ends a local session: its entry, its cached tokens, and the receiver's tracking of it. */
    private static void endSession(String sid) {
        if (SESSIONS.remove(sid) == null) return;
        RelyingParty party = rp;
        if (party != null) party.removeSession(sid);
        SignalsReceiver signals = receiver;
        if (signals != null) signals.untrack(sid);
    }

    /**
     * Records a transaction's state as used, once. Entries are kept until the
     * transaction expires; past {@link #MAX_PENDING_STATES} live entries a new
     * sign-in is refused rather than letting the record grow without bound.
     */
    private static void consumeState(String state, long expiresAt) {
        long now = System.currentTimeMillis();
        if (USED_STATES.size() >= MAX_PENDING_STATES) USED_STATES.values().removeIf(until -> until < now);
        if (USED_STATES.size() >= MAX_PENDING_STATES) throw new OidcError("validation", "too many sign-ins are in progress; try again");
        if (USED_STATES.putIfAbsent(state, expiresAt) != null) {
            throw new OidcError("validation", "this sign-in was already completed");
        }
    }

    /** Held while the relying party (and its receiver) is built, so it is built once. */
    private static final Object RP_LOCK = new Object();

    /**
     * The relying party, built on first use. The configuration file may be
     * written by the install script after the demo starts, so a failure is
     * retried on the next request; RP_LOCK makes concurrent first requests
     * build one relying party and start one receiver, not one each.
     */
    private static RelyingParty rp() {
        RelyingParty ready = rp;
        if (ready != null) return ready;
        synchronized (RP_LOCK) {
            if (rp != null) return rp;
            return buildRp();
        }
    }

    private static RelyingParty buildRp() {
        try {
            Map<String, Object> raw = loadRaw();
            applyRedirects(raw, port());
            if (raw.get("signals") == Boolean.FALSE) receiverState = "not configured (signals are off)";
            else if (!(raw.get("ssf") instanceof Map<?, ?> ssf) || ssf.get("transmitter") == null) {
                receiverState = "not configured (no ssf block in the configuration file)";
            } else receiverState = "starting";
            RelyingParty created = RelyingParty.create(Config.resolveConfig(raw, Path.of(configPath).toAbsolutePath().getParent().toString()));
            startReceiver(created);
            rp = created;
            return created;
        } catch (RuntimeException err) {
            Caught.error(err);
            rp = null;
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            rp = null;
            throw new OidcError("config", String.valueOf(err), err);
        }
    }

    @SuppressWarnings("unchecked")
    private static void startReceiver(RelyingParty party) {
        if (party.config().get("signals") == Boolean.FALSE || !(party.config().get("ssf") instanceof Map<?, ?>)) {
            if (party.config().get("signals") == Boolean.FALSE) receiverState = "not configured (signals are off)";
            return;
        }
        if (receiver != null) return;
        Map<String, Object> ssf = (Map<String, Object>) party.config().get("ssf");
        long interval = ssf.get("pollIntervalMs") instanceof Number number && number.longValue() != 0 ? number.longValue() : 5000;
        SignalsReceiver created = SignalsReceiver.builder(String.valueOf(ssf.get("transmitter")), (ids, event) -> ids.forEach(id -> {
                    SESSIONS.remove(id);
                    party.removeSession(id);
                }))
                .tls(party.tls())
                .relyingParty(party)
                // Every call to the transmitter presents a client credentials
                // token, with a DPoP proof when the token is DPoP-bound.
                .transport(party.transmitterTransport("ssf.manage"))
                .description("oidc-caep-risc demo (" + party.config().get("clientId") + ")")
                .pollIntervalMs(interval)
                .build();
        created.on("*", Demo::rememberEvent);
        receiver = created;
        try {
            created.start();
            receiverState = "polling stream " + created.stream().get("stream_id") + " at " + ssf.get("transmitter");
        } catch (Exception err) {
            Caught.error(err);
            receiver = null;
            receiverState = "not running: " + err;
            System.err.println("ssf: the receiver did not start: " + err);
        }
    }

    /**
     * Calls UserInfo with the session's access token from the relying party's
     * session cache (refreshed when it is close to expiry), so the page shows
     * a DPoP-bound resource request working.
     */
    private static String userinfo(RelyingParty party, Session session) {
        if (party == null) return "not called";
        userinfoClaims(party, session);
        return session.userinfo;
    }

    /** Userinfo claims already fetched, or a best-effort fetch. A failure leaves the ID token claims alone. */
    private static Map<String, Object> userinfoClaims(RelyingParty party, Session session) {
        if (session.userinfoClaims != null) return session.userinfoClaims;
        try {
            RelyingParty.Credentials token = party.sessionAccessToken(session.id);
            Map<String, Object> claims = party.userinfo(token.accessToken, token.tokenType, session.login.subject);
            session.userinfoClaims = claims;
            session.userinfo = "ok (" + token.tokenType + ", " + claims.size() + " claims)";
            return claims;
        } catch (Exception err) {
            Caught.warn(err);
            session.userinfo = "failed: " + (err instanceof OidcError oidc ? oidc.code + ": " + oidc.getMessage() : String.valueOf(err));
            return Map.of();
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> loadRaw() throws IOException {
        Map<String, Object> raw = Jsons.map(Jsons.read(Files.readString(Path.of(configPath))));
        if (raw == null) throw new OidcError("config", "the configuration must be a JSON object");
        String metadataFile = System.getenv("OIDC_METADATA_FILE");
        if (metadataFile != null && !metadataFile.isEmpty()) {
            raw.put("metadataFile", metadataFile);
            raw.remove("metadataUrl");
            raw.remove("issuer");
        }
        return raw;
    }

    private static void applyRedirects(Map<String, Object> raw, int port) {
        String publicValue = publicUrl != null ? publicUrl : System.getenv().getOrDefault("PUBLIC_URL", "");
        boolean given = publicUrl != null || (System.getenv("PUBLIC_URL") != null && !System.getenv("PUBLIC_URL").isEmpty());
        String redirect = String.valueOf(raw.get("redirectUri") != null ? raw.get("redirectUri") : raw.getOrDefault("redirect_uri", ""));
        String post = String.valueOf(raw.get("postLogoutRedirectUri") != null ? raw.get("postLogoutRedirectUri") : raw.getOrDefault("post_logout_redirect_uri", ""));
        Map<String, String> moved = redirectsFor(redirect, post, publicValue, given, port);
        if (raw.get("redirectUri") != null || raw.get("redirect_uri") == null) raw.put("redirectUri", moved.get("redirectUri"));
        else raw.put("redirect_uri", moved.get("redirectUri"));
        if (raw.get("postLogoutRedirectUri") != null || raw.get("post_logout_redirect_uri") != null || !post.isEmpty()) {
            if (raw.get("post_logout_redirect_uri") != null && raw.get("postLogoutRedirectUri") == null) raw.put("post_logout_redirect_uri", moved.get("postLogoutRedirectUri"));
            else raw.put("postLogoutRedirectUri", moved.get("postLogoutRedirectUri"));
        }
    }

    static String onPort(String url, int port) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (Exception err) {
            Caught.error(err);
            return url;
        }
        String host = uri.getHost();
        if (host == null || !("localhost".equals(host) || "127.0.0.1".equals(host) || "::1".equals(host))) return url;
        String hostname = host.contains(":") ? "[" + host + "]" : host;
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        String query = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
        String fragment = uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment();
        return uri.getScheme() + "://" + hostname + ":" + port + path + query + fragment;
    }

    static Map<String, String> redirectsFor(String redirectUri, String postLogout, String publicUrl, boolean given, int port) {
        if (given && publicUrl != null && !publicUrl.isEmpty()) {
            URI base = URI.create(publicUrl.endsWith("/") ? publicUrl : publicUrl + "/");
            Map<String, String> out = new LinkedHashMap<>();
            out.put("redirectUri", move(base, redirectUri));
            out.put("postLogoutRedirectUri", move(base, postLogout));
            return out;
        }
        if (port > 0) return Map.of("redirectUri", onPort(redirectUri, port), "postLogoutRedirectUri", onPort(postLogout, port));
        return Map.of("redirectUri", redirectUri, "postLogoutRedirectUri", postLogout);
    }

    private static String move(URI base, String value) {
        URI next = URI.create(value);
        String host = base.getHost() == null ? "" : base.getHost();
        String hostname = host.contains(":") ? "[" + host + "]" : host;
        String netloc = base.getPort() < 0 ? hostname : hostname + ":" + base.getPort();
        String path = next.getRawPath() == null || next.getRawPath().isEmpty() ? "/" : next.getRawPath();
        String query = next.getRawQuery() == null ? "" : "?" + next.getRawQuery();
        String fragment = next.getRawFragment() == null ? "" : "#" + next.getRawFragment();
        return base.getScheme() + "://" + netloc + path + query + fragment;
    }

    private static int port() {
        String raw = System.getenv("PORT");
        if (raw == null || raw.isBlank()) return 3000;
        return Integer.parseInt(raw.trim());
    }

    private static Session session(HttpExchange exchange) {
        String sid = cookies(exchange).get("oidc_caep_risc_java_sid");
        Session session = sid == null ? null : SESSIONS.get(sid);
        if (session == null) return null;
        if (session.expires <= System.currentTimeMillis()) {
            SESSIONS.remove(sid);
            return null;
        }
        return session;
    }

    private static Map<String, String> cookies(HttpExchange exchange) {
        Map<String, String> out = new LinkedHashMap<>();
        String header = exchange.getRequestHeaders().getFirst("cookie");
        if (header == null) return out;
        for (String part : header.split(";")) {
            int at = part.indexOf('=');
            if (at < 0) continue;
            out.put(part.substring(0, at).trim(), part.substring(at + 1).trim());
        }
        return out;
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> out = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) return out;
        for (String part : raw.split("&")) {
            int at = part.indexOf('=');
            String key = URLDecoder.decode(at < 0 ? part : part.substring(0, at), StandardCharsets.UTF_8);
            String value = URLDecoder.decode(at < 0 ? "" : part.substring(at + 1), StandardCharsets.UTF_8);
            out.put(key, value);
        }
        return out;
    }

    private static String cookie(String name, String value, String path, int maxAge) {
        StringBuilder out = new StringBuilder(name).append('=').append(value).append("; Path=").append(path).append("; HttpOnly; SameSite=Lax");
        if (secureCookies) out.append("; Secure");
        out.append("; Max-Age=").append(maxAge);
        return out.toString();
    }

    private static String seal(Object value) {
        String body = Base64.getUrlEncoder().withoutPadding().encodeToString(Jsons.write(value).getBytes(StandardCharsets.UTF_8));
        return body + "." + mac(body);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> unseal(String token) {
        if (token == null || !token.contains(".")) return null;
        String body = token.substring(0, token.indexOf('.'));
        String tag = token.substring(token.indexOf('.') + 1);
        if (!MessageDigest.isEqual(mac(body).getBytes(StandardCharsets.UTF_8), tag.getBytes(StandardCharsets.UTF_8))) return null;
        try {
            int mod = body.length() % 4;
            String padded = mod == 0 ? body : body + "====".substring(mod);
            return (Map<String, Object>) Jsons.read(new String(Base64.getUrlDecoder().decode(padded), StandardCharsets.UTF_8));
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    private static String mac(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(SECRET, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalStateException(err);
        }
    }

    private static void send(HttpExchange exchange, int status, byte[] body, String type, List<String> cookies) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        headers.set("content-type", type);
        headers.set("cache-control", "no-store");
        headers.set("referrer-policy", "no-referrer");
        headers.set("x-content-type-options", "nosniff");
        headers.set("x-frame-options", "DENY");
        headers.set("content-security-policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        if (cookies != null) cookies.forEach(cookie -> headers.add("set-cookie", cookie));
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }

    private static void redirect(HttpExchange exchange, int status, String location, List<String> cookies) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        headers.set("location", location);
        headers.set("cache-control", "no-store");
        headers.set("referrer-policy", "no-referrer");
        if (cookies != null) cookies.forEach(cookie -> headers.add("set-cookie", cookie));
        exchange.sendResponseHeaders(status, 0);
        exchange.close();
    }

    /**
     * The signed-in home: the identity facts, then the three section tabs.
     * {@code tab} is {@code identity}, {@code events}, or {@code pep}.
     */
    static String signedInHtml(RelyingParty.Login login, String userinfoText, String tab, String verify) {
        String active = "events".equals(tab) || "pep".equals(tab) ? tab : "identity";
        StringBuilder rows = new StringBuilder();
        row(rows, "Subject", login.subject);
        row(rows, "Issuer", login.issuer);
        row(rows, "Email", login.email);
        row(rows, "Name", login.name);
        row(rows, "Username", usernameOf(login));
        row(rows, "Token type", login.tokenType);
        row(rows, "UserInfo", userinfoText);
        String identity = "<table class=\"facts\">" + rows
                + "</table><p><small>The access token and the refresh token stay in this process. This page does not show them.</small></p>";
        List<Map<String, String>> events = List.copyOf(LIVE_EVENTS);
        String panel = "events".equals(active) ? eventsPanel(events, receiverState, verify)
                : "pep".equals(active) ? policyPanel(pepStatusMap()) : identity;
        return "<h1>Signed in as " + esc(displayName(login)) + "</h1>"
                + "<p><a href=\"/attribute-protected\">Attribute-protected</a> <a href=\"/orders/42\">Order 42</a></p>"
                + tabs("", active, events.size())
                + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + active + "\">" + panel + "</div>"
                + "<form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form>";
    }

    static String tabs(String base, String active, int count) {
        String root = base == null ? "" : base;
        String shown = count <= 0 ? "" : String.valueOf(count);
        return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
                + tab(root, "identity", "Identity", active)
                + tab(root, "events", "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>", active)
                + tab(root, "pep", "Policy enforcement", active)
                + "</nav>";
    }

    private static String tab(String base, String name, String label, String active) {
        boolean on = name.equals(active);
        String current = on ? " aria-current=\"page\"" : "";
        return "<a class=\"page-tab\" role=\"tab\" href=\"" + base + "/?tab=" + name + "\" aria-selected=\"" + on + "\"" + current + ">" + label + "</a>";
    }

    static String eventsPanel(List<Map<String, String>> events, String state, String verify) {
        StringBuilder items = new StringBuilder();
        if (events != null) {
            for (int i = events.size() - 1; i >= 0; i--) {
                Map<String, String> event = events.get(i);
                String type = event.get("type") == null ? "" : event.get("type");
                String jti = event.get("jti") == null ? "" : event.get("jti");
                items.append("<li class=\"log-item\"><p>").append(esc(type)).append("</p><p><small>jti ").append(esc(jti)).append("</small></p></li>");
            }
        }
        String empty = items.length() == 0 ? "<p class=\"empty\">No CAEP or RISC event yet.</p>" : "";
        return verifyNotice(verify)
                + "<p><small>Shared Signals: " + esc(state) + "</small></p>"
                + "<form method=\"post\" action=\"/signals/verify\" class=\"inline\" id=\"verify-form\"><button type=\"submit\">Request verification event</button></form>"
                + "<ol class=\"log\" id=\"log\">" + items + "</ol>" + empty;
    }

    /** The note after a verification request. Not the phrase the button would be mistaken for. */
    static String verifyNotice(String verify) {
        if ("sent".equals(verify)) {
            return "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
        }
        if ("failed".equals(verify)) return "<p class=\"problem\">The transmitter refused the verification request.</p>";
        return "";
    }

    /** The embedded PEP's status, the same object {@code /live-status} writes, or null when none is configured. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> pepStatusMap() {
        RelyingParty party = rp;
        if (party == null || party.pep() == null) return null;
        try {
            Object raw = Jsons.MAPPER.convertValue(party.pep().status(), Map.class);
            if (!(raw instanceof Map<?, ?> map)) return Map.of("error", "status could not be read");
            Map<String, Object> out = new LinkedHashMap<>();
            map.forEach((key, value) -> out.put(String.valueOf(key), value));
            return out;
        } catch (RuntimeException err) {
            Caught.warn(err);
            return Map.of("error", "status could not be read");
        }
    }

    static String policyPanel(Map<String, ?> status) {
        if (status == null) return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
        return "<h2>Policy enforcement</h2>" + pepRows(status);
    }

    /** Four panes from the full PEP status. Denied is {@code refused}, not refused plus unavailable. */
    static String pepRows(Map<String, ?> status) {
        if (status == null) return "";
        StringBuilder out = new StringBuilder();
        String problem = problemText(status.get("lastError"));
        if (problem == null) problem = problemText(status.get("error"));
        if (problem != null) {
            out.append("<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">")
                    .append(esc(problem)).append("</p></details>");
        }
        boolean local = localMode(status.get("mode"));
        out.append(pane("pep-decisions", "Decisions", decisionRows(status, local)));
        out.append(pane("pep-cached-policy", "Cached policy", cachedPolicyRows(status, local)));
        out.append(pane("pep-the-pep", "The PEP", thePepRows(status)));
        out.append(pane("pep-control-plane", "Control plane", controlRows(status)));
        return out.toString();
    }

    private static String decisionRows(Map<String, ?> status, boolean local) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Decisions", plain(status.get("decisions")));
        fact(rows, "Allowed", plain(status.get("allowed")));
        fact(rows, "Denied", plain(status.get("refused")));
        fact(rows, "Unavailable (no decision; refused)", plain(status.get("unavailable")));
        fact(rows, "Stopped by an obligation", plain(status.get("undischargeable")));
        fact(rows, "Mean time per decision", micros(status.get("meanDecisionMicros")));
        fact(rows, "Slowest decision", micros(status.get("maxDecisionMicros")));
        if (!local) fact(rows, "Permit cache", plain(status.get("permitCacheEntries")) + " held, " + plain(status.get("permitCacheHits")) + " answered from it");
        return rows.toString();
    }

    private static String cachedPolicyRows(Map<String, ?> status, boolean local) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Policies held", local ? plain(status.get("policyCount")) : "— (central mode: iya-sts decides)");
        fact(rows, "Last policy update", ago(status.get("sincePolicyUpdate")));
        fact(rows, "Last pull (changed or not)", ago(status.get("sinceLastPull")));
        fact(rows, "Next scheduled pull", ahead(status.get("untilNextPull")));
        fact(rows, "Pulls", plain(status.get("pulls")) + " (" + plain(status.get("pullsChanged")) + " brought changes, " + plain(status.get("pullFailures")) + " failed)");
        fact(rows, "Policy-change events", plain(status.get("eventsReceived")) + " acted on, " + plain(status.get("eventsIgnored")) + " for another PEP; last " + ago(status.get("sinceLastEvent")));
        fact(rows, "Catalogue claims sent", plain(status.get("catalogueSubjectProperties")));
        if (local) fact(rows, "Policy set version", plain(status.get("syncToken")));
        fact(rows, "Catalogue version", plain(status.get("catalogueToken")));
        return rows.toString();
    }

    private static String thePepRows(Map<String, ?> status) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Name", plain(status.get("name")));
        fact(rows, "Mode", modeLabel(status.get("mode")));
        fact(rows, "Application", plain(status.get("application")));
        fact(rows, "iya-sts", plain(status.get("pdpUrl")));
        fact(rows, "Registered", plain(status.get("registered")));
        fact(rows, "Running", runningText(status));
        fact(rows, "Policy-change events on the stream", streamLabel(status.get("eventStream")));
        fact(rows, "Protocol version", plain(status.get("protocolVersion")));
        fact(rows, "Key thumbprint", plain(status.get("keyThumbprint")));
        return rows.toString();
    }

    private static String controlRows(Map<String, ?> status) {
        StringBuilder rows = new StringBuilder();
        fact(rows, "Heartbeats", plain(status.get("heartbeats")) + " (" + plain(status.get("heartbeatFailures")) + " failed)");
        fact(rows, "Last heartbeat", ago(status.get("sinceLastHeartbeat")));
        fact(rows, "Next heartbeat", ahead(status.get("untilNextHeartbeat")));
        fact(rows, "Registrations", plain(status.get("registrations")));
        fact(rows, "Decision records", plain(status.get("recordsQueued")) + " queued, " + plain(status.get("recordsShipped")) + " sent, " + plain(status.get("recordsDropped")) + " dropped");
        return rows.toString();
    }

    private static String pane(String id, String title, String rows) {
        return "<details class=\"card pane\" id=\"" + id + "\" open><summary><h2>" + esc(title) + "</h2></summary><table class=\"facts\">" + rows + "</table></details>";
    }

    private static void fact(StringBuilder rows, String label, String value) {
        rows.append("<tr><th>").append(esc(label)).append("</th><td>").append(esc(value)).append("</td></tr>");
    }

    private static String runningText(Map<String, ?> status) {
        String up = ahead(status.get("uptime"));
        if (up.startsWith("in ")) up = up.substring(3);
        return plain(status.get("running")) + " (up " + up + ")";
    }

    /** Mode or an event stream: a string, or an object whose name or value is that string. */
    private static String rawName(Object value) {
        if (value == null) return null;
        if (value instanceof String text) return text;
        if (value instanceof Map<?, ?> map) {
            Object name = map.get("name");
            if (name == null) name = map.get("value");
            if (name instanceof String text && !text.isEmpty()) return text;
            return null;
        }
        return String.valueOf(value);
    }

    private static String modeLabel(Object value) {
        String raw = rawName(value);
        if (raw == null || raw.isEmpty()) return "—";
        if ("local".equalsIgnoreCase(raw)) return "local";
        if ("central".equalsIgnoreCase(raw)) return "central";
        return raw;
    }

    private static boolean localMode(Object value) {
        return "local".equals(modeLabel(value));
    }

    private static String streamLabel(Object value) {
        String raw = rawName(value);
        if (raw == null || raw.isEmpty()) return "—";
        String lower = raw.toLowerCase(Locale.ROOT);
        if ("none".equals(lower) || "requested".equals(lower) || "excluded".equals(lower) || "down".equals(lower)) return lower;
        return raw;
    }

    private static String problemText(Object value) {
        if (!(value instanceof String text) || text.isEmpty()) return null;
        return text;
    }

    private static String plain(Object value) {
        if (value == null) return "—";
        if (value instanceof Boolean flag) return flag ? "yes" : "no";
        if (value instanceof String text) return text.isEmpty() ? "—" : text;
        if (value instanceof Number number) {
            double n = number.doubleValue();
            if (!Double.isNaN(n) && !Double.isInfinite(n) && n == Math.rint(n) && n >= Long.MIN_VALUE && n <= Long.MAX_VALUE) {
                return Long.toString(number.longValue());
            }
            return String.valueOf(value);
        }
        String named = rawName(value);
        return named == null || named.isEmpty() ? "—" : named;
    }

    private static String micros(Object value) {
        if (!(value instanceof Number number)) return "—";
        long m = number.longValue();
        if (m >= 1000) return String.format(Locale.ROOT, "%.1f ms", m / 1000.0);
        return m + " µs";
    }

    private static String ago(Object value) {
        return span(value, true);
    }

    private static String ahead(Object value) {
        return span(value, false);
    }

    /** Milliseconds as a duration. Zero in the past is {@code just now}; zero ahead is {@code now}. */
    private static String span(Object value, boolean ago) {
        if (!(value instanceof Number number)) return "—";
        double n = number.doubleValue();
        if (Double.isNaN(n) || Double.isInfinite(n)) return "—";
        long ms = number.longValue();
        if (ms < 0) ms = 0;
        long seconds = ms / 1000;
        if (seconds == 0) return ago ? "just now" : "now";
        String text;
        if (seconds < 120) text = seconds + " s";
        else if (seconds < 7200) text = (seconds / 60) + " min " + (seconds % 60) + " s";
        else text = (seconds / 3600) + " h " + ((seconds % 3600) / 60) + " min";
        return ago ? text + " ago" : "in " + text;
    }

    private static byte[] page(String title, String body) {
        return pageFor(title, body, null);
    }

    /** A page, with the top bar's links and user menu when someone is signed in. */
    private static byte[] pageFor(String title, String body, RelyingParty.Login who) {
        String nav = who == null ? "" : siteNav();
        String menu = who == null ? "" : userMenu(who);
        String script = who == null ? "" : "<script src=\"/menu.js\" defer></script>";
        String html = """
                <!doctype html>
                <html lang="en">
                <head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <title>%s</title><link rel="stylesheet" href="/styles.css"></head>
                <body><header class="topbar"><a href="/">oidc-caep-risc demo</a>%s%s</header><main>
                %s
                </main><footer>A traditional web application signing in with OpenID Connect through oidc-caep-risc.</footer>%s</body>
                </html>
                """.formatted(esc(title), nav, menu, body, script);
        return html.getBytes(StandardCharsets.UTF_8);
    }

    /** The top bar's links, for a signed-in person. */
    private static String siteNav() {
        return "<nav class=\"site-nav\" aria-label=\"Demo pages\"><a href=\"/\">Demo home</a>"
                + "<a href=\"/attribute-protected\">Attribute-protected</a><a href=\"/orders/42\">Order 42</a></nav>";
    }

    /**
     * The sign-in's username: the {@code username} claim, else
     * {@code preferred_username}. Empty when neither is there. Not {@code sub}.
     */
    static String usernameOf(RelyingParty.Login login) {
        if (login == null) return "";
        Object username = login.claims == null ? null : login.claims.get("username");
        if (username instanceof String text && !text.isEmpty()) return text;
        return login.preferredUsername == null ? "" : login.preferredUsername;
    }

    /** The heading, the menu and {@code /live-status}: the username, else the email, else the subject. */
    static String displayName(RelyingParty.Login login) {
        if (login == null) return "";
        return first(usernameOf(login), login.email, login.subject);
    }

    /** The top bar's account menu: this sign-in, another account, and sign-out. */
    private static String userMenu(RelyingParty.Login login) {
        String name = displayName(login);
        String initial = "?";
        for (int i = 0; i < name.length(); ) {
            int point = name.codePointAt(i);
            if (Character.isLetterOrDigit(point)) {
                initial = new String(Character.toChars(point)).toUpperCase(java.util.Locale.ROOT);
                break;
            }
            i += Character.charCount(point);
        }
        String detail = "";
        if (login.name != null && !login.name.isEmpty() && !login.name.equals(name)) detail = login.name;
        else if (login.email != null && !login.email.isEmpty() && !login.email.equals(name)) detail = login.email;
        String detailHtml = detail.isEmpty() ? "" : "<span class=\"muted small\">" + esc(detail) + "</span>";
        return "<details class=\"acct-menu\"><summary aria-label=\"Account menu\"><span class=\"avatar\" aria-hidden=\"true\">" + esc(initial)
                + "</span><span class=\"menu-name\" title=\"" + esc(name) + "\">" + esc(name) + "</span><span class=\"caret\" aria-hidden=\"true\">▾</span></summary>"
                + "<div class=\"menu\" role=\"menu\"><p class=\"menu-head\">Signed in</p>"
                + "<div class=\"menu-row static\"><span class=\"avatar\" aria-hidden=\"true\">" + esc(initial) + "</span><span class=\"menu-who\"><span>" + esc(name) + "</span>" + detailHtml + "</span></div>"
                + "<div class=\"menu-sep\"></div>"
                + "<a class=\"menu-row\" role=\"menuitem\" href=\"/login?prompt=login\"><span class=\"avatar plus\" aria-hidden=\"true\">+</span>Sign in with another account</a>"
                + "<p class=\"muted small menu-note\">The identity provider asks who you are, even if it already knows. This demo keeps one sign-in per browser: the new account replaces this one.</p>"
                + "<div class=\"menu-sep\"></div>"
                + "<form method=\"post\" action=\"/logout\"><button class=\"menu-row\" type=\"submit\" role=\"menuitem\">Sign out " + esc(name) + "</button></form></div></details>";
    }

    private static void row(StringBuilder rows, String name, String value) {
        if (value != null && !value.isEmpty()) rows.append("<tr><th>").append(esc(name)).append("</th><td>").append(esc(value)).append("</td></tr>");
    }

    private static String first(String... values) {
        for (String value : values) if (value != null && !value.isEmpty()) return value;
        return "";
    }

    private static String esc(Object value) {
        return String.valueOf(value == null ? "" : value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String random() {
        byte[] buf = new byte[32];
        RANDOM.nextBytes(buf);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
    }

    private static byte[] secret() {
        String env = System.getenv("SESSION_SECRET");
        if (env != null && !env.isEmpty()) return env.getBytes(StandardCharsets.UTF_8);
        byte[] buf = new byte[32];
        new SecureRandom().nextBytes(buf);
        return buf;
    }

    private static final class Session {
        final String id;
        final RelyingParty.Login login;
        final long expires;
        volatile String userinfo = "not called yet";
        volatile Map<String, Object> userinfoClaims;

        Session(String id, RelyingParty.Login login, long expires) {
            this.id = id;
            this.login = login;
            this.expires = expires;
        }
    }
}
