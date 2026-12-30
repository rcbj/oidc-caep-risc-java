// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.iyasec.oidc.ssf.SignalsReceiver;
import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.pep.Pep;

/** A confidential OpenID Connect relying party. Tokens stay in this process. */
public final class RelyingParty {
    private static final List<String> FRONT = List.of("access_token", "id_token", "refresh_token", "token_type");
    /** A cached session access token is used while it has more than this many milliseconds left. */
    public static final long SESSION_TOKEN_MARGIN_MS = 30_000;

    private final Map<String, Object> config;
    private final Map<String, Object> metadata;
    private final ClientKey key;
    /** The {@code private_key_jwt} assertion's algorithm, or null. */
    private final String assertionAlg;
    /** The client's private JWE decryption keys (empty: an encrypted token is refused). */
    private final List<Map<String, Object>> decryptionKeys;
    private final List<String> algorithms;
    /**
     * The provider's keys: an immutable list, published whole. A refresh is
     * single-flight under {@link #jwksLock}, so a key rotation seen by many
     * request threads at once costs one fetch.
     */
    private volatile List<Map<String, Object>> jwks;
    private final Object jwksLock = new Object();
    private final Map<String, Long> usedCodes = new LinkedHashMap<>();
    private volatile CachedCredentials clientCredentials;
    /** Held while a client credentials token is requested, so concurrent callers share one request. */
    private final Object clientCredentialsLock = new Object();
    private final Dpop dpop;
    private final Pep pep;
    /**
     * The session token cache (docs/token-cache.md): the store, its key
     * provider and the lifetimes, published whole so a request thread never
     * sees a store with another store's key.
     */
    private volatile SessionCache sessions;
    /** {@code tokenCache.idleTimeoutSec} and {@code tokenCache.absoluteLifetimeSec}. */
    private final long cacheIdleSec;
    private final long cacheAbsoluteSec;
    private volatile java.util.function.LongSupplier cacheClock = System::currentTimeMillis;
    /**
     * The refresh in progress for each session slot, so concurrent callers
     * in this process share one refresh and its result. An entry lives only
     * while its refresh runs.
     */
    private final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.CompletableFuture<Credentials>> refreshing =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final System.Logger LOG = System.getLogger(RelyingParty.class.getName());

    private RelyingParty(Map<String, Object> config, Map<String, Object> metadata, ClientKey key, String assertionAlg, Dpop dpop, Pep pep) {
        this.config = config;
        this.metadata = metadata;
        this.key = key;
        this.assertionAlg = assertionAlg;
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> keys = config.get("decryptionKeys") instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
        this.decryptionKeys = keys;
        this.dpop = dpop;
        this.pep = pep;
        Map<String, Object> cache = Jsons.map(config.get("tokenCache"));
        this.cacheIdleSec = cacheSeconds(cache, "idleTimeoutSec", Config.CACHE_IDLE_SEC);
        this.cacheAbsoluteSec = cacheSeconds(cache, "absoluteLifetimeSec", Config.CACHE_ABSOLUTE_SEC);
        this.sessions = cacheOver(new MemorySessionStore(), CacheKeyProvider.random());
        this.algorithms = Discovery.idTokenAlgorithms(list(metadata.get("id_token_signing_alg_values_supported")),
                config.get("idTokenSignedResponseAlg") == null ? null : String.valueOf(config.get("idTokenSignedResponseAlg")),
                strings(config.get("idTokenSigningAlgs")));
    }

    public Map<String, Object> config() {
        return config;
    }

    public Map<String, Object> metadata() {
        return metadata;
    }

    public static RelyingParty fromFile(String path) {
        return create(Config.readConfigFile(path));
    }

    /**
     * Creates a relying party from a configuration map. The defaults and
     * checks a configuration file gets ({@link Config#normalize}) apply here
     * too.
     *
     * @param given the configuration
     * @return the relying party
     */
    public static RelyingParty create(Map<String, Object> given) {
        if (given == null) throw new OidcError("config", "the configuration must be a JSON object");
        Map<String, Object> config = Config.normalize(given);
        String method = String.valueOf(config.get("tokenEndpointAuthMethod"));
        if ("private_key_jwt".equals(method) && !text(config.get("privateKeyPem"))) {
            throw new OidcError("config", "private_key_jwt needs a private key");
        }
        if (!"private_key_jwt".equals(method) && !text(config.get("clientSecret"))) {
            throw new OidcError("config", method + " needs a client secret");
        }
        Map<String, String> tls = tlsOf(config);
        if (config.get("allowInsecure") != Boolean.TRUE) {
            for (String[] pair : new String[][] {{"issuer", string(config.get("issuer"))}, {"metadataUrl", string(config.get("metadataUrl"))}}) {
                if (pair[1] != null && "http".equals(Discovery.scheme(pair[1])) && "issuer".equals(pair[0])) {
                    throw new OidcError("config", "issuer must use https (set allowInsecure for a development provider)");
                }
            }
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> metadata = config.get("metadata") instanceof Map<?, ?> map ? (Map<String, Object>) map : null;
        if (metadata == null) {
            if (!text(config.get("metadataUrl"))) throw new OidcError("config", "metadataUrl or metadata is required");
            if (config.get("allowInsecure") != Boolean.TRUE && !"https".equals(Discovery.scheme(String.valueOf(config.get("metadataUrl"))))) {
                throw new OidcError("config", "metadataUrl must use https (set allowInsecure for a development provider)");
            }
            metadata = Discovery.discoverProvider(String.valueOf(config.get("metadataUrl")), tls);
        }
        if (config.get("allowInsecure") != Boolean.TRUE) {
            for (Map.Entry<String, Object> entry : metadata.entrySet()) {
                boolean http = entry.getValue() instanceof String text && text.startsWith("http:");
                String name = entry.getKey();
                if ((http && name.endsWith("endpoint")) || ("jwks_uri".equals(name) && http) || ("issuer".equals(name) && http)) {
                    throw new OidcError("discovery", name + " must use https: " + entry.getValue());
                }
            }
        }
        List<String> methods = strings(metadata.get("token_endpoint_auth_methods_supported"));
        if (!methods.isEmpty() && !methods.contains(method)) throw new OidcError("discovery", "the provider does not advertise " + method);
        List<String> challenges = strings(metadata.get("code_challenge_methods_supported"));
        if (!challenges.isEmpty() && !challenges.contains("S256")) throw new OidcError("discovery", "the provider does not advertise PKCE S256");
        boolean parRequired = metadata.get("require_pushed_authorization_requests") == Boolean.TRUE;
        String parMode = String.valueOf(config.get("par"));
        if (parRequired && "never".equals(parMode)) {
            throw new OidcError("config", "par is never, and the provider requires pushed authorization requests");
        }
        if (("always".equals(parMode) || parRequired) && !text(metadata.get("pushed_authorization_request_endpoint"))) {
            throw new OidcError("discovery", "pushed authorization requests are required, and the provider has no pushed authorization endpoint");
        }
        ClientKey key = null;
        String assertionAlg = null;
        if (text(config.get("privateKeyPem"))) {
            key = ClientKey.parse(String.valueOf(config.get("privateKeyPem")));
            List<String> advertised = metadata.get("token_endpoint_auth_signing_alg_values_supported") instanceof List<?>
                    ? strings(metadata.get("token_endpoint_auth_signing_alg_values_supported")) : null;
            assertionAlg = key.choose(string(config.get("privateKeyAlg")), advertised, "privateKeyAlg");
        }
        Dpop dpop = dpopFor(config, metadata);
        // com.iyasec:iya-pep is optional. Without a pep section nothing here
        // touches it, so a build without the package works; a section
        // without the package is refused before anything else is tried.
        Pep pep = null;
        if (config.get("pep") != null) {
            PepSupport.require();
            pep = PepWiring.buildAndStart(config, metadata, dpop);
        }
        return new RelyingParty(config, metadata, key, assertionAlg, dpop, pep);
    }

    /**
     * The embedded PEP, or null when the configuration has no {@code pep} section.
     *
     * @return the PEP
     */
    public Pep pep() {
        return pep;
    }

    /**
     * Decides one access for a sign-in. With no {@code pep} section the
     * answer is {@code Unavailable} ({@code httpStatus()} 403): nothing here
     * permits by default, and nothing here throws.
     *
     * @param login the sign-in
     * @param access the action and the resource
     * @return the PEP's decision
     */
    public Decision decide(Login login, Access access) {
        return decide(login, access, Map.of());
    }

    /**
     * {@link #decide(Login, Access)} with userinfo claims laid over the ID
     * token's.
     *
     * @param login the sign-in
     * @param access the action and the resource
     * @param userinfo claims the application fetched, or an empty map
     * @return the PEP's decision
     */
    public Decision decide(Login login, Access access, Map<String, ?> userinfo) {
        if (pep == null) return Decision.unavailable("no pep section is configured");
        return pep.decide(PepWiring.subjectWithUserinfo(login, userinfo == null ? Map.of() : userinfo), access);
    }

    /**
     * {@link #decide(Login, Access)} for the sign-in kept under
     * {@code sessionId}. A session that has ended (signed out, expired, a
     * failed refresh, or ended by a CAEP {@code session-revoked}) has no
     * subject, and is denied ({@code no signed-in session}) without asking
     * iya-sts. The subject is rebuilt from the session's ID token, which was
     * validated when the session was stored.
     *
     * @param sessionId the session identifier given to, or returned by,
     *        {@link #complete(Map, Transaction, String)}
     * @param access the action and the resource
     * @return the PEP's decision
     */
    public Decision decideSession(String sessionId, Access access) {
        return decideSession(sessionId, access, Map.of());
    }

    /**
     * {@link #decideSession(String, Access)} with userinfo claims laid over
     * the ID token's.
     *
     * @param sessionId the session identifier
     * @param access the action and the resource
     * @param userinfo claims the application fetched, or an empty map
     * @return the PEP's decision
     */
    public Decision decideSession(String sessionId, Access access, Map<String, ?> userinfo) {
        Login login = sessionLogin(sessionId);
        if (login == null) return Decision.deny("no signed-in session");
        return decide(login, access, userinfo);
    }

    /** The sign-in kept under a session, from its tokens, or null when there is none. */
    private Login sessionLogin(String sessionId) {
        if (!text(sessionId)) return null;
        SessionCache.Entry entry = sessions.read(sessionId);
        if (entry == null) return null;
        SessionTokens cached = entry.tokens();
        Map<String, Object> claims;
        try {
            claims = new LinkedHashMap<>(IdToken.payload(cached.idToken()));
        } catch (OidcError err) {
            Caught.error(err);
            claims = new LinkedHashMap<>();
        }
        if (text(cached.subject())) claims.put("sub", cached.subject());
        Login login = new Login();
        login.subject = cached.subject();
        login.claims = claims;
        login.idToken = cached.idToken();
        login.preferredUsername = claim(claims, "preferred_username");
        login.sessionId = sessionId;
        return login;
    }

    private static Dpop dpopFor(Map<String, Object> config, Map<String, Object> metadata) {
        String mode = String.valueOf(config.get("dpop"));
        if ("never".equals(mode)) return null;
        boolean advertised = metadata.get("dpop_signing_alg_values_supported") instanceof List<?>;
        List<String> algs = strings(metadata.get("dpop_signing_alg_values_supported"));
        String requested = string(config.get("dpopAlg"));
        // The key is read (and a bad one refused) even when the provider turns DPoP off.
        ClientKey key = text(config.get("dpopKey")) ? ClientKey.parse(String.valueOf(config.get("dpopKey"))) : null;
        if (!advertised) {
            if ("always".equals(mode)) throw new OidcError("discovery", "dpop is always, and the provider does not advertise dpop_signing_alg_values_supported");
            return null;
        }
        String wanted = requested != null ? requested : key != null ? null : Dpop.ALG;
        if (key == null && wanted != null && !algs.contains(wanted)) {
            if ("always".equals(mode)) {
                throw new OidcError("discovery", "dpop is always, and the provider does not accept " + wanted + " proofs (" + String.join(", ", algs) + ")");
            }
            return null;
        }
        if (key == null) return Dpop.generate(wanted);
        String alg;
        try {
            alg = key.choose(requested, algs, "dpopAlg");
        } catch (OidcError err) {
            if (!"always".equals(mode) && requested == null) {
                Caught.warn(err);
                return null;
            }
            throw new OidcError("discovery", "dpop: " + err.getMessage(), err);
        }
        return Dpop.of(key, alg);
    }

    /**
     * Whether this relying party sends DPoP proofs (RFC 9449).
     *
     * @return true when DPoP is in use
     */
    public boolean usesDpop() {
        return dpop != null;
    }

    /**
     * The DPoP signer, when DPoP is in use.
     *
     * @return the signer, or null
     */
    public Dpop dpop() {
        return dpop;
    }

    /**
     * The store the sign-in token cache uses.
     *
     * @return the store
     */
    public SessionStore sessionStore() {
        return sessions.store;
    }

    /**
     * Replaces the sign-in token cache's store, for example with one shared
     * by several processes. Sessions in the earlier store are not copied.
     *
     * <p>A {@link MemorySessionStore} is sealed under a new random key, as
     * the default store is. Any other store has no key: its entries are
     * kept as before, unsealed, and one warning names
     * {@link #sessionStore(SessionStore, CacheKeyProvider)}, which seals
     * them (docs/token-cache.md).
     *
     * @param store the new store
     * @return this relying party
     */
    public RelyingParty sessionStore(SessionStore store) {
        if (store == null) throw new OidcError("config", "the session store must not be null");
        if (store instanceof MemorySessionStore) return sessionStore(store, CacheKeyProvider.random());
        LOG.log(System.Logger.Level.WARNING, "the session store " + store.getClass().getName()
                + " has no key provider, so its entries are not encrypted;"
                + " use RelyingParty.sessionStore(store, CacheKeyProvider) to seal them (docs/token-cache.md)");
        this.sessions = cacheOver(store, null);
        return this;
    }

    /**
     * Replaces the sign-in token cache's store and seals every entry under
     * {@code keys}. Processes that share the store share the provider (the
     * same keys and index key). An entry that does not open under it,
     * including one written unsealed before, is no session: it is removed
     * and the person signs in again.
     *
     * @param store the new store
     * @param keys the key provider, or null to keep entries unsealed
     * @return this relying party
     */
    public RelyingParty sessionStore(SessionStore store, CacheKeyProvider keys) {
        if (store == null) throw new OidcError("config", "the session store must not be null");
        this.sessions = cacheOver(store, keys);
        return this;
    }

    /**
     * The tokens cached for a session, opened and checked against the
     * lifetimes, or null when there are none (signed out, revoked, expired,
     * or an entry that does not open). A read may write {@code lastUsedAt}
     * back. The store itself holds slots and sealed entries, so read the
     * cache through this, never through {@link #sessionStore()}.
     *
     * @param sessionId the session identifier
     * @return the tokens, or null
     */
    public SessionTokens sessionTokens(String sessionId) {
        if (!text(sessionId)) return null;
        SessionCache.Entry entry = sessions.read(sessionId);
        return entry == null ? null : entry.tokens();
    }

    /**
     * Keeps tokens obtained outside {@link #complete} under a session, for
     * example when moving sessions from an earlier store: they are sealed,
     * slotted and timed like a sign-in's, and indexed by their subject.
     *
     * @param sessionId the session identifier
     * @param tokens the tokens
     */
    public void storeSession(String sessionId, SessionTokens tokens) {
        if (!text(sessionId) || tokens == null) throw new OidcError("session", "a session needs an identifier and tokens");
        keepSession(sessions, sessionId, tokens, tokens.subject(), null, null, false);
    }

    /**
     * Lists a session in the index FIRST and then writes it, so a session
     * is not left in the store where a Shared Signals revocation cannot
     * find it. A revocation of the same person processed WHILE this sign-in
     * runs may still miss it; the next revocation, or the session's
     * lifetime, covers that.
     * A list that cannot be written now (sealed under a key this process
     * does not hold yet) refuses the sign-in with a retryable
     * {@code session} error; the lists written before it, and the session
     * itself when its write fails, are taken back.
     */
    private void keepSession(SessionCache cache, String sessionId, SessionTokens tokens, String subject, String sid, String email,
            boolean signedInNow) {
        String slot = cache.sessionSlot(sessionId);
        List<String[]> listed = new ArrayList<>();
        try {
            if (Config.signalsOn(config.get("signals"))) {
                String[][] lists = {{SessionCache.NS_SUBJECT, subject}, {SessionCache.NS_SID, sid}, {SessionCache.NS_EMAIL, email}};
                for (String[] list : lists) {
                    if (!text(list[1])) continue;
                    // Only what this sign-in added is taken back: a slot
                    // listed already belongs to the session it replaces.
                    if (cache.index(list[0], list[1], slot)) listed.add(list);
                }
            }
            cache.write(sessionId, tokens, sid, email, signedInNow);
        } catch (RuntimeException err) {
            Caught.error(err);
            for (String[] list : listed) {
                try {
                    cache.unindex(list[0], list[1], slot);
                } catch (RuntimeException undo) {
                    Caught.warn(undo);
                }
            }
            throw err;
        }
    }

    /**
     * The cache's absolute lifetime in seconds ({@code tokenCache.absoluteLifetimeSec});
     * 0 when it is off. A Shared Signals receiver keeps a revocation it could
     * not apply yet for this long.
     */
    public long cacheAbsoluteLifetimeSec() {
        return cacheAbsoluteSec;
    }

    /** For tests: the cache over the current store. */
    SessionCache sessionCache() {
        return sessions;
    }

    /** For tests: the clock the cache's lifetimes are measured with. */
    RelyingParty cacheClock(java.util.function.LongSupplier clock) {
        this.cacheClock = clock;
        this.sessions = cacheOver(sessions.store, sessions.keys);
        return this;
    }

    private SessionCache cacheOver(SessionStore store, CacheKeyProvider keys) {
        java.util.function.LongSupplier clock = () -> cacheClock.getAsLong();
        return new SessionCache(store, keys, cacheIdleSec, cacheAbsoluteSec, clock);
    }

    private static long cacheSeconds(Map<String, Object> cache, String name, long fallback) {
        return cache != null && cache.get(name) instanceof Number n ? n.longValue() : fallback;
    }

    /**
     * Removes every cached session of a person, or of one provider session:
     * what a Shared Signals receiver given {@code .relyingParty(this)} calls
     * for an event that revokes them (docs/token-cache.md). It goes through
     * the store, so a session signed in through another process sharing it
     * is removed too.
     *
     * @param subject the person's {@code sub}, or null
     * @param sid the provider session ({@code sid}), or null
     * @param email the person's email, or null; used only when {@code subject} is null
     * @return how many cached sessions were removed
     */
    public int revokeCachedSessions(String subject, String sid, String email) {
        return revokeCachedSessions(subject, sid, email, Long.MAX_VALUE);
    }

    /**
     * As {@link #revokeCachedSessions(String, String, String)}, removing
     * only the sessions created at or before {@code createdAtOrBefore}
     * (epoch milliseconds): what a revocation applied after its event, such
     * as a Shared Signals receiver's retry, uses so that a later sign-in stays.
     * A session this process cannot open is kept and the call fails, so it
     * is tried again (docs/token-cache.md).
     *
     * @return how many cached sessions were removed
     */
    public int revokeCachedSessions(String subject, String sid, String email, long createdAtOrBefore) {
        return revokeCachedSessions(subject, sid, email, createdAtOrBefore, null, null);
    }

    /**
     * The cached sessions a revocation found it could not open, each with
     * its sign-in marker: captured at a revocation's first failure, so that
     * once its bound has passed exactly those sign-ins can be removed and a
     * newer one kept (docs/token-cache.md). At most {@link #MAX} are kept;
     * one beyond that is not captured, and a retry keeps it until it can be
     * opened. It prints no slot.
     */
    public static final class UnreadableSessions {
        /** The most entries one capture holds. */
        public static final int MAX = 1024;
        private final Map<String, String> markers = new LinkedHashMap<>();
        /**
         * Captured sessions removed before their owner could be found, as
         * they were stored, in memory only: once they can be opened, their
         * owner's other sessions are revoked under the same cut-off.
         */
        private final Map<String, SessionTokens> unresolved = new LinkedHashMap<>();
        /** Whether every listing it was taken from could be read; null until one was tried. */
        private Boolean listed;

        public UnreadableSessions() {}

        synchronized void noteListing(boolean read) {
            listed = listed == null ? read : listed && read;
        }

        /** Becomes the capture {@code other} holds, as a complete one. */
        void completeFrom(UnreadableSessions other) {
            Map<String, String> next = other.snapshot();
            synchronized (this) {
                markers.clear();
                next.forEach((slot, marker) -> {
                    if (markers.size() < MAX) markers.put(slot, marker);
                });
                listed = Boolean.TRUE;
            }
        }

        /**
         * Whether it was taken from listings that could all be read: then a
         * session it does not hold was signed in after it. When not, a
         * revocation past its bound waits until a listing can be read, and
         * that listing becomes the capture.
         */
        public synchronized boolean listed() {
            return Boolean.TRUE.equals(listed);
        }

        private synchronized Boolean listedState() {
            return listed;
        }

        synchronized void put(String slot, String marker) {
            if (markers.containsKey(slot) || markers.size() < MAX) markers.put(slot, marker);
        }

        synchronized Map<String, String> snapshot() {
            return new LinkedHashMap<>(markers);
        }

        /**
         * The most bytes kept for removed sessions whose owner is not known
         * yet, across every capture in this process. Past it a captured
         * session is not removed, and its revocation stays pending.
         */
        public static final long KEPT_BYTES_MAX = 64L * 1024 * 1024;
        private static final java.util.concurrent.atomic.AtomicLong KEPT_BYTES = new java.util.concurrent.atomic.AtomicLong();

        /** An estimate of what one stored session holds in memory. */
        static long sizeOf(SessionTokens stored) {
            long chars = 0;
            for (String field : new String[] {stored.subject(), stored.accessToken(), stored.tokenType(), stored.refreshToken(),
                    stored.idToken(), stored.scope()}) {
                if (field != null) chars += field.length();
            }
            return 2 * chars + 128;
        }

        /** Reserves room for {@code size} kept bytes; false when the reserve is full. */
        static boolean reserve(long size) {
            while (true) {
                long now = KEPT_BYTES.get();
                if (now + size > KEPT_BYTES_MAX) return false;
                if (KEPT_BYTES.compareAndSet(now, now + size)) return true;
            }
        }

        static void release(long size) {
            KEPT_BYTES.addAndGet(-size);
        }

        /** The bytes kept now, across every capture in this process. */
        public static long keptBytes() {
            return KEPT_BYTES.get();
        }

        /**
         * Keeps a removed session's bytes, whose size is already reserved.
         * Always kept: only a captured slot gets here, so it is bounded by
         * the capture's {@link #MAX}.
         */
        synchronized void keepUnresolved(String slot, SessionTokens stored) {
            SessionTokens before = unresolved.put(slot, stored);
            if (before != null) release(sizeOf(before));
        }

        /** Keeps bytes whose size is not reserved yet, reserving it. */
        synchronized void adopt(String slot, SessionTokens stored) {
            KEPT_BYTES.addAndGet(sizeOf(stored));
            keepUnresolved(slot, stored);
        }

        /** Gives back every kept byte; for a capture that is dropped. */
        public synchronized void discard() {
            unresolved.values().forEach(stored -> release(sizeOf(stored)));
            unresolved.clear();
        }

        synchronized Map<String, SessionTokens> unresolvedSnapshot() {
            return new LinkedHashMap<>(unresolved);
        }

        synchronized void settle(String slot) {
            SessionTokens gone = unresolved.remove(slot);
            if (gone != null) release(sizeOf(gone));
        }

        /** Moves the kept bytes of {@code from} into {@code into}, and empties {@code from}. */
        public static void fold(UnreadableSessions from, UnreadableSessions into) {
            if (from == null || from == into) return;
            if (into != null) from.drainInto(into);
            else from.discard();
        }

        /**
         * Moves every kept byte into {@code into} (their reservation goes
         * with them) and empties this capture's, in one step under this
         * capture's lock, so one kept meanwhile is not lost.
         */
        void drainInto(UnreadableSessions into) {
            synchronized (this) {
                unresolved.forEach(into::keepUnresolved);
                unresolved.clear();
            }
        }

        /** Whether a removed session's owner is not known yet, so its other sessions are still to be revoked. */
        public synchronized boolean ownersUnresolved() {
            return !unresolved.isEmpty();
        }

        /** How many unopened sessions are captured. */
        public synchronized int size() {
            return markers.size();
        }

        /**
         * The two captures together; the first one's marker wins for a slot
         * in both. Their kept bytes move to it, so the two are dropped after.
         */
        public static UnreadableSessions union(UnreadableSessions a, UnreadableSessions b) {
            UnreadableSessions out = new UnreadableSessions();
            if (b != null) b.snapshot().forEach(out::put);
            if (a != null) a.snapshot().forEach(out::put);
            // The kept bytes move to the union: the two are dropped after.
            if (b != null) b.drainInto(out);
            if (a != null) a.drainInto(out);
            Boolean la = a == null ? null : a.listedState();
            Boolean lb = b == null ? null : b.listedState();
            if (la != null) out.noteListing(la);
            if (lb != null) out.noteListing(lb);
            return out;
        }

        @Override
        public String toString() {
            return "UnreadableSessions[" + size() + "]";
        }
    }

    /**
     * The revocation underneath the other forms, with the one rule for a
     * cached session this process cannot open (docs/token-cache.md).
     *
     * @param captured null for a revocation inside its bound: a session that
     *     cannot be opened is kept, recorded in {@code unreadable}, and the
     *     call fails at the end, so the revocation is tried again. Past the
     *     bound, the sessions captured at its first failure: only those
     *     sign-ins (the same marker) are removed among the ones that still
     *     cannot be opened, and a newer sign-in is kept. A capture taken
     *     while the lists could not be read deletes nothing unread; it is
     *     replaced by the first attempt that reads and fills every listing
     *     (it is changed in place), and until then the call fails.
     * @param unreadable where the sessions that could not be opened are
     *     recorded, or null
     * @return how many cached sessions were removed
     */
    public int revokeCachedSessions(String subject, String sid, String email, long createdAtOrBefore,
            UnreadableSessions captured, UnreadableSessions unreadable) {
        return revokeCachedSessions(subject, sid, email, createdAtOrBefore, captured, unreadable, null, null, null);
    }

    /**
     * The pass underneath. A capture that is not complete deletes nothing
     * this process cannot open: the pass takes a fresh capture of what is
     * unreadable now, and only a fresh capture whose every listing was read
     * and filled becomes the capture, after which deleting starts. With
     * {@code fresh} null, this pass takes its own and completes the capture
     * itself. With a holder, the caller is doing several passes: this pass
     * fills {@code fresh} and clears {@code listingsRead[0]} when it could
     * not read or fill a list, and the caller completes the capture once
     * every pass has read its lists.
     */
    private int revokeCachedSessions(String subject, String sid, String email, long createdAtOrBefore,
            UnreadableSessions captured, UnreadableSessions unreadable, UnreadableSessions fresh, boolean[] listingsRead,
            Map<String, SessionTokens> removedUnread) {
        SessionCache cache = sessions;
        java.util.Set<String> slots = new java.util.LinkedHashSet<>();
        // One pass goes on past whatever it cannot read or remove now, and
        // fails once at the end: what could be removed is, and a retry
        // finds the rest still listed.
        RuntimeException[] failure = {null};
        boolean listRead = true;
        List<String[]> lists = new ArrayList<>();
        if (text(sid)) lists.add(new String[] {SessionCache.NS_SID, sid});
        if (text(subject)) lists.add(new String[] {SessionCache.NS_SUBJECT, subject});
        else if (text(email)) lists.add(new String[] {SessionCache.NS_EMAIL, email.toLowerCase(java.util.Locale.ROOT)});
        for (String[] list : lists) {
            try {
                slots.addAll(cache.indexed(list[0], list[1]));
            } catch (RuntimeException err) {
                Caught.warn(err);
                listRead = false;
                if (failure[0] == null) failure[0] = err;
            }
        }
        if (unreadable != null) unreadable.noteListing(listRead);
        // Past the bound, a capture taken while the lists could not be read
        // holds nothing: the first listing that can be read becomes it.
        boolean filled = listRead;
        if (captured != null && !captured.listed()) {
            UnreadableSessions taking = fresh != null ? fresh : new UnreadableSessions();
            if (listRead) {
                for (String slot : slots) {
                    try {
                        String marker = cache.unreadableMarker(slot);
                        if (marker != null) taking.put(slot, marker);
                    } catch (RuntimeException err) {
                        // Not known whether it is one to capture: the listing
                        // is not complete, and is read again next time.
                        Caught.warn(err);
                        filled = false;
                        if (failure[0] == null) failure[0] = err;
                    }
                }
            }
            if (fresh == null && filled) captured.completeFrom(taking);
        }
        if (listingsRead != null && !filled) listingsRead[0] = false;
        // Past the bound, the sign-ins captured at the first failure are
        // tried even when the list that named them cannot be read now. A
        // capture that is not complete deletes nothing unread.
        Map<String, String> seen = captured == null ? null : captured.listed() ? captured.snapshot() : Map.of();
        if (seen != null) slots.addAll(seen.keySet());
        int removed = revokeSlots(cache, slots, createdAtOrBefore, seen, captured != null && captured.listed(), unreadable, failure,
                removedUnread);
        if (failure[0] != null) {
            throw new OidcError("session", "some cached sessions could not be removed now (" + removed + " were); try again",
                    failure[0]);
        }
        return removed;
    }

    /**
     * One cached session by its id, under the same rule as
     * {@link #revokeCachedSessions(String, String, String, long, UnreadableSessions, UnreadableSessions)}:
     * what a Shared Signals receiver uses for the sessions its own index
     * matched.
     *
     * @return whether it was removed
     */
    public boolean revokeCachedSession(String sessionId, long createdAtOrBefore, UnreadableSessions captured,
            UnreadableSessions unreadable) {
        if (!text(sessionId)) return false;
        SessionCache cache = sessions;
        RuntimeException[] failure = {null};
        java.util.Set<String> slots = java.util.Set.of(cache.sessionSlot(sessionId));
        Map<String, String> seen = captured == null ? null : captured.listed() ? captured.snapshot() : Map.of();
        int removed = revokeSlots(cache, slots, createdAtOrBefore, seen, captured != null && captured.listed(), unreadable, failure,
                null);
        if (failure[0] != null) throw new OidcError("session", "the cached session could not be removed now; try again", failure[0]);
        return removed > 0;
    }

    private static int revokeSlots(SessionCache cache, java.util.Set<String> slots, long createdAtOrBefore, Map<String, String> captured,
            boolean captureListed, UnreadableSessions unreadable, RuntimeException[] failure, Map<String, SessionTokens> removedUnread) {
        int removed = 0;
        Map<String, String> found = new LinkedHashMap<>();
        // Each goes out of every list it is in (its sid and email lists as
        // well as the one it was found through), so dead slots do not pile up.
        for (String slot : slots) {
            try {
                SessionCache.Revoked done = cache.revokeSlot(slot, createdAtOrBefore, captured, found, captureListed, removedUnread);
                if (done == SessionCache.Revoked.REMOVED) removed++;
                if (done == SessionCache.Revoked.UNREADABLE && failure[0] == null) {
                    failure[0] = new OidcError("session", "a cached session cannot be opened by this process yet");
                }
                if (done == SessionCache.Revoked.RETRY && failure[0] == null) {
                    failure[0] = new OidcError("session", "a cached session changed while it was being removed");
                }
            } catch (RuntimeException err) {
                // Not known whether it was one this process cannot open, so
                // what this pass captured is not a complete listing.
                Caught.warn(err);
                if (unreadable != null) unreadable.noteListing(false);
                if (failure[0] == null) failure[0] = err;
            }
        }
        if (unreadable != null) found.forEach(unreadable::put);
        return removed;
    }

    /**
     * Removes every cached session of the people the cached sessions of one
     * provider session belong to, and that provider session's sessions:
     * what a Shared Signals receiver calls for an account-wide event whose
     * subject names only a provider session. With no owner found, only
     * that provider session's sessions go. Like
     * {@link #revokeCachedSessions(String, String, String, long)}, it goes on
     * past what it cannot read or remove now and fails once at the end.
     *
     * @return how many cached sessions were removed
     */
    public int revokeCachedSessionsOfOwners(String sid, long createdAtOrBefore) {
        return revokeCachedSessionsOfOwners(sid, List.of(), createdAtOrBefore, null, null);
    }

    /**
     * As {@link #revokeCachedSessionsOfOwners(String, long)}, under the rule
     * of {@link #revokeCachedSessions(String, String, String, long, UnreadableSessions, UnreadableSessions)}.
     * An owner whose session cannot be opened here is not known yet: the
     * call fails, so the revocation is tried again and finds it then.
     *
     * @param knownOwners people the caller already knows the provider
     *     session belongs to (a receiver's own index), or empty
     */
    public int revokeCachedSessionsOfOwners(String sid, java.util.Collection<String> knownOwners, long createdAtOrBefore,
            UnreadableSessions captured, UnreadableSessions unreadable) {
        if (!text(sid)) return 0;
        SessionCache cache = sessions;
        RuntimeException failure = null;
        java.util.Set<String> owners = new java.util.LinkedHashSet<>();
        if (knownOwners != null) for (String owner : knownOwners) if (text(owner)) owners.add(owner);
        // One capture covers every pass below: it is complete only when the
        // provider session's listing and every owner's lists were read.
        boolean[] listingsRead = {true};
        UnreadableSessions fresh = captured != null && !captured.listed() ? new UnreadableSessions() : null;
        // Sessions removed earlier before their owner could be found: an
        // owner found now has every other session revoked under the cut-off.
        java.util.Set<String> resolved = new java.util.LinkedHashSet<>();
        if (captured != null) {
            captured.unresolvedSnapshot().forEach((slot, stored) -> {
                try {
                    String owner = cache.subjectOfStored(slot, stored);
                    if (text(owner)) owners.add(owner);
                    resolved.add(slot);
                } catch (CacheSeal.KeyUnavailable unavailable) {
                    // Still not known: tried again at the next retry.
                    Caught.warn(unavailable);
                }
            });
        }
        // The bytes of the captured sessions any pass removes, kept by the
        // same compare-and-set that removes each.
        Map<String, SessionTokens> removedUnread = captured != null && captured.listed() ? new LinkedHashMap<>() : null;
        try {
            for (String slot : cache.indexed(SessionCache.NS_SID, sid)) {
                try {
                    String owner = cache.subjectOf(slot);
                    if (text(owner)) owners.add(owner);
                } catch (CacheSeal.KeyUnavailable unavailable) {
                    // A session in this provider session that cannot be
                    // opened here: its owner is not known yet. The sid
                    // listing was read, so the pass below captures the slot
                    // with its marker and it does not keep the capture from
                    // completing. Until the capture is complete it is a
                    // failure, so the revocation is tried again; once it is,
                    // the slot is decided by the capture.
                    Caught.warn(unavailable);
                    if ((captured == null || !captured.listed()) && failure == null) failure = unavailable;
                } catch (RuntimeException err) {
                    // An owner not known yet: found again on redelivery.
                    Caught.warn(err);
                    listingsRead[0] = false;
                    if (unreadable != null) unreadable.noteListing(false);
                    if (failure == null) failure = err;
                }
            }
        } catch (RuntimeException err) {
            Caught.warn(err);
            listingsRead[0] = false;
            if (unreadable != null) unreadable.noteListing(false);
            if (failure == null) failure = err;
        }
        int removed = 0;
        // The provider session's own list goes with the first pass, so a
        // session whose owner is not known is still covered by the rule.
        List<String> passes = new ArrayList<>(owners);
        if (passes.isEmpty()) passes.add(null);
        boolean first = true;
        for (String owner : passes) {
            try {
                removed += revokeCachedSessions(owner, first ? sid : null, null, createdAtOrBefore, captured, unreadable,
                        fresh, listingsRead, removedUnread);
            } catch (RuntimeException err) {
                Caught.warn(err);
                if (failure == null) failure = err;
            }
            first = false;
        }
        // Every listing was read and filled: this attempt's capture becomes
        // the capture, and the next try decides by it (what it does not
        // hold is newer). Until then nothing unread is deleted.
        if (fresh != null && listingsRead[0]) captured.completeFrom(fresh);
        if (captured != null) {
            // The named session still ends; what it held is kept so its
            // owner can be found once it can be opened, and the revocation
            // stays pending until then.
            // The kept bytes cover every pass: each captured session removed
            // here is kept until its owner is found (settle gives it back).
            if (removedUnread != null) removedUnread.forEach(captured::keepUnresolved);
            if (failure == null) for (String slot : resolved) captured.settle(slot);
            if (failure == null && captured.ownersUnresolved()) {
                failure = new OidcError("session", "the owner of a removed cached session is not known yet");
            }
        }
        if (failure != null) {
            throw new OidcError("session", "some cached sessions could not be removed now (" + removed + " were); try again",
                    failure);
        }
        return removed;
    }

    public Map<String, String> tls() {
        return tlsOf(config);
    }

    public Transaction authorize() {
        return authorize(null);
    }

    public Transaction authorize(AuthorizeOptions options) {
        AuthorizeOptions opts = options == null ? new AuthorizeOptions() : options;
        String redirectUri = opts.redirectUri == null ? String.valueOf(config.get("redirectUri")) : Config.checkRedirect(opts.redirectUri, "redirectUri");
        String acrValues = text(opts.acrValues) ? opts.acrValues.trim().replaceAll("\\s+", " ") : string(config.get("acrValues"));
        String scope = opts.scope == null ? String.valueOf(config.get("scopes")) : opts.scope;
        String state = Codec.randomToken();
        String nonce = Codec.randomToken();
        String verifier = Codec.randomToken();
        Map<String, String> params = new LinkedHashMap<>();
        params.put("response_type", "code");
        params.put("client_id", String.valueOf(config.get("clientId")));
        params.put("redirect_uri", redirectUri);
        params.put("scope", scope);
        params.put("state", state);
        params.put("nonce", nonce);
        params.put("code_challenge", Codec.codeChallengeS256(verifier));
        params.put("code_challenge_method", "S256");
        if (text(opts.prompt)) params.put("prompt", opts.prompt);
        if (text(opts.loginHint)) params.put("login_hint", opts.loginHint);
        if (opts.maxAge != null) params.put("max_age", String.valueOf(opts.maxAge));
        if (text(acrValues)) params.put("acr_values", acrValues);
        if (dpop != null) params.put("dpop_jkt", dpop.thumbprint());
        Transaction transaction = new Transaction();
        transaction.state = state;
        transaction.nonce = nonce;
        transaction.codeVerifier = verifier;
        transaction.redirectUri = redirectUri;
        transaction.maxAge = opts.maxAge;
        transaction.expectedSub = text(opts.expectedSub) ? opts.expectedSub : null;
        transaction.acrValues = text(acrValues) ? acrValues : null;
        String par = string(metadata.get("pushed_authorization_request_endpoint"));
        String mode = String.valueOf(config.get("par"));
        boolean required = metadata.get("require_pushed_authorization_requests") == Boolean.TRUE;
        boolean usePar = "always".equals(mode) || ("auto".equals(mode) && (par != null || required));
        if (usePar && par == null) {
            throw new OidcError("discovery", "pushed authorization requests are required, and the provider has no pushed authorization endpoint");
        }
        if (usePar && par != null) {
            Map<String, Object> pushed = form(par, params);
            Object requestUri = pushed.get("request_uri");
            if (!(requestUri instanceof String uri) || uri.isEmpty()) {
                throw new OidcError("protocol", "the pushed authorization response has no request_uri");
            }
            transaction.url = withQuery(String.valueOf(metadata.get("authorization_endpoint")), Map.of(
                    "client_id", String.valueOf(config.get("clientId")),
                    "request_uri", uri));
            return transaction;
        }
        transaction.url = withQuery(String.valueOf(metadata.get("authorization_endpoint")), params);
        return transaction;
    }

    /**
     * Completes a sign-in and keeps its tokens in the session cache under a
     * new random handle, returned as {@link Login#sessionId}.
     *
     * @param callback the query parameters of the redirect back
     * @param transaction the transaction {@link #authorize()} returned
     * @return the sign-in
     */
    public Login complete(Map<String, ?> callback, Transaction transaction) {
        return complete(callback, transaction, null);
    }

    /**
     * Completes a sign-in and keeps its tokens in the session cache under the
     * application's session identifier.
     *
     * @param callback the query parameters of the redirect back
     * @param transaction the transaction {@link #authorize()} returned
     * @param sessionId the application's session identifier, or null for a
     *        new random handle
     * @return the sign-in; {@link Login#sessionId} names its cache entry
     */
    public Login complete(Map<String, ?> callback, Transaction transaction, String sessionId) {
        for (String name : FRONT) {
            if (has(callback, name)) {
                throw new OidcError("validation", name + " was returned on the redirect, and a code-flow client refuses it");
            }
        }
        if (has(callback, "error")) {
            String description = value(callback, "error_description");
            String error = value(callback, "error");
            String message = description == null ? error : error + ": " + description;
            throw new OidcError("protocol", message, null, error);
        }
        String state = value(callback, "state") == null ? "" : value(callback, "state");
        if (transaction == null || !text(transaction.state) || !same(state, transaction.state)) {
            throw new OidcError("validation", "the callback state does not match this sign-in");
        }
        if (callback != null && callback.containsKey("iss") && callback.get("iss") != null && !String.valueOf(metadata.get("issuer")).equals(String.valueOf(callback.get("iss")))) {
            throw new OidcError("validation", "iss mismatch in the callback: " + callback.get("iss"));
        }
        if ((callback == null || !callback.containsKey("iss") || callback.get("iss") == null)
                && metadata.get("authorization_response_iss_parameter_supported") == Boolean.TRUE) {
            throw new OidcError("validation", "iss is missing from the callback, and the provider requires it");
        }
        String code = value(callback, "code");
        if (code == null || code.isEmpty()) throw new OidcError("validation", "the callback has no code");
        rememberCode(code);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grant_type", "authorization_code");
        body.put("code", code);
        body.put("redirect_uri", transaction.redirectUri);
        body.put("code_verifier", transaction.codeVerifier);
        Map<String, Object> tokens = token(body);
        if (!(tokens.get("id_token") instanceof String)) throw new OidcError("protocol", "the token response has no id_token");
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("nonce", transaction.nonce);
        extra.put("accessToken", tokens.get("access_token"));
        extra.put("code", code);
        if (transaction.maxAge != null) extra.put("maxAge", transaction.maxAge);
        Map<String, Object> claims = idToken(String.valueOf(tokens.get("id_token")), extra);
        if (text(transaction.expectedSub) && !transaction.expectedSub.equals(claims.get("sub"))) {
            throw new OidcError("validation", "the provider signed in a different account from the one requested");
        }
        if (text(transaction.acrValues)) {
            List<String> requested = List.of(transaction.acrValues.trim().split("\\s+"));
            if (!(claims.get("acr") instanceof String acr) || acr.isEmpty()) {
                throw new OidcError("validation", "acr_values was requested and the ID token has no acr");
            }
            if (!requested.contains(acr)) {
                throw new OidcError("validation", "the ID token acr " + acr + " is not one of the requested values (" + transaction.acrValues + ")");
            }
        }
        Login login = loginFrom(tokens, claims);
        login.sessionId = text(sessionId) ? sessionId : Codec.randomToken();
        SessionCache cache = sessions;
        // Only a verified email is listed: an unverified one names nobody, and
        // a revocation by email must not reach a session that merely claimed it.
        String email = login.email == null || !Boolean.TRUE.equals(claims.get("email_verified"))
                ? null : login.email.toLowerCase(java.util.Locale.ROOT);
        // The index a Shared Signals event is matched against is in the
        // store, so whichever process receives the event finds the session.
        keepSession(cache, login.sessionId, sessionTokens(login), login.subject, login.sid, email, true);
        return login;
    }

    /**
     * A valid access token for a session in the cache: the cached one while
     * it has more than 30 seconds left, otherwise one obtained with the
     * refresh token (with a DPoP proof when DPoP is in use), and the cache is
     * updated. A failed refresh removes the entry and is refused.
     *
     * @param sessionId the session identifier given to, or returned by,
     *        {@link #complete(Map, Transaction, String)}
     * @return the access token and its type
     */
    public Credentials sessionAccessToken(String sessionId) {
        if (!text(sessionId)) throw new OidcError("session", "there is no session identifier");
        SessionCache cache = sessions;
        SessionCache.Entry entry = cache.read(sessionId);
        if (entry == null) throw new OidcError("session", "there are no tokens for this session");
        if (fresh(entry.tokens())) return credentialsOf(entry.tokens());
        // Single-flight: the first caller refreshes, the others wait for its
        // answer. A caller that arrives just after it finished starts a new
        // one, which finds the fresh entry on its re-read and asks nothing.
        java.util.concurrent.CompletableFuture<Credentials> mine = new java.util.concurrent.CompletableFuture<>();
        java.util.concurrent.CompletableFuture<Credentials> running = refreshing.putIfAbsent(entry.slot(), mine);
        if (running != null) return awaitRefresh(running);
        try {
            Credentials out = refreshSession(cache, sessionId);
            mine.complete(out);
            return out;
        } catch (RuntimeException err) {
            mine.completeExceptionally(err);
            throw err;
        } finally {
            refreshing.remove(entry.slot(), mine);
        }
    }

    private static Credentials awaitRefresh(java.util.concurrent.CompletableFuture<Credentials> running) {
        try {
            return running.join();
        } catch (java.util.concurrent.CompletionException err) {
            if (err.getCause() instanceof OidcError oidc) {
                throw new OidcError(oidc.code, oidc.getMessage(), oidc, oidc.oauthError);
            }
            throw new OidcError("session", "the session's refresh failed", err.getCause());
        }
    }

    private static boolean fresh(SessionTokens tokens) {
        return tokens.expiresAt() == 0 || tokens.expiresAt() - System.currentTimeMillis() > SESSION_TOKEN_MARGIN_MS;
    }

    /**
     * One refresh of a session, written back by compare-and-set against the
     * entry it read: a session removed meanwhile (signed out, revoked) stays
     * removed, and a rotation by another process wins over this one.
     */
    private Credentials refreshSession(SessionCache cache, String sessionId) {
        SessionCache.Entry entry = cache.read(sessionId);
        if (entry == null) throw new OidcError("session", "there are no tokens for this session");
        SessionTokens cached = entry.tokens();
        if (fresh(cached)) return credentialsOf(cached);
        if (!text(cached.refreshToken())) {
            cache.removeIfUnchangedAndUnlist(entry);
            throw new OidcError("session", "the session's access token has expired and there is no refresh token");
        }
        Login previous = new Login();
        previous.subject = cached.subject();
        previous.idToken = cached.idToken();
        previous.claims = new LinkedHashMap<>(Map.of("sub", cached.subject()));
        Login refreshed;
        try {
            refreshed = refresh(cached.refreshToken(), previous);
        } catch (OidcError err) {
            Caught.error(err);
            if ("invalid_grant".equals(err.oauthError)) {
                // Our refresh token may already have been rotated by another
                // process sharing the store: use what it wrote.
                SessionCache.Entry now = cache.read(sessionId);
                if (now != null && !now.stored().equals(entry.stored()) && fresh(now.tokens())) {
                    return credentialsOf(now.tokens());
                }
            }
            cache.removeIfUnchangedAndUnlist(entry);
            throw new OidcError("session", "the session's refresh was refused: " + err.getMessage(), err, err.oauthError);
        }
        SessionTokens next = sessionTokens(refreshed);
        if (cache.replace(entry, next)) return credentialsOf(next);
        SessionCache.Entry now = cache.read(sessionId);
        if (now == null) throw new OidcError("session", "the session ended while its tokens were refreshed");
        if (fresh(now.tokens())) return credentialsOf(now.tokens());
        throw new OidcError("session", "the session changed while its tokens were refreshed");
    }

    /**
     * Removes a session's tokens from the cache: on sign-out, and when a CAEP
     * {@code session-revoked} event ends the session. A refresh running at
     * the same time cannot put them back: it writes by compare-and-set.
     *
     * @param sessionId the session identifier
     */
    public void removeSession(String sessionId) {
        if (!text(sessionId)) return;
        sessions.remove(sessionId);
    }

    private static SessionTokens sessionTokens(Login login) {
        return new SessionTokens(login.subject, login.accessToken, login.tokenType, login.refreshToken, login.idToken,
                login.expiresAt == null ? 0 : login.expiresAt.getTime(), login.scope);
    }

    private static Credentials credentialsOf(SessionTokens tokens) {
        Credentials out = new Credentials();
        out.accessToken = tokens.accessToken();
        out.tokenType = tokens.tokenType();
        out.expiresAt = tokens.expiresAt() == 0 ? null : new Date(tokens.expiresAt());
        out.scope = tokens.scope();
        return out;
    }

    public Login refresh(String refreshToken, Login previous) {
        return refresh(refreshToken, null, previous);
    }

    public Login refresh(String refreshToken, String scope, Login previous) {
        if (!text(refreshToken)) throw new OidcError("protocol", "there is no refresh token");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grant_type", "refresh_token");
        body.put("refresh_token", refreshToken);
        if (text(scope)) body.put("scope", scope);
        Map<String, Object> tokens = token(copy(body));
        Map<String, Object> claims = previous == null ? null : previous.claims;
        String idToken = tokens.get("id_token") instanceof String signed ? signed : previous == null ? null : previous.idToken;
        if (tokens.get("id_token") instanceof String) {
            if (previous == null) {
                throw new OidcError("validation", "the refresh returned an ID token and there is no previous sign-in to check it against");
            }
            Map<String, Object> extra = new LinkedHashMap<>();
            extra.put("accessToken", tokens.get("access_token"));
            extra.put("previousSub", previous.subject);
            claims = idToken(String.valueOf(tokens.get("id_token")), extra);
            idToken = String.valueOf(tokens.get("id_token"));
        }
        if (claims == null || !text(idToken) || (previous == null && !(tokens.get("id_token") instanceof String))) {
            throw new OidcError("protocol", "the refresh returned no ID token and no previous sign-in was given");
        }
        Map<String, Object> merged = new LinkedHashMap<>(tokens);
        merged.put("refresh_token", tokens.get("refresh_token") instanceof String rotated ? rotated : refreshToken);
        merged.put("id_token", idToken);
        return loginFrom(merged, claims);
    }

    public Credentials clientCredentials() {
        return clientCredentials("ssf.manage");
    }

    public Credentials clientCredentials(String scope) {
        long now = System.currentTimeMillis();
        CachedCredentials cached = clientCredentials;
        if (cached != null && cached.scope.equals(scope) && cached.until > now) {
            return cached.token;
        }
        // Single-flight: the callers that found no usable token wait here, and
        // all but the first find the token the first one obtained.
        synchronized (clientCredentialsLock) {
            now = System.currentTimeMillis();
            cached = clientCredentials;
            if (cached != null && cached.scope.equals(scope) && cached.until > now) {
                return cached.token;
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("grant_type", "client_credentials");
            body.put("scope", scope);
            Credentials minted = credentialsFrom(token(body));
            long until = minted.expiresAt != null ? minted.expiresAt.getTime() - 30_000 : now + 60_000;
            clientCredentials = new CachedCredentials(scope, minted, until);
            return minted;
        }
    }

    /**
     * Calls UserInfo with an access token this relying party obtained (a DPoP
     * token when DPoP is in use, otherwise a Bearer token).
     *
     * @param accessToken the access token
     * @param expectedSub the ID token's subject
     * @return the claims
     */
    public Map<String, Object> userinfo(String accessToken, String expectedSub) {
        return userinfo(accessToken, dpop != null ? "DPoP" : "Bearer", expectedSub);
    }

    /**
     * Calls UserInfo. A DPoP token is presented with a proof that carries
     * {@code ath}.
     *
     * @param accessToken the access token
     * @param tokenType the token's type, {@code DPoP} or {@code Bearer}
     * @param expectedSub the ID token's subject
     * @return the claims
     */
    public Map<String, Object> userinfo(String accessToken, String tokenType, String expectedSub) {
        if (!text(expectedSub)) throw new OidcError("validation", "userinfo needs the subject to check the response against");
        if (!text(metadata.get("userinfo_endpoint"))) throw new OidcError("discovery", "the provider has no userinfo_endpoint");
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("accept", "application/json, application/jwt");
        Http.Result answer = resource("GET", String.valueOf(metadata.get("userinfo_endpoint")), headers, null, accessToken, tokenType);
        if (answer.status() == 401) throw new OidcError("protocol", "userinfo refused the access token", null, "invalid_token");
        if (answer.status() != 200) throw new OidcError("protocol", "userinfo answered " + answer.status());
        Map<String, Object> claims;
        if (answer.contentType().contains("application/jwt")) {
            Map<String, Object> extra = new LinkedHashMap<>();
            extra.put("algorithms", algorithms);
            extra.put("requireTypAndAtHash", false);
            String body = answer.body().strip();
            claims = idToken(Jwe.isJwe(body) ? decrypted(body) : body, extra);
        } else {
            Object body;
            try {
                body = Jsons.read(answer.body());
            } catch (Exception err) {
                Caught.error(err);
                throw new OidcError("protocol", "userinfo did not answer JSON", err);
            }
            claims = Jsons.map(body);
            if (claims == null) throw new OidcError("validation", "userinfo did not answer a JSON object");
        }
        if (!expectedSub.equals(claims.get("sub"))) throw new OidcError("validation", "userinfo sub does not match the ID token sub");
        return claims;
    }

    /**
     * Sends one request to a resource server with an access token. A DPoP
     * token goes as {@code Authorization: DPoP} with a proof carrying
     * {@code ath}; a 401 whose {@code WWW-Authenticate} names
     * {@code use_dpop_nonce} is retried once with the nonce the response gave.
     *
     * @param method the HTTP method
     * @param url the URL
     * @param headers request headers, or null
     * @param body the body, or null
     * @param accessToken the access token
     * @param tokenType the token's type, {@code DPoP} or {@code Bearer}
     * @return the answer
     */
    public Http.Result resource(String method, String url, Map<String, String> headers, byte[] body, String accessToken, String tokenType) {
        boolean bound = "dpop".equalsIgnoreCase(tokenType);
        if (bound && dpop == null) throw new OidcError("protocol", "a DPoP token needs a DPoP key, and this relying party does not use DPoP");
        Http.Result answer = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            Map<String, String> sent = new LinkedHashMap<>();
            if (headers != null) sent.putAll(headers);
            sent.keySet().removeIf(name -> "authorization".equalsIgnoreCase(name) || "dpop".equalsIgnoreCase(name));
            if (bound) {
                sent.put("authorization", "DPoP " + accessToken);
                sent.put("dpop", dpop.proof(method, url, accessToken));
            } else {
                sent.put("authorization", "Bearer " + accessToken);
            }
            answer = Http.send(url, method, sent, body, tls(), "protocol");
            if (!bound) return answer;
            String nonce = answer.header("dpop-nonce");
            dpop.rememberNonce(url, nonce);
            String challenge = answer.header("www-authenticate");
            boolean askedForNonce = answer.status() == 401 && challenge != null
                    && challenge.toLowerCase(java.util.Locale.ROOT).startsWith("dpop")
                    && challenge.contains("use_dpop_nonce");
            if (!askedForNonce || !text(nonce)) return answer;
        }
        return answer;
    }

    /**
     * A transport for the Shared Signals receiver: every call to the
     * transmitter presents a client credentials token for the scope, with a
     * DPoP proof when the token is DPoP-bound. A 401 that is not a nonce
     * challenge drops the cached client credentials token.
     *
     * @param scope the client credentials scope, usually {@code ssf.manage}
     * @return the transport
     */
    public SignalsReceiver.Transport transmitterTransport(String scope) {
        return (method, url, headers, body) -> {
            Credentials token = clientCredentials(scope);
            Http.Result answer = resource(method, url, headers, body, token.accessToken, token.tokenType);
            if (answer.status() == 401) clientCredentials = null;
            return answer;
        };
    }

    public String endSessionUrl(String idToken, String state) {
        return endSessionUrl(idToken, null, state, null);
    }

    public String endSessionUrl(String idToken, String postLogoutRedirectUri, String state, String logoutHint) {
        if (!text(metadata.get("end_session_endpoint"))) return null;
        String redirect = text(postLogoutRedirectUri) ? postLogoutRedirectUri : string(config.get("postLogoutRedirectUri"));
        Map<String, String> query = new LinkedHashMap<>();
        if (text(idToken)) query.put("id_token_hint", idToken);
        if (text(redirect)) query.put("post_logout_redirect_uri", redirect);
        query.put("client_id", String.valueOf(config.get("clientId")));
        if (text(logoutHint)) query.put("logout_hint", logoutHint);
        if (text(state)) query.put("state", state);
        return withQuery(String.valueOf(metadata.get("end_session_endpoint")), query);
    }

    /**
     * A nested JWT (signed, then encrypted to this client): the inner JWS, which the
     * caller then verifies like any signed token. Refused when no decryption key is
     * configured.
     */
    private String decrypted(String token) {
        if (decryptionKeys.isEmpty()) {
            throw new OidcError("validation", "the provider sent an encrypted token, and no decryptionKeys are configured");
        }
        return Jwe.decryptNested(token, decryptionKeys, config.get("allowCbcJwe") == Boolean.TRUE);
    }

    /**
     * The public halves of the configured decryption keys, as a JWK Set to register
     * with the provider (in the client's {@code jwks}, or served at its {@code jwks_uri}).
     *
     * @return {@code {"keys":[...]}}; empty when no decryption keys are configured
     */
    public Map<String, Object> encryptionJwks() {
        List<Object> keys = new ArrayList<>();
        for (Map<String, Object> key : decryptionKeys) keys.add(Jwe.publicJwk(key));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keys", keys);
        return out;
    }

    private Map<String, Object> idToken(String token, Map<String, Object> extra) {
        if (Jwe.isJwe(token)) token = decrypted(token);
        Map<String, Object> checks = new LinkedHashMap<>();
        checks.put("issuer", metadata.get("issuer"));
        checks.put("clientId", config.get("clientId"));
        checks.put("algorithms", extra.get("algorithms") == null ? algorithms : extra.get("algorithms"));
        List<Map<String, Object>> keysUsed = keys();
        checks.put("jwks", keysUsed);
        checks.put("clockToleranceSec", config.get("clockToleranceSec"));
        checks.put("maxIdTokenAgeSec", config.get("maxIdTokenAgeSec"));
        checks.put("requireTypAndAtHash", config.get("requireIdTokenTypAndAtHash") != Boolean.FALSE);
        if (text(config.get("clientSecret"))) checks.put("clientSecret", config.get("clientSecret"));
        for (Map.Entry<String, Object> entry : extra.entrySet()) {
            if (!"algorithms".equals(entry.getKey())) checks.put(entry.getKey(), entry.getValue());
        }
        if (extra.get("requireTypAndAtHash") == Boolean.FALSE) checks.put("requireTypAndAtHash", false);
        try {
            return IdToken.validate(token, checks);
        } catch (OidcError err) {
            if (!"signature".equals(err.code)) throw err;
            checks.put("jwks", refreshKeys(keysUsed));
            return IdToken.validate(token, checks);
        }
    }

    /** The cached keys, fetched once when there are none. */
    private List<Map<String, Object>> keys() {
        List<Map<String, Object>> current = jwks;
        if (current != null) return current;
        synchronized (jwksLock) {
            if (jwks == null) jwks = List.copyOf(IdToken.fetchJwks(String.valueOf(metadata.get("jwks_uri")), tls()));
            return jwks;
        }
    }

    /**
     * Fetches the keys again because {@code stale} did not verify a
     * signature, unless another thread already replaced {@code stale}: then
     * its keys are used, and the provider is asked once, not once per thread.
     */
    private List<Map<String, Object>> refreshKeys(List<Map<String, Object>> stale) {
        synchronized (jwksLock) {
            if (jwks != null && jwks != stale) return jwks;
            jwks = List.copyOf(IdToken.fetchJwks(String.valueOf(metadata.get("jwks_uri")), tls()));
            return jwks;
        }
    }

    private Map<String, Object> copy(Map<String, ?> body) {
        return new LinkedHashMap<>(body);
    }

    private Map<String, Object> token(Map<String, ?> body) {
        Map<String, Object> parsed = form(String.valueOf(metadata.get("token_endpoint")), body);
        if (!(parsed.get("access_token") instanceof String access) || access.isEmpty()) {
            throw new OidcError("protocol", "the token response has no access_token");
        }
        if (!(parsed.get("token_type") instanceof String tokenType) || tokenType.isEmpty()) {
            throw new OidcError("protocol", "the token response has no token_type");
        }
        if (dpop != null && !"dpop".equalsIgnoreCase(tokenType)) {
            throw new OidcError("protocol", "the token request carried a DPoP proof and the token_type is " + tokenType + ", not DPoP");
        }
        if (dpop == null && !"bearer".equalsIgnoreCase(tokenType)) {
            throw new OidcError("protocol", "the token request carried no DPoP proof and the token_type is " + tokenType + ", not Bearer");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("access_token", access);
        out.put("token_type", tokenType);
        if (parsed.get("id_token") instanceof String id) out.put("id_token", Jwe.isJwe(id) ? decrypted(id) : id);
        if (parsed.get("refresh_token") instanceof String refresh) out.put("refresh_token", refresh);
        if (parsed.get("expires_in") instanceof Number expires) out.put("expires_in", expires);
        if (parsed.get("scope") instanceof String scope) out.put("scope", scope);
        return out;
    }

    private Map<String, Object> form(String url, Map<String, ?> body) {
        Http.Result answer = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("accept", "application/json");
            headers.put("content-type", "application/x-www-form-urlencoded");
            Map<String, Object> fields = new LinkedHashMap<>(body);
            ClientAuth.apply(config, key, assertionAlg, fields, headers, String.valueOf(metadata.get("issuer")));
            if (dpop != null) headers.put("dpop", dpop.proof("POST", url, null));
            answer = Http.send(url, "POST", headers, Codec.formBody(fields).getBytes(StandardCharsets.UTF_8), tls(), "protocol");
            if (dpop == null) break;
            String nonce = answer.header("dpop-nonce");
            dpop.rememberNonce(url, nonce);
            if (answer.status() != 400 || !text(nonce) || !answer.body().contains("use_dpop_nonce")) break;
            Map<String, Object> problem;
            try {
                problem = Jsons.map(Jsons.read(answer.body()));
            } catch (Exception err) {
                Caught.warn(err);
                problem = null;
            }
            if (problem == null || !"use_dpop_nonce".equals(problem.get("error"))) break;
        }
        Object parsed;
        try {
            parsed = answer.body() == null || answer.body().isEmpty() ? Map.of() : Jsons.read(answer.body());
        } catch (Exception err) {
            Caught.error(err);
            throw new OidcError("protocol", url + " answered " + answer.status() + " with no JSON", err);
        }
        Map<String, Object> doc = Jsons.map(parsed);
        if (doc == null) doc = new LinkedHashMap<>();
        if (answer.status() != 200 && answer.status() != 201) {
            String oauth = doc.get("error") instanceof String text ? text : null;
            String description = doc.get("error_description") instanceof String text ? text : "";
            String message = url + " answered " + answer.status();
            if (oauth != null) message += ": " + oauth;
            if (!description.isEmpty()) message += ": " + description;
            throw new OidcError("protocol", message, null, oauth);
        }
        return doc;
    }

    private void rememberCode(String code) {
        long now = System.currentTimeMillis() / 1000;
        long cutoff = now - 10 * 60;
        synchronized (usedCodes) {
            usedCodes.entrySet().removeIf(entry -> entry.getValue() < cutoff);
            String digest = Codec.hex(Codec.sha256(code.getBytes(StandardCharsets.UTF_8)));
            if (usedCodes.containsKey(digest)) throw new OidcError("validation", "this authorization code was already used");
            usedCodes.put(digest, now);
        }
    }

    private static Login loginFrom(Map<String, Object> tokens, Map<String, Object> claims) {
        Login login = new Login();
        login.subject = String.valueOf(claims.get("sub"));
        login.issuer = String.valueOf(claims.get("iss"));
        login.claims = claims;
        login.accessToken = String.valueOf(tokens.get("access_token"));
        login.idToken = tokens.get("id_token") instanceof String id ? id : "";
        login.tokenType = String.valueOf(tokens.get("token_type"));
        login.email = claim(claims, "email");
        login.name = claim(claims, "name");
        login.preferredUsername = claim(claims, "preferred_username");
        login.sid = claim(claims, "sid");
        login.acr = claim(claims, "acr");
        if (tokens.get("refresh_token") instanceof String refresh) login.refreshToken = refresh;
        if (tokens.get("expires_in") instanceof Number expires) {
            login.expiresAt = new Date(System.currentTimeMillis() + (long) (expires.doubleValue() * 1000));
        }
        if (tokens.get("scope") instanceof String scope) login.scope = scope;
        return login;
    }

    private static Credentials credentialsFrom(Map<String, Object> tokens) {
        Credentials out = new Credentials();
        out.accessToken = String.valueOf(tokens.get("access_token"));
        out.tokenType = String.valueOf(tokens.get("token_type"));
        if (tokens.get("expires_in") instanceof Number expires) {
            out.expiresAt = new Date(System.currentTimeMillis() + (long) (expires.doubleValue() * 1000));
        }
        if (tokens.get("scope") instanceof String scope) out.scope = scope;
        return out;
    }

    private static String withQuery(String base, Map<String, String> params) {
        URI uri = URI.create(base);
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        return uri.getScheme() + "://" + uri.getRawAuthority() + path + "?" + Codec.formBody(params);
    }

    private static Map<String, String> tlsOf(Map<String, Object> config) {
        if (!text(config.get("tlsCa"))) return Map.of();
        return Map.of("ca", String.valueOf(config.get("tlsCa")));
    }

    private static String claim(Map<String, Object> claims, String name) {
        return claims.get(name) instanceof String text && !text.isEmpty() ? text : null;
    }

    private static boolean has(Map<String, ?> query, String name) {
        return query != null && query.containsKey(name) && query.get(name) != null;
    }

    private static String value(Map<String, ?> query, String name) {
        if (!has(query, name)) return null;
        return String.valueOf(query.get(name));
    }

    private static boolean same(String left, String right) {
        if (left == null || right == null) return false;
        return MessageDigest.isEqual(left.getBytes(StandardCharsets.UTF_8), right.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean text(Object value) {
        return value instanceof String text && !text.isEmpty();
    }

    private static String string(Object value) {
        return value instanceof String text && !text.isEmpty() ? text : null;
    }

    private static List<String> strings(Object value) {
        List<String> out = new ArrayList<>();
        if (value instanceof List<?> items) for (Object item : items) out.add(String.valueOf(item));
        return out;
    }

    private static List<?> list(Object value) {
        return value instanceof List<?> items ? items : List.of();
    }

    public static class Transaction {
        public String url;
        public String state;
        public String nonce;
        public String codeVerifier;
        public String redirectUri;
        public Integer maxAge;
        public String expectedSub;
        /** The requested {@code acr_values} (space-separated), or null; the ID token's {@code acr} must be one of them. */
        public String acrValues;

        /** Never prints the state, nonce or code verifier. */
        @Override
        public String toString() {
            return "Transaction[redirectUri=" + redirectUri + ", state=<redacted>, nonce=<redacted>, codeVerifier=<redacted>]";
        }
    }

    public static class AuthorizeOptions {
        public String redirectUri;
        public String scope;
        public String prompt;
        public String loginHint;
        public Integer maxAge;
        public String acrValues;
        public String expectedSub;
    }

    public static class Login {
        public String subject;
        public String issuer;
        public Map<String, Object> claims;
        public String accessToken;
        public String idToken;
        public String tokenType;
        public String email;
        public String name;
        public String preferredUsername;
        public String sid;
        /** The ID token's {@code acr}, or null. */
        public String acr;
        /** The session cache handle this sign-in's tokens are kept under. */
        public String sessionId;
        public String refreshToken;
        public Date expiresAt;
        public String scope;

        /** Never prints a token or the session handle. */
        @Override
        public String toString() {
            return "Login[subject=" + subject + ", issuer=" + issuer + ", tokenType=" + tokenType
                    + ", accessToken=" + Redact.of(accessToken) + ", idToken=" + Redact.of(idToken)
                    + ", refreshToken=" + Redact.of(refreshToken) + ", sessionId=" + Redact.of(sessionId)
                    + ", expiresAt=" + expiresAt + ", scope=" + scope + "]";
        }
    }

    public static class Credentials {
        public String accessToken;
        public String tokenType;
        public Date expiresAt;
        public String scope;

        /** Never prints the access token. */
        @Override
        public String toString() {
            return "Credentials[tokenType=" + tokenType + ", accessToken=" + Redact.of(accessToken)
                    + ", expiresAt=" + expiresAt + ", scope=" + scope + "]";
        }
    }

    private record CachedCredentials(String scope, Credentials token, long until) {
        @Override
        public String toString() {
            return "CachedCredentials[scope=" + scope + ", token=" + token + ", until=" + until + "]";
        }
    }

    @Override
    public String toString() {
        return "RelyingParty[issuer=" + metadata.get("issuer") + ", clientId=" + config.get("clientId") + "]";
    }
}
