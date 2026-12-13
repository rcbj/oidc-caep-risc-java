# oidc-caep-risc

A confidential OpenID Connect relying party for a traditional Java application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused. JSON Web Signature and JWE use the JDK (JCA) and Bouncy Castle's lightweight API ([signature algorithms](#signature-algorithms), [encryption algorithms](#encryption-algorithms)). This library does not wrap an OpenID Connect framework.

JSON configuration keys are the same names the Node library `oidc-caep-risc-nodejs` reads. `signals` omitted or `true` keeps CAEP and RISC on. `signals: false` does not start the receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the scope list after the default scopes are applied. `DEFAULT_SCOPES` still names those two scopes. The shipped demo leaves `signals` on (the key is omitted).

The license is MIT. `develop` may be ahead of `main`. A pull request merged into `main` publishes the library (`library/` only; the demo never) to Maven Central after the test workflow succeeds on that commit. A direct push does not. `publish.yml` runs `mvn -Prelease -f library/pom.xml deploy` in the Maven container: the `release` profile adds the sources and javadoc jars, a GPG signature on every file, and the Central publishing plugin, which uploads, publishes and waits until the release is live. Maven Central has no trusted publishing, so the job uses four repository secrets: `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD` (a Central Portal user token) and `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` (the release signing key, whose public half is on a public key server). A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `-Dcentral.skipPublishing=true` builds and signs everything and uploads nothing.

## Usage

Java 17. Group `com.iyasec`, artifact `oidc-caep-risc`, version `0.2.0`.

```java
RelyingParty rp = RelyingParty.fromFile("oidc.json");
RelyingParty.Transaction request = rp.authorize();
// redirect the browser to request.url; keep state, nonce, and codeVerifier
RelyingParty.Login who = rp.complete(query, request);
```

Tokens stay in this process. Keep the transaction until the browser returns.

## Settings and defaults

These defaults and checks apply whether the relying party is created from a file (`RelyingParty.fromFile`, `Config.resolveConfig`) or directly from a map (`RelyingParty.create`, which runs `Config.normalize`). The same JSON keys and defaults are used by the six sibling libraries.

| Key | Default | Meaning |
|---|---|---|
| `par` | `auto` | `auto` pushes the authorization request when the provider has a pushed authorization endpoint, and always when it sets `require_pushed_authorization_requests`. `always` fails at creation without the endpoint. `never` fails at creation when the provider requires PAR. |
| `dpop` | `auto` | RFC 9449. `auto` uses DPoP when the provider's `dpop_signing_alg_values_supported` lists an algorithm the DPoP key signs (`ES256` for the generated key, or `dpopAlg`). `always` fails at creation otherwise. `never` sends no proofs. |
| `dpopKey` | unset | The DPoP private key: PKCS#8 PEM of any [signing key type](#signed-by-the-library), SEC 1 PEM (EC), or a private JWK (a JSON object or its text; AKP keys and composites included), as the value itself, `file:<path>`, `env:<NAME>` or a path. Unset, a key is generated when the relying party is created and held in memory only. Name one when several processes share sessions. |
| `dpopAlg` | unset | The DPoP proof algorithm. It must fit the key and be in the provider's `dpop_signing_alg_values_supported`. Unset: `ES256` for a generated key, else the first of the key's algorithms the provider lists. A generated key is made for `dpopAlg`. |
| `privateKey` / `privateKeyAlg` / `privateKeyKid` | unset | The `private_key_jwt` key (as `dpopKey`), the assertion algorithm and an optional header `kid`. `privateKeyAlg` must fit the key and, when the provider publishes `token_endpoint_auth_signing_alg_values_supported`, be in it; unset, the key's first algorithm the provider lists (`RS256` for RSA). |
| `decryptionKeys` | unset | The client's private JWE decryption keys: a JWK Set, a list of JWKs, or `file:<path>`/`env:<NAME>`/a path to one. Each must fit an [accepted key management algorithm](#encryption-algorithms); RSA keys are 2048 bits or more. Unset, an encrypted ID Token or UserInfo response is refused. |
| `allowCbcJwe` | `false` | Accept `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512` content encryption (iya-sts's `crypto.allowCbcJwe`). Off, only the GCM encs are accepted. |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithms accepted, narrowed to the ones the provider advertises: any of the [signature algorithms](#signature-algorithms). `none` is refused. A symmetric algorithm (HS256, HS384, HS512) is accepted only when it is named here, and then the client secret must be at least as long as the hash ([signature algorithms](#signature-algorithms)). |
| `idTokenSignedResponseAlg` | unset | One pinned algorithm. It must be advertised, and it replaces the list above. |
| `requireIdTokenTypAndAtHash` | `true` | The ID token header must carry `typ` `JWT` or `application/jwt`, and when the token response has an access token the ID token must carry a matching `at_hash`. `false` checks both only when present. |
| `acrValues` | unset | `acr_values` for every authorization request (a string or a list). `AuthorizeOptions.acrValues` overrides it per request. |
| `clockToleranceSec` | 30 | Clock skew allowed on `exp`, `nbf` and `iat`. An `iat` more than this far in the future is refused. |
| `maxIdTokenAgeSec` | 600 | The oldest `iat` accepted. |

`redirectUri`, `postLogoutRedirectUri` and a per-request `AuthorizeOptions.redirectUri` must be https, or http on a loopback host (`localhost`, `127.0.0.1`, `[::1]`). `allowInsecure` does not relax this rule; it still allows an http provider.

## DPoP

When DPoP is in use, a proof (`typ` `dpop+jwt`, `alg` the key's algorithm, the public `jwk`, `jti`, `htm`, `htu` without query or fragment, `iat`) goes on the PAR request and on every token request (code, refresh and client credentials). The authorization request carries `dpop_jkt`, in the PAR body when PAR is used. The token response's `token_type` must be `DPoP`; without DPoP it must be `Bearer`; a mismatch is refused.

A DPoP token is presented as `Authorization: DPoP` with a proof that carries `ath`: `userinfo(accessToken, tokenType, sub)`, `resource(method, url, headers, body, accessToken, tokenType)`, and every call the Shared Signals receiver makes through `transmitterTransport(scope)`. A 400 `use_dpop_nonce` from the authorization server, or a 401 whose `WWW-Authenticate` is `DPoP error="use_dpop_nonce"` from a resource server, is retried once with the `DPoP-Nonce` it gave. The latest nonce is kept per server origin and sent on the next proof.

```java
SignalsReceiver receiver = SignalsReceiver.builder(transmitter, onEnd)
        .tls(rp.tls())
        .transport(rp.transmitterTransport("ssf.manage"))
        .build();
```

## acr

When `acr_values` is requested, the ID token from the code exchange must carry `acr`, and it must be one of the requested values. The values are kept in the transaction (`Transaction.acrValues`; keep it with the state). A refresh does not check `acr` again.

## The sign-in token cache

`complete(query, transaction, sessionId)` keeps the sign-in's tokens under the application's session identifier. `complete(query, transaction)` keeps them under a new random handle, returned as `Login.sessionId`. `sessionAccessToken(sessionId)` returns the cached access token while it has more than 30 seconds left, and otherwise refreshes it (with a DPoP proof when DPoP is in use) and updates the cache. A failed refresh removes the entry and throws `OidcError` with code `session`. `removeSession(sessionId)` clears the entry: call it on sign-out and from the receiver's `onEndSessions` callback (a CAEP `session-revoked`). The default store is `MemorySessionStore`; `rp.sessionStore(store)` installs any `SessionStore`, for example one shared by several processes.

```java
RelyingParty.Login who = rp.complete(query, request, localSessionId);
RelyingParty.Credentials token = rp.sessionAccessToken(localSessionId);
Map<String, Object> claims = rp.userinfo(token.accessToken, token.tokenType, who.subject);
```

## Thread safety

One `RelyingParty` serves every user of a web application: share it across request threads. `authorize`, `complete`, `sessionAccessToken`, `removeSession`, `refresh`, `clientCredentials`, `userinfo`, `decide` and `decideSession` may be called concurrently, for the same session or for different ones.

- An authorization code is accepted once, however many threads present it.
- `sessionAccessToken` and `removeSession` take the same lock for a session, so a sign-out (or a `session-revoked`) during a refresh wins: the refresh cannot put the tokens back.
- The provider's JWKS and the client credentials token are cached and refreshed single-flight: concurrent callers share one request.
- `MemorySessionStore` is thread-safe. A `SessionStore` you install must be too; the relying party serialises its writes for one session, not across sessions.

One `SignalsReceiver` serves the application as well. `track` and `untrack` may be called from request threads while it polls; `start`, `stop` and `pollOnce` may be called from any thread, and concurrent calls to `start` make one stream and one poll loop. `onEndSessions` and the event handlers run on the poll thread, so what they touch must be thread-safe. Register handlers with `on` before `start`. `MemorySessionIndex` is thread-safe.

The demo keeps one session per browser: a second callback for the same sign-in is refused before its code is exchanged, and a sign-in in a browser that has a session ends that session (its tokens and its Shared Signals tracking too).

Not shared: a `Transaction` belongs to one sign-in, and a `Login` or `Credentials` to the request that got it. Copy what you keep.

## Embedded PEP

Ask iya-sts's authorization policy whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep`](https://github.com/rcbj/iya-pep-java) package, `com.iyasec:iya-pep:0.1.0`; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). The dependency is optional: add it to an application that configures a `pep` section; without it the library works and a `pep` section is refused. **[docs/remote-pep.md](docs/remote-pep.md) is the full guide.** Do not merge this to `main` until that package is on Maven Central.

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "demo/generated/pep-key.pem" }
```

```java
Decision decision = rp.decide(login, Access.of("read", "order", orderId), userinfo);
int status = decision.httpStatus(); // 200 for a permit, 403 for a deny and for any PEP failure
if (decision.isPermit()) {
    // serve
}
```

The section is off unless present. A section without `mode` is `local`. `Decision.httpStatus()` is 200 only for a permit. The demo protects `GET /orders/<id>` and `GET /attribute-protected` and answers with `httpStatus()`. `GET /live-status` carries `pep.status()` under `pep`.

## Signature algorithms

### Verified

This is the one list of what the library verifies. `idTokenSigningAlgs` may name any of these (default `["RS256"]`, narrowed to what the provider advertises); a Security Event Token may use any but the HMAC ones.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | Security Event Tokens, ID tokens | RSA key of 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | Security Event Tokens, ID tokens | RSA key of 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | Security Event Tokens, ID tokens | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens, ID tokens | RSA key of 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens, ID tokens | RSA key of 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens, ID tokens | RSA key of 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens, ID tokens | raw `r\|\|s` |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens, ID tokens | raw `r\|\|s` |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens, ID tokens | raw `r\|\|s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens, ID tokens | Bouncy Castle |
| `EdDSA` | EdDSA (RFC 8037) | Security Event Tokens, ID tokens | Ed25519 and Ed448: the key's `crv` decides |
| `Ed25519` | EdDSA on Ed25519 | Security Event Tokens, ID tokens | fully specified name |
| `ML-DSA-44` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID tokens | `AKP` key; Bouncy Castle |
| `ML-DSA-65` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID tokens | `AKP` key; Bouncy Castle |
| `ML-DSA-87` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID tokens | `AKP` key; Bouncy Castle |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | Security Event Tokens, ID tokens | `AKP` key; Bouncy Castle |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | Security Event Tokens, ID tokens | `AKP` key; Bouncy Castle |
| `ML-DSA-44-ES256` | Composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID tokens | -07 and -03 encodings |
| `ML-DSA-65-ES256` | Composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID tokens | -07 and -03 encodings |
| `ML-DSA-65-ES384` | Composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID tokens | -07 and -03 encodings |
| `ML-DSA-87-ES384` | Composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID tokens | -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | Composite ML-DSA + Ed25519 | Security Event Tokens, ID tokens | -07 and -03 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA + Ed25519 | Security Event Tokens, ID tokens | -03 name |
| `ML-DSA-87-Ed448` | Composite ML-DSA + Ed448 | Security Event Tokens, ID tokens | -03 name |
| `HS256` | HMAC SHA-256 | ID tokens only, when named | client secret of at least 32 octets |
| `HS384` | HMAC SHA-384 | ID tokens only, when named | client secret of at least 48 octets |
| `HS512` | HMAC SHA-512 | ID tokens only, when named | client secret of at least 64 octets |

- **Composites:** draft-ietf-jose-pq-composite-sigs. The ECDSA composites are read in the -07 form (`0x04||x||y` key, DER signature) and the -03 form (`x||y`, `r||s`); both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. The `ML-DSA-*` names are registered (RFC 9964); the composite names are draft names.
- **Keys:** chosen from the published JWKS by `kid`, and the key must fit the algorithm: an `RSA` key of 2048 bits or more, an `EC` key on the algorithm's curve, an `OKP` key on Ed25519 or Ed448, an `AKP` key (RFC 9964) whose `alg` is the algorithm.
- **Refused:** `none`, and HMAC on a Security Event Token. HMAC on an ID token only when named.
- **HMAC client secret:** the key is the client secret's UTF-8 octets, and it must be at least as long as the hash output, as RFC 7518 section 3.2 requires: 32 octets for `HS256`, 48 for `HS384`, 64 for `HS512`. A shorter secret is refused before any MAC is computed, with the usual ID token `signature` error, for example `the client secret is 11 octets; HS256 needs at least 32 (RFC 7518 section 3.2)`. A client registered with a shorter secret needs a new one: issue it a secret of at least that length at the provider and update `clientSecret`.
- **`at_hash` and `c_hash`:** iya-sts's hash for each algorithm (`IdToken.claimHash`), an explicit table and never the digits in the name: SHA-256 for RS/PS/ES/HS 256, ES256K, ML-DSA-44, both SLH-DSA, ML-DSA-44-ES256 and ML-DSA-65-ES256; SHA-384 for the 384s, ML-DSA-65, ML-DSA-65-ES384 and ML-DSA-87-ES384; SHA-512 for the 512s, `EdDSA` on either curve, `Ed25519`, ML-DSA-87 and the two Ed25519 composites; SHAKE256 with 114 octets of output for ML-DSA-87-Ed448; SHA-256 for anything else. The claim is base64url of the left half.
- **Runtime:** Java 17 or later (bytecode 17). RSA, ECDSA on the NIST curves, EdDSA and HMAC run on the JDK. ES256K, ML-DSA, SLH-DSA and the composites run on Bouncy Castle's lightweight API (`org.bouncycastle:bcprov-jdk18on` 1.87, the MIT-style Bouncy Castle Licence), with no security provider registered: the JDK no longer has secp256k1, has ML-DSA only from JDK 24 and without the context string composites need, and has no SLH-DSA. `JwsAlgorithms.ASYMMETRIC` is the asymmetric list.
- **Interop:** `SignatureVectorsTest` verifies the vectors iya-sts's own signer produced (`library/src/test/resources/sig-interop-vectors`) and fails when an allowed algorithm has no vector that verifies; `IdTokenAlgorithmsTest` signs an ID token with every accepted algorithm and validates it, and checks the HMAC secret minimum.

### Signed by the library

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449; `Dpop.proof`, signed by `ClientKey.sign`): on PAR and every token request, and with `ath` on UserInfo, `resource(...)` and every Shared Signals transmitter call | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 only: see below), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | `ES256` (a P-256 key generated in memory) | any key in the table below; an Ed448 key is refused for DPoP (`rcbj/iya-sts#2708`) | `dpop` (`auto`, `always`, `never`), `dpopKey`, `dpopAlg`, checked against the key and against `dpop_signing_alg_values_supported`. Header `typ` `dpop+jwt`, `alg`, `jwk` (public members only; AKP: `kty`, `alg`, `pub`); claims `jti`, `htm`, `htu`, `iat`, `nonce` when the server gave one, `ath` with an access token. `dpop_jkt` is the RFC 7638 thumbprint (AKP: `alg`, `kty`, `pub`) |
| `private_key_jwt` client assertion (RFC 7523; `ClientAuth.apply`): on the token request and the PAR request | the same list, with `EdDSA` on Ed25519 and Ed448 | the key's first algorithm the provider lists: `RS256` for RSA, the curve's `ES*` for EC, `EdDSA`, an AKP key's `alg` | any key in the table below | `tokenEndpointAuthMethod` `private_key_jwt`, `privateKey`, `privateKeyAlg` (checked against the key and against `token_endpoint_auth_signing_alg_values_supported`), `privateKeyKid`. Header `alg`, `typ` `JWT`, `kid` only when `privateKeyKid` is set; claims `iss` = `sub` = `clientId`, `aud` = the provider's `issuer`, `jti` (random UUID), `iat`, `exp` = `iat` + 60 |

Signing keys (`ClientKey`): PKCS#8 PEM, SEC 1 PEM, or a private JWK. The algorithm comes from the key, and a requested algorithm must fit it.

| Key | Algorithms | Read from |
|---|---|---|
| RSA, 2048 bits or more (a shorter key is refused at load; 3072 recommended, and iya-sts product mode requires it) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` (PSS salt = hash length, MGF1 with the same hash). Every one is reachable through `privateKeyAlg`/`dpopAlg` | PKCS#8, JWK |
| EC, by its curve OID: P-256, P-384, P-521, secp256k1. Brainpool, other curves and explicit parameters are refused | `ES256`, `ES384`, `ES512`, `ES256K` respectively (`r \|\| s`). A secp256k1 key is never `ES256` | PKCS#8, SEC 1 (no parameters: P-256), JWK |
| OKP Ed25519, Ed448 | `EdDSA` (PureEdDSA; Ed448 with an empty context). RFC 9864 names (`Ed25519`, `Ed448`) are refused as `privateKeyAlg`/`dpopAlg`: iya-sts refuses them in JOSE | PKCS#8, JWK |
| OKP X25519, X448 | none: refused at load as key-agreement keys | |
| AKP `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204, pure, empty context; hedged) | the key's `alg` | PKCS#8, JWK (`priv` = the 32-octet seed) |
| AKP `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (FIPS 205, pure, empty context; hedged) | the key's `alg` | PKCS#8, JWK (`priv` = the 64-octet private key `SK.seed \|\| SK.prf \|\| PK.seed \|\| PK.root`) |
| AKP composite: `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | the key's `alg`. M' = Prefix \|\| Label \|\| 0x00 \|\| PH(M); ML-DSA over M' with the Label as context, the traditional half over M' | JWK: `priv` = the 32-octet ML-DSA seed followed by the traditional key: an RFC 5915 ECPrivateKey (-07: the signature's ECDSA half is DER and `pub` ends in `0x04 \|\| x \|\| y`), the bare scalar (-03: `r \|\| s` and `x \|\| y`), or the 32/57-octet EdDSA key. Generated keys are -07 |

- `ClientKey.generate(alg)` makes a key for any algorithm above (RSA 3072) and `privateJwk()` exports it; `publicJwk()` is the key to register in the client's `jwks`.
- DPoP with Ed448: iya-sts advertises `EdDSA` for DPoP but refuses an Ed448 proof key (rcbj/iya-sts#2708); `Dpop` refuses it with an error naming that issue. Ed25519 works.
- `ES256K` is accepted by iya-sts in product mode only where the realm lists it (`keys.signingAlgorithms` or `keys.acceptedSigningAlgorithms`).
- The library signs no request object: with PAR the authorization parameters are posted as a form (`RelyingParty.authorize`) and the browser gets only `client_id` and `request_uri`; without PAR they go in the query string. `client_secret_basic` and `client_secret_post` send the secret and sign nothing.
- The embedded PEP (a `pep` section) signs its own RFC 7523 assertion and DPoP proofs in the optional `com.iyasec:iya-pep` package, not here: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more, from `pep.assertionKey`. `RelyingParty.create` refuses a PEP key that is the `private_key_jwt` key or the DPoP key.
- **Interop:** `SigningAlgorithmsTest` signs a DPoP proof and a client assertion with every algorithm above and verifies each with the library's own verifier (and fails if an offered algorithm has no passing test). With `OUTBOUND_ARTIFACTS=<dir>` it writes them in the iya-sts harness format; iya-sts's own verifiers (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`) accept all 46, in development and product mode (ES256K: development only, as above).

## Encryption algorithms

The library decrypts; it encrypts nothing. TLS is the JDK's (`javax.net.ssl`, `Http`).

**Decrypted by the library** (`Jwe.decrypt`, `Jwe.decryptNested`): an ID Token in the token response (code, refresh) and a UserInfo response of type `application/jwt`, when they are compact JWE (five parts). The plaintext must be a signed JWT (nested: signed, then encrypted, `cty` `JWT`); it is then verified as any signed ID Token or UserInfo JWT. An unsigned inner token is refused. The ID Token kept for the session and for `id_token_hint` is the inner JWS.

| What | Key management (alg) | Content encryption (enc) | Refused | Config |
|---|---|---|---|---|
| ID Token, UserInfo | `RSA-OAEP-256` (RSA key, 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (EC P-256/384/521 or OKP X25519/X448, Concat KDF SHA-256 with `apu`/`apv`); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct), `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (header `ek`; KMAC256 with X = len \|\| AlgorithmID \|\| L·8, AlgorithmID the `enc` when direct and the `alg` with key wrap; AKP key with `alg` equal to the JWE alg and `priv` the 64-octet `d \|\| z`); `HPKE-0` to `HPKE-16` (Integrated: no `enc`, the encapsulated key in the Encrypted Key, empty IV and tag) and `HPKE-0-KE`, `HPKE-1-KE`, `HPKE-2-KE`, `HPKE-3-KE`, `HPKE-5-KE`, `HPKE-7-KE` to `HPKE-16-KE` (header `ek`, CEK sealed with empty aad and info `"JOSE-HPKE rcpt" 0xFF enc 0xFF`) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe` | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `HPKE-4-KE`, `HPKE-6-KE`, CBC without the opt-in, `zip`, `crit`, an unsigned inner token | `decryptionKeys`, `allowCbcJwe` |

HPKE suites (draft-ietf-jose-hpke-encrypt-22, RFC 9180 base mode, `Hpke`): `HPKE-0` P-256/HKDF-SHA256/AES-128-GCM, `HPKE-1` P-384/HKDF-SHA384/AES-256-GCM, `HPKE-2` P-521/HKDF-SHA512/AES-256-GCM, `HPKE-3` X25519/HKDF-SHA256/AES-128-GCM, `HPKE-4` X25519/HKDF-SHA256/ChaCha20-Poly1305, `HPKE-5` X448/HKDF-SHA512/AES-256-GCM, `HPKE-6` X448/HKDF-SHA512/ChaCha20-Poly1305, `HPKE-7` P-256/HKDF-SHA256/AES-256-GCM, `HPKE-8`/`HPKE-9` MLKEM768-P256, `HPKE-10`/`HPKE-11` X-Wing, `HPKE-12`/`HPKE-13` MLKEM1024-P384 (AES-256-GCM / ChaCha20-Poly1305), `HPKE-14` ML-KEM-512/AES-128-GCM, `HPKE-15` ML-KEM-768, `HPKE-16` ML-KEM-1024 (AES-256-GCM); the post-quantum suites use the one-stage SHAKE256 KDF. Every HPKE suite iya-sts offers is supported; none is missing. The hybrid suites (`HPKE-8` to `HPKE-13`) follow expired or individual drafts (draft-reddy-cose-jose-pqc-hybrid-hpke-11, draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-hybrid-kems) and were checked only against iya-sts's vectors.

Every decryption failure after the header is read is one error, `the encrypted token could not be decrypted`, whatever failed (no padding or key oracle). Policy refusals (an alg or enc not accepted, CBC without the opt-in, `zip`, no key for the alg) name the reason.

**Registering the keys with iya-sts.** `Jwe.generateKey(alg)` makes a private JWK (`use` `enc`, `alg`, a `kid`; RSA 3072, `ECDH-ES*` a P-256 key without `alg`, so one key serves all four); keep it in `decryptionKeys`. `rp.encryptionJwks()` returns the public halves: register them in the client's `jwks` (or serve them at its `jwks_uri`), one key per alg (iya-sts picks the first key whose type fits, not by `kid`; an ML-KEM or post-quantum HPKE key serves only its exact `alg`). Then register `id_token_encrypted_response_alg`/`id_token_encrypted_response_enc` and `userinfo_encrypted_response_alg`/`userinfo_encrypted_response_enc`. The ML-KEM and HPKE algs are offered by iya-sts only when the realm turns on `keys.offerKemEncryption` (default off); with it off, register a classical alg. Without an `enc`, iya-sts uses `A256GCM` (or `A128CBC-HS256` where it allows CBC: set `allowCbcJwe`, or register a GCM enc).

**Interop:** `JweVectorsTest` decrypts every valid vector iya-sts's own encryption code made (`library/src/test/resources/outbound-vectors/jwe`: 66 valid, among them a nested ML-DSA-65 ID Token in X-Wing), checks the ML-KEM key derivation against the vectors' intermediate values, refuses every `--wrong-key` twin with the uniform error, and fails if an accepted alg or enc has no vector that decrypts.

**Other cryptography:** PKCE `S256` (`Codec.codeChallengeS256`; the provider must advertise `S256` when it lists methods); `state`, `nonce`, the code verifier and the session id are 32 bytes from `java.security.SecureRandom` (`Codec.randomToken`); DPoP `ath` and the `dpop_jkt` RFC 7638 SHA-256 JWK thumbprint; `at_hash`/`c_hash` as above (`IdToken.claimHash`); HMAC ID token verification with the client secret (`JwsCrypto.verifyHmac`, constant-time compare). The session and token cache (`MemorySessionStore`, `SessionStore`) holds tokens in memory, unencrypted; a store you supply is yours to protect.

**Runtime:** signing, ML-KEM, X25519/X448, the curves, SHA-3, SHAKE and KMAC are Bouncy Castle's lightweight API (`bcprov-jdk18on` 1.87, already a dependency); RSA-OAEP, AES-GCM, AES key wrap, ChaCha20-Poly1305 and HMAC are the JDK's. No new dependency.

## Errors

A caught exception is written to `java.lang.System.Logger` with its stack. The JDK sends that logger to `java.util.logging` unless the application installs a `System.LoggerFinder`. Where this library already threw `OidcError`, it still throws `OidcError`, and the caught exception is the cause.

A catch that recovers does not throw. It is still logged. A poll is retried, the next signing key is tried, an HTTP error body is read, sign-out still finishes after a revoke fails, and a Shared Signals handler that throws does not stop acknowledgement of that event. Passing a `OidcError` through is not logged again: the foreign exception was logged where it was caught.

## Tests

```sh
docker build --target test .
```

The suite runs in a container. The tests build an in-process stub provider and a stub transmitter. They do not start iya-sts. The `Concurrency*` classes release many threads together from a barrier: eight users signing in at once, one authorization code presented by sixteen threads, a sign-out during a refresh, the JWKS and client credentials fetched once, the session store and index under concurrent use, a `session-revoked` that ends only its person's sessions, concurrent `track`/`untrack` of one person, concurrent `start`, polling while stopping, and the demo serving several browsers, each seeing only its own session, and keeping one session when two sign-ins finish at once in one browser. The demo tests start the demo with `Demo.main`, in a JVM of their own, as the image does. `TrustChainTest` runs the install script's trust-chain code (Python, installed in the `test` stage) against an HTTPS stub on a four-certificate chain, and checks the library trusts the stub through the file it wrote.

`python3 scripts/live_iya_sts.py` is the live half. It starts iya-sts when `IYA_STS_URL` is unset, runs the install script on the host in a scratch copy of this checkout (it registers the demo and writes the `tlsCa` chain), then builds this demo image from it, checks the image carries the chain, starts the demo with no CA mount and `TLS_CA_REFRESH=0`, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. It never binds port 3000, 8081 or 18481-18495; its defaults are 18544 (`LIVE_STS_PORT`) and 18644 (`LIVE_DEMO_PORT`). It needs `python3` (standard library only), `openssl` and Docker on the host, and installs nothing. When the install script generates a test-user password it writes it to `demo/generated/<user>.password` (mode 0600) and prints only that path. The nightly workflow runs the unit suite and this script. `python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) adds the embedded PEP: `GET /orders/42` is 200, heading `Order 42` (the sign-in carried an `acr`), and `POST /orders/42` is 403, heading `Not allowed`. `GET /attribute-protected` is 200, heading `Allowed`, for `oidc-demo-user` and 403, heading `Not allowed`, for `oidc-demo-denied`, whose `GET /orders/42` is 200. `/live-status` `subject` is the username, not `sub`. The checks run in `central` and then in `local`, and a policy change arrives as `pep-policies-changed` on the signal stream. `python3 scripts/live_iya_sts.py --ui` (or `LIVE_UI=1`, defaults 18564 and 18664) signs both users in with a headless browser and checks the same pages. `python3 scripts/live_iya_sts.py --authzen` (or `LIVE_AUTHZEN=1`, default port 18554) requires a live central PEP and a live local PEP to agree on every AuthZEN case.

## Credentials

Every credential the library, the demo and the install script use, who makes it, where it lives and what it proves. No value of any of them is ever printed, logged, put in an image or written into this repository: the files below are created 0600 under `demo/generated/`, which `.gitignore` excludes and `.dockerignore` keeps out of the image (only `demo/generated/idp-ca.pem`, a public trust chain, goes in).

### The application's own credentials

The relying party is the confidential OAuth client `oidc-caep-risc-java-demo` (`clientId` in `demo/oidc.json`). These credentials are the application's, used for signing people in and for its Shared Signals stream.

| Credential | Type / algorithm | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| Client ID | a name, not a secret | the install script registers it (`applications/create`) | `clientId` in `demo/oidc.json` | naming the client at the authorization and token endpoints | the registration | — |
| Client secret | a random string (`secrets.token_urlsafe(32)`), sent as `client_secret_basic` (default) or `client_secret_post` (`tokenEndpointAuthMethod`) | the install script, on the run that creates the application | `clientSecret: "file:generated/client-secret"`, i.e. `demo/generated/client-secret`, 0600 (also accepted: `env:NAME`, or the value itself) | authenticating the client at the token endpoint: the code exchange, refresh, and the client-credentials grant below | sent once, as `oauthClientSecret` in the create call | the script never rotates it: a re-run keeps the file, and refuses when the application exists but the file is gone. Set a new secret on the application in iya-sts, put it in the file, restart the demo |
| `private_key_jwt` key (optional) | a private key in PEM; the assertion is signed with `privateKeyAlg` (default `RS256`), `iss` = `sub` = the client ID, `aud` = the provider's `issuer`, a fresh `jti`, 60 s lifetime | you | `privateKey` (inline PEM, `file:`, `env:`, or a path), with `tokenEndpointAuthMethod: "private_key_jwt"` | client authentication instead of the secret | not by the install script: register the public key on the application yourself | make a new key, register its public half, replace the file, restart |
| DPoP key | ES256 (P-256) | generated in memory when the relying party is created, or yours in `dpopKey` (inline PEM, `file:`, `env:`, or a path) | memory only, or wherever `dpopKey` points (shared by several processes) | binding every token the client gets (RFC 9449): proofs on PAR and token requests, `dpop_jkt` on the authorization request, and `Authorization: DPoP` with a proof on UserInfo and transmitter calls. `dpop`: `auto` (when the provider lists ES256), `always`, `never` | its public key travels in each proof; the token is bound to its thumbprint | the generated key is new at every start; for `dpopKey`, replace the key and restart. Tokens bound to the old key are no longer usable |
| The Shared Signals token | an access token from the client-credentials grant, scope `ssf.manage`, DPoP-bound when DPoP is on | iya-sts, to the client authenticated as above | memory only | every call `SignalsReceiver` makes through `transmitterTransport` when built with `relyingParty`: the stream, polls, Add Subject and Remove Subject | the install script registers the `client_credentials` grant and gives the application the roles that authorize `ssf.read` and `ssf.manage` | asked for again when it expires |
| The test user's password | a password | `OIDC_DEMO_USER_PASSWORD` when set, else generated by iya-sts (`credential: "generate"`) | `demo/generated/<user>.password` (default `oidc-demo-user.password`), 0600; only its path is printed | signing the test user in to try the demo | set at `users/create` (or `users/set-password` when the user exists and `OIDC_DEMO_USER_PASSWORD` is set) | set `OIDC_DEMO_USER_PASSWORD` and re-run the script, or change it in iya-sts |
| The live runs' second user's password | a password | `OIDC_DEMO_DENIED_PASSWORD` when set, else generated by `scripts/live_iya_sts.py` (`secrets.token_urlsafe`) | the live script's environment only; never a file | signing `oidc-demo-denied` (attr1=`not-abc123`) in, by the `--pep` run (handed to its container as `-e NAME`) | `users/create` with `credential: "password"` | a new one on every run (each run starts a fresh iya-sts) |

People's sessions are not credentials of the application: their tokens stay in the relying party's session cache, in memory. `GET /live-status` reports the sign-in and the events, and does not include tokens.

### The embedded PEP's credentials

The PEP (`pep` section; `com.iyasec:iya-pep`, an optional dependency) is a separate identity at iya-sts: it never signs in as the application or as a person. [docs/remote-pep.md](docs/remote-pep.md#credentials) has the detail.

| Credential | Type / algorithm | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| The service account | an account with no password (`credential: "none"`, `serviceAccount: true`) in the `remote-peps` group | the install script (`--pep`; name `pep-oidc-caep-risc-java-demo`, `--pep-name`) | iya-sts's directory; `pep.name` in the configuration | the identity the PEP's tokens are issued to | `users/create` and `groups/add-member` | — |
| The PEP's key | EC P-256 (ES256) | made locally with the host's `openssl` (`genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`); only a certificate request leaves the machine | `pep.assertionKey: "demo/generated/pep-key.pem"`, 0600, never printed, never in the image (Compose mounts `demo/generated`) | an RFC 7523 assertion (`iss` = `sub` = the account, 120 s) for a DPoP-bound access token as the remote-PEP client (`sts-remote-pep`, `pep.clientId`), and every DPoP proof made with that token: registration, heartbeat, the catalogue and policy pulls and the PIP (`xacml:pep`), the decision records (`xacml:pep-audit`), and AuthZEN evaluations in `central` (`authzen:evaluate`) | `issue-pep-credential` certifies the key from its request and binds the PEP to the demo's application | make a new key and certify it (`revokePrevious: true` retires the old one); the PEP reads a changed file again. With the install script: delete the key file and re-run it |

`RelyingParty.create` refuses a PEP key that is the `private_key_jwt` key or the DPoP key (by JWK thumbprint). One key per identity: if the PEP's key were the application's, whoever held the one would hold the other, iya-sts could not tell the PEP's calls from the application's, and a key rotated for one would break the other.

### Install-time only

| Credential | Where it comes from | Used for | Kept? |
|---|---|---|---|
| The management client secret | `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) in the environment of `scripts/configure_iya_sts.py`; it is iya-sts's `adminApi.clientSecret`, the secret of the seeded `sts-api-client` | a client-credentials token as `sts-api-client` (HTTP Basic), scope `admin:read admin:write`, resource `<realm>/admin-api`, for every `/admin-api` call the script makes | never: not written to a file, not printed, not in the plan `--dry-run` shows |
| The security token | minted from the same secret, scope `admin:read admin:security`, only when a test user is set up, and used for one call: `policies/define-person-attribute`, which defines the realm's custom attribute `attr1` (a Security Administrator's change; iya-sts seeds `sts-api-client` in `SECURITY_ADMIN`). Every other call carries the `admin:read admin:write` token | defining `attr1` for `/attribute-protected`; where the client is not a Security Administrator the call is refused, the script says so and carries on | never |

The demo never sees it. The live script passes it to the containers it starts as `-e NAME`.

### Trust material

- **`tlsCa`** (`generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener chain (leaf, TLS Issuing CA, Intermediate, Root), saved by the install script (`scripts/trust_chain.py`) from `GET /tls/server-certificate`, or the handshake's chain. The fetch itself is not verified (trust on first use): compare the anchor's SHA-256 the script prints with the Root CA on iya-sts's Server configuration, PKI page. It is public, and the only file of `demo/generated` the image carries.
- **What it verifies:** the library's TLS connections to iya-sts (discovery, token, UserInfo, JWKS, PAR, and the Shared Signals transmitter). The library adds every certificate in the file to the JDK's default trust store. The PEP's connections use the section's own `tlsCa` when it names one. When the section omits `tlsCa` and this library's `tlsCa` is a PEM block (`-----BEGIN`), that PEM is passed through. A path in the library's `tlsCa` is not copied; name `pep.tlsCa`, or put the PEM in `tlsCa`. The install script uses the same chain for its own `/admin-api` calls once it has saved it.
- **Signatures:** ID tokens are verified against the provider's JWKS (`jwks_uri`, fetched over that TLS), in the algorithms `idTokenSigningAlgs` allows; Shared Signals SETs against the transmitter's JWKS. The PEP's pulls arrive over TLS on its own DPoP-bound token.

### Development and product iya-sts

What changes for these credentials with iya-sts's mode (its `docs/v1.2.0/configuration.md` and `remote-pep.md`):
- **The listener's Root.** In development mode iya-sts's listener certificate chains to a service Root regenerated on every start, so `tlsCa` goes stale at each iya-sts restart: run the install script (or `python3 scripts/trust_chain.py --config demo/oidc.json`) again and rebuild the image. `demo/entrypoint.sh` refreshes it at start unless `TLS_CA_REFRESH=0`.
- **The management client secret.** Unless `adminApi.clientSecret` is set before iya-sts starts, the seeded `sts-api-client`'s secret is minted at every start and cannot be read back; in product mode that setting is the way into `/admin-api`. The live script sets it on the container it starts.
- **`remote-peps`.** Development mode seeds the group with a member, `cn=remote-pep-1`; product mode seeds it empty and does not create that account. The install script makes and adds the demo's own account either way.
- **The test user.** Product mode requires a second factor of everybody unless `authn.allowOptionalSecondFactor` is on, so the test user is asked to enrol one at its first sign-in. The test user and its password file are for trying the demo, not for a deployment.

## Layout

| Path | What it is |
|---|---|
| `library/` | The library, `com.iyasec:oidc-caep-risc`, nothing else in its jar. `RelyingParty`, `ClientAuth`, `IdToken`, `Discovery`, `Config`, `ssf/` in `library/src/main/java/com/iyasec/oidc`; JUnit 5 ports of the Node relying-party and Shared Signals tests in `library/src/test/java`. |
| `demo/` | The demo module, never published: `com.iyasec.oidc.demo.Demo`, config `demo/oidc.json`. |
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts with `id_token_signed_response_alg` RS256. `--pep central\|local` also sets up the embedded PEP and writes its `pep` section. The Java repo runs this Python registrar. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it (`CertificateFactory.generateCertificates`, every PEM block) to the JDK's default trust store, so a reissued listener certificate under the same CA is still trusted.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client secret stays out of the image; compose mounts `demo/generated` at run time. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python3 scripts/trust_chain.py --config demo/oidc.json` refreshes it by hand.

## Demo

`PORT` defaults to 3000. A loopback redirect and post-logout URL follow `PORT`. Any other host is left as written. An explicit `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page. `GET /login` starts `authorize` and redirects. `GET /callback` completes the code exchange. `POST /logout` signs the local session out. `GET /live-status` is JSON for the sign-in and the Shared Signals events this process has accepted. It does not include tokens. When signed in it also reports the token type and the last UserInfo result. The page calls UserInfo with the session's token from the relying party's session cache, with a DPoP proof when the token is DPoP-bound. The receiver calls the transmitter through `transmitterTransport("ssf.manage")`. Sign-out and a session-ending Shared Signals event remove the session's cache entry.

`docker-compose.yml` sets `network_mode: host`. The image sets `ENV PORT=3000`. The health check calls `http://127.0.0.1:${PORT}/healthz`. The running container's `PORT` wins over the shell's when `scripts/configure_iya_sts.py` registers the application.

Demo JSON uses `file:` and the configuration's own placeholders. It does not contain a generated secret or key.

### The demo with its embedded PEP

One command sets iya-sts up for the demo's PEP and writes its `pep` section (iya-sts with #2026–#2028; `ADMIN_API_CLIENT_SECRET` set as for the plain install):

```sh
python3 scripts/configure_iya_sts.py --pep local     # a bare --pep is local; or --pep central
docker compose up --build
```

Signed in, the heading is `Signed in as` the username claim (else `preferred_username`, else the email, else `sub`), and the top bar links Attribute-protected and Order 42. `GET /attribute-protected` is `Access.of("read", "attribute-protected", "attr1")`. `GET /orders/<id>` is `read` on resource type `order`; any other method is `write`. Each is 401 (`Sign in first`) when signed out. With a PEP, the status is `decision.httpStatus()`: 200 and the permitted page, or 403 and `Not allowed`. With no relying party or no `pep` section the page is 403, `Not allowed`, and the library's `decide` is not called. `GET /live-status` includes `pep` from `pep.status()` when a PEP was built, and its `subject` is that same username. The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

`python3 scripts/live_iya_sts.py --pep` runs the same checks against a live iya-sts, in `central` and then with `OIDC_CONFIG=/app/demo/oidc.pep-local.json`. The PEP key is mounted at `/app/demo/generated/pep-key.pem` and is not copied into the image. `--ui` and `--authzen` are the browser sign-in and the live central-against-local AuthZEN check.
