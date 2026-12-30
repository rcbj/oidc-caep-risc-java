---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

This is the one list of what the library verifies. `idTokenSigningAlgs` may name any of these (default `["RS256"]`, narrowed to what the provider advertises); a Security Event Token may use any but the HMAC ones.

| Algorithm | Kind | Verified on | Provider | Notes |
|---|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | Security Event Tokens, ID tokens | Nimbus | RSA key of 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | Security Event Tokens, ID tokens | Nimbus | RSA key of 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | Security Event Tokens, ID tokens | Nimbus | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens, ID tokens | Nimbus | RSA key of 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens, ID tokens | Nimbus | RSA key of 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens, ID tokens | Nimbus | RSA key of 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens, ID tokens | Nimbus | raw `r\|\|s` |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens, ID tokens | Nimbus | raw `r\|\|s` |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens, ID tokens | Nimbus | raw `r\|\|s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens, ID tokens | Nimbus | Bouncy Castle |
| `EdDSA` | EdDSA (RFC 8037) | Security Event Tokens, ID tokens | iya | Ed25519 and Ed448: the key's `crv` decides |
| `Ed25519` | EdDSA on Ed25519 | Security Event Tokens, ID tokens | iya | fully specified name |
| `ML-DSA-44` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID tokens | iya | `AKP` key; Bouncy Castle |
| `ML-DSA-65` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID tokens | iya | `AKP` key; Bouncy Castle |
| `ML-DSA-87` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID tokens | iya | `AKP` key; Bouncy Castle |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | Security Event Tokens, ID tokens | iya | `AKP` key; Bouncy Castle |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | Security Event Tokens, ID tokens | iya | `AKP` key; Bouncy Castle |
| `ML-DSA-44-ES256` | Composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID tokens | iya | -07 and -03 encodings |
| `ML-DSA-65-ES256` | Composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID tokens | iya | -07 and -03 encodings |
| `ML-DSA-65-ES384` | Composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID tokens | iya | -07 and -03 encodings |
| `ML-DSA-87-ES384` | Composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID tokens | iya | -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | Composite ML-DSA + Ed25519 | Security Event Tokens, ID tokens | iya | -07 and -03 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA + Ed25519 | Security Event Tokens, ID tokens | iya | -03 name |
| `ML-DSA-87-Ed448` | Composite ML-DSA + Ed448 | Security Event Tokens, ID tokens | iya | -03 name |
| `HS256` | HMAC SHA-256 | ID tokens only, when named | Nimbus | client secret of at least 32 octets |
| `HS384` | HMAC SHA-384 | ID tokens only, when named | Nimbus | client secret of at least 48 octets |
| `HS512` | HMAC SHA-512 | ID tokens only, when named | Nimbus | client secret of at least 64 octets |

- **Composites:** draft-ietf-jose-pq-composite-sigs. The ECDSA composites are read in the -07 form (`0x04||x||y` key, DER signature) and the -03 form (`x||y`, `r||s`); both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. The `ML-DSA-*` names are registered (RFC 9964); the composite names are draft names.
- **Keys:** chosen from the published JWKS by `kid`, and the key must fit the algorithm: an `RSA` key of 2048 bits or more, an `EC` key on the algorithm's curve, an `OKP` key on Ed25519 or Ed448, an `AKP` key (RFC 9964) whose `alg` is the algorithm.
- **Refused:** `none`, and HMAC on a Security Event Token. HMAC on an ID token only when named.
- **HMAC client secret:** the key is the client secret's UTF-8 octets, and it must be at least as long as the hash output, as RFC 7518 section 3.2 requires: 32 octets for `HS256`, 48 for `HS384`, 64 for `HS512`. A shorter secret is refused before any MAC is computed, with the usual ID token `signature` error, for example `the client secret is 11 octets; HS256 needs at least 32 (RFC 7518 section 3.2)`. A client registered with a shorter secret needs a new one: issue it a secret of at least that length at the provider and update `clientSecret`.
- **`at_hash` and `c_hash`:** iya-sts's hash for each algorithm (`IdToken.claimHash`), an explicit table and never the digits in the name: SHA-256 for RS/PS/ES/HS 256, ES256K, ML-DSA-44, both SLH-DSA, ML-DSA-44-ES256 and ML-DSA-65-ES256; SHA-384 for the 384s, ML-DSA-65, ML-DSA-65-ES384 and ML-DSA-87-ES384; SHA-512 for the 512s, `EdDSA` on either curve, `Ed25519`, ML-DSA-87 and the two Ed25519 composites; SHAKE256 with 114 octets of output for ML-DSA-87-Ed448; SHA-256 for anything else. The claim is base64url of the left half.
- **Provider:** `Nimbus` is [Nimbus JOSE+JWT](https://connect2id.com/products/nimbus-jose-jwt) 10.11.1 (`com.nimbusds:nimbus-jose-jwt`, Apache License 2.0), which parses every compact JWS this library verifies, applies `crit`, and verifies and signs RSA, ECDSA and HMAC. `iya` is this library's own code (`com.iyasec.oidc.crypto.IyaJoseProvider`), plugged into Nimbus as a `JWSVerifier`, for what no released Nimbus supports: EdDSA and `Ed25519` (Nimbus needs its optional Google Tink dependency for OKP keys, which this library does not add), ML-DSA (Nimbus 11.0, unreleased), SLH-DSA and the composites (not announced). `com.iyasec.oidc.crypto.AlgorithmTable` is the one place a provider is chosen, and the policy above (the key checks, the RSA and HMAC minimums, the refusals, the error messages) is applied before either provider runs. An `iya` algorithm moves to Nimbus by changing its row there once a Nimbus release passes the interoperability vectors below; `AlgorithmTableTest` lists each `iya` row with the release expected to support it, and fails when this page and the table disagree.
- **Runtime:** Java 17 or later (bytecode 17). Nimbus runs RSA, ECDSA and HMAC on the JDK; for `ES256K` (secp256k1, which the JDK no longer has) it is handed a Bouncy Castle provider instance for that call, never registered with `java.security.Security`. EdDSA runs on the JDK. ML-DSA, SLH-DSA and the composites run on Bouncy Castle's lightweight API (`org.bouncycastle:bcprov-jdk18on` 1.87, the MIT-style Bouncy Castle Licence): the JDK has ML-DSA only from JDK 24 and without the context string composites need, and has no SLH-DSA. `JwsAlgorithms.ASYMMETRIC` is the asymmetric list.
- **Interop:** `SignatureVectorsTest` verifies the vectors iya-sts's own signer produced (`library/src/test/resources/sig-interop-vectors`) and fails when an allowed algorithm has no vector that verifies; `IdTokenAlgorithmsTest` signs an ID token with every accepted algorithm and validates it, and checks the HMAC secret minimum.

### Signed by the library

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449; `Dpop.proof`, signed by `ClientKey.sign`): on PAR and every token request, and with `ath` on UserInfo, `resource(...)` and every Shared Signals transmitter call | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 only: see below), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | `ES256` (a P-256 key generated in memory) | any key in the table below; an Ed448 key is refused for DPoP (`rcbj/iya-sts#2708`) | `dpop` (`auto`, `always`, `never`), `dpopKey`, `dpopAlg`, checked against the key and against `dpop_signing_alg_values_supported`. Header `typ` `dpop+jwt`, `alg`, `jwk` (public members only; AKP: `kty`, `alg`, `pub`); claims `jti`, `htm`, `htu`, `iat`, `nonce` when the server gave one, `ath` with an access token. `dpop_jkt` is the RFC 7638 thumbprint (AKP: `alg`, `kty`, `pub`) |
| `private_key_jwt` client assertion (RFC 7523; `ClientAuth.apply`): on the token request and the PAR request | the same list, with `EdDSA` on Ed25519 and Ed448 | the key's first algorithm the provider lists: `RS256` for RSA, the curve's `ES*` for EC, `EdDSA`, an AKP key's `alg` | any key in the table below | `tokenEndpointAuthMethod` `private_key_jwt`, `privateKey`, `privateKeyAlg` (checked against the key and against `token_endpoint_auth_signing_alg_values_supported`), `privateKeyKid`. Header `alg`, `typ` `JWT`, `kid` only when `privateKeyKid` is set; claims `iss` = `sub` = `clientId`, `aud` = the provider's `issuer`, `jti` (random UUID), `iat`, `exp` = `iat` + 60 |

Signing keys (`ClientKey`): PKCS#8 PEM, SEC 1 PEM, or a private JWK. The algorithm comes from the key, and a requested algorithm must fit it. Nimbus signs the RSA and ECDSA algorithms (`ES256K` with a Bouncy Castle provider instance, as above); this library's own code signs EdDSA, ML-DSA, SLH-DSA and the composites, as in the table above.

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

### Request size with post-quantum DPoP

A request bound with DPoP carries the access token and the proof in its headers, and post-quantum signatures make both large: about 18,200 characters when both are signed with ML-DSA-87, and about 13,500 with ML-DSA-65. This library sends such a request whole. The API or proxy that receives it must accept at least 32 KB of request headers; many stop at 8 or 16 KB by default and answer 431 (`userinfo` then throws an `OidcError` that names the status). Until yours accepts that much, `dpopAlg` can stay classical (`ES256`, the default).

## Encryption algorithms

The library decrypts; it encrypts nothing. TLS is the JDK's (`javax.net.ssl`, `Http`).

**Decrypted by the library** (`Jwe.decrypt`, `Jwe.decryptNested`): an ID Token in the token response (code, refresh) and a UserInfo response of type `application/jwt`, when they are compact JWE (five parts). The plaintext must be a signed JWT (nested: signed, then encrypted, `cty` `JWT`); it is then verified as any signed ID Token or UserInfo JWT. An unsigned inner token is refused. The ID Token kept for the session and for `id_token_hint` is the inner JWS.

| What | Key management (alg) | Content encryption (enc) | Refused | Config |
|---|---|---|---|---|
| ID Token, UserInfo | `RSA-OAEP-256` (RSA key, 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (EC P-256/384/521 or OKP X25519/X448, Concat KDF SHA-256 with `apu`/`apv`); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct), `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (header `ek`; KMAC256 with X = len \|\| AlgorithmID \|\| L·8, AlgorithmID the `enc` when direct and the `alg` with key wrap; AKP key with `alg` equal to the JWE alg and `priv` the 64-octet `d \|\| z`); `HPKE-0` to `HPKE-16` (Integrated: no `enc`, the encapsulated key in the Encrypted Key, empty IV and tag) and `HPKE-0-KE`, `HPKE-1-KE`, `HPKE-2-KE`, `HPKE-3-KE`, `HPKE-5-KE`, `HPKE-7-KE` to `HPKE-16-KE` (header `ek`, CEK sealed with empty aad and info `"JOSE-HPKE rcpt" 0xFF enc 0xFF`) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe` | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `HPKE-4-KE`, `HPKE-6-KE`, CBC without the opt-in, `zip`, `crit`, an unsigned inner token | `decryptionKeys`, `allowCbcJwe` |

HPKE suites (draft-ietf-jose-hpke-encrypt-22, RFC 9180 base mode, `Hpke`): `HPKE-0` P-256/HKDF-SHA256/AES-128-GCM, `HPKE-1` P-384/HKDF-SHA384/AES-256-GCM, `HPKE-2` P-521/HKDF-SHA512/AES-256-GCM, `HPKE-3` X25519/HKDF-SHA256/AES-128-GCM, `HPKE-4` X25519/HKDF-SHA256/ChaCha20-Poly1305, `HPKE-5` X448/HKDF-SHA512/AES-256-GCM, `HPKE-6` X448/HKDF-SHA512/ChaCha20-Poly1305, `HPKE-7` P-256/HKDF-SHA256/AES-256-GCM, `HPKE-8`/`HPKE-9` MLKEM768-P256, `HPKE-10`/`HPKE-11` X-Wing, `HPKE-12`/`HPKE-13` MLKEM1024-P384 (AES-256-GCM / ChaCha20-Poly1305), `HPKE-14` ML-KEM-512/AES-128-GCM, `HPKE-15` ML-KEM-768, `HPKE-16` ML-KEM-1024 (AES-256-GCM); the post-quantum suites use the one-stage SHAKE256 KDF. Every HPKE suite iya-sts offers is supported; none is missing. The hybrid suites (`HPKE-8` to `HPKE-13`) follow expired or individual drafts (draft-reddy-cose-jose-pqc-hybrid-hpke-11, draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-hybrid-kems) and were checked only against iya-sts's vectors.

**Who decrypts.** `Nimbus` is Nimbus JOSE+JWT 10.11.1, which parses every JWE but Integrated HPKE, decrypts RSA-OAEP-256 and ECDH-ES on the P-curves, and decrypts the content of every JWE that has an `enc`. `iya` is this library's own code (`com.iyasec.oidc.crypto.IyaJoseProvider`), plugged into Nimbus as a `JWEDecrypter` that derives the content key and hands it to Nimbus's content decryption; Integrated HPKE has no `enc`, which Nimbus's JWE header requires, so it is opened before Nimbus is called. The checks above (`zip`, `crit`, the accepted algs, the CBC opt-in, the key fit, the RSA minimum, the part lengths) run first, for every algorithm. `AlgorithmTable` is the one place a provider is chosen; the last column is the release expected to let an `iya` row move.

| Algorithm | Kind | Provider | Expected in |
|---|---|---|---|
| `RSA-OAEP-256` | key management | Nimbus | |
| `ECDH-ES` | key management, EC P-256/384/521 | Nimbus | |
| `ECDH-ES` | key management, OKP X25519 | iya | Nimbus with Google Tink, its optional dependency (not added) |
| `ECDH-ES` | key management, OKP X448 | iya | none announced |
| `ECDH-ES+A128KW` | key management, EC P-256/384/521 | Nimbus | |
| `ECDH-ES+A128KW` | key management, OKP X25519 | iya | Nimbus with Google Tink, its optional dependency (not added) |
| `ECDH-ES+A128KW` | key management, OKP X448 | iya | none announced |
| `ECDH-ES+A192KW` | key management, EC P-256/384/521 | Nimbus | |
| `ECDH-ES+A192KW` | key management, OKP X25519 | iya | Nimbus with Google Tink, its optional dependency (not added) |
| `ECDH-ES+A192KW` | key management, OKP X448 | iya | none announced |
| `ECDH-ES+A256KW` | key management, EC P-256/384/521 | Nimbus | |
| `ECDH-ES+A256KW` | key management, OKP X25519 | iya | Nimbus with Google Tink, its optional dependency (not added) |
| `ECDH-ES+A256KW` | key management, OKP X448 | iya | none announced |
| `ML-KEM-512` | key management | iya | none announced (draft-ietf-jose-pqc-kem) |
| `ML-KEM-768` | key management | iya | none announced (draft-ietf-jose-pqc-kem) |
| `ML-KEM-1024` | key management | iya | none announced (draft-ietf-jose-pqc-kem) |
| `ML-KEM-512+A128KW` | key management | iya | none announced (draft-ietf-jose-pqc-kem) |
| `ML-KEM-768+A192KW` | key management | iya | none announced (draft-ietf-jose-pqc-kem) |
| `ML-KEM-1024+A256KW` | key management | iya | none announced (draft-ietf-jose-pqc-kem) |
| `HPKE-0` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-1` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-2` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-3` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-4` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-5` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-6` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-7` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-8` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-9` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-10` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-11` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-12` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-13` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-14` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-15` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-16` | key management, Integrated | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-0-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-1-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-2-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-3-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-5-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-7-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-8-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-9-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-10-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-11-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-12-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-13-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-14-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-15-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `HPKE-16-KE` | key management | iya | none announced (draft-ietf-jose-hpke-encrypt) |
| `A128GCM` | content encryption | Nimbus | |
| `A192GCM` | content encryption | Nimbus | |
| `A256GCM` | content encryption | Nimbus | |
| `A128CBC-HS256` | content encryption | Nimbus | |
| `A192CBC-HS384` | content encryption | Nimbus | |
| `A256CBC-HS512` | content encryption | Nimbus | |

Every decryption failure after the header is read is one error, `the encrypted token could not be decrypted`, whatever failed (no padding or key oracle). Policy refusals (an alg or enc not accepted, CBC without the opt-in, `zip`, no key for the alg) name the reason.

**Registering the keys with iya-sts.** `Jwe.generateKey(alg)` makes a private JWK (`use` `enc`, `alg`, a `kid`; RSA 3072, `ECDH-ES*` a P-256 key without `alg`, so one key serves all four); keep it in `decryptionKeys`. `rp.encryptionJwks()` returns the public halves: register them in the client's `jwks` (or serve them at its `jwks_uri`), one key per alg (iya-sts picks the first key whose type fits, not by `kid`; an ML-KEM or post-quantum HPKE key serves only its exact `alg`). Then register `id_token_encrypted_response_alg`/`id_token_encrypted_response_enc` and `userinfo_encrypted_response_alg`/`userinfo_encrypted_response_enc`. The ML-KEM and HPKE algs are offered by iya-sts only when the realm turns on `keys.offerKemEncryption` (default off); with it off, register a classical alg. Without an `enc`, iya-sts uses `A256GCM` (or `A128CBC-HS256` where it allows CBC: set `allowCbcJwe`, or register a GCM enc).

**Interop:** `JweVectorsTest` decrypts every valid vector iya-sts's own encryption code made (`library/src/test/resources/outbound-vectors/jwe`: 66 valid, among them a nested ML-DSA-65 ID Token in X-Wing), checks the ML-KEM key derivation against the vectors' intermediate values, refuses every `--wrong-key` twin with the uniform error, and fails if an accepted alg or enc has no vector that decrypts.

**Other cryptography:** PKCE `S256` (`Codec.codeChallengeS256`; the provider must advertise `S256` when it lists methods); `state`, `nonce`, the code verifier and the session id are 32 bytes from `java.security.SecureRandom` (`Codec.randomToken`); DPoP `ath` and the `dpop_jkt` RFC 7638 SHA-256 JWK thumbprint; `at_hash`/`c_hash` as above (`IdToken.claimHash`); HMAC ID token verification with the client secret (`JwsCrypto.verifyHmac`, constant-time compare). The session and token cache (`MemorySessionStore`, `SessionStore`) holds tokens in memory, unencrypted; a store you supply is yours to protect.

**Runtime:** RSA-OAEP-256, ECDH-ES on the P-curves, AES-GCM, AES-CBC with HMAC and AES key wrap for those are Nimbus JOSE+JWT 10.11.1 on the JDK. ML-KEM, X25519/X448, the curves, SHA-3, SHAKE and KMAC for the `iya` rows are Bouncy Castle's lightweight API (`bcprov-jdk18on` 1.87); HPKE's AEADs and HKDF, and AES key wrap for the `iya` rows, are the JDK's. The one dependency added for this is Nimbus JOSE+JWT (it brings none of its own: its Bouncy Castle and Tink dependencies are optional).
