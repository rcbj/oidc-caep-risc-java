---
title: The sign-in token cache
---

# The sign-in token cache

`RelyingParty.complete(query, transaction, sessionId)` keeps a sign-in's tokens (access token, refresh token, ID token, scope, expiry) under the application's session identifier, and `sessionAccessToken(sessionId)` hands back a valid access token, refreshing it when fewer than 30 seconds remain. Nothing that was cached before is cached less: the ID token, its claims and the refresh token stay, because applications use them. This page lists how the cache protects them, and every option with its default.

## Defaults

A relying party built with nothing but its usual configuration (issuer or `metadataUrl`, client id, client secret or key, redirect URI) needs nothing else: no store, no key, no service.

| Feature | Default | How to change it |
|---|---|---|
| Entries encrypted (AES-256-GCM) in the default `MemorySessionStore` | **on**, under a random key made when the relying party is built | — |
| Store slots are a keyed hash of the session id, never the id | **on** (HMAC-SHA-256; SHA-256 for a store with no key) | — |
| Idle timeout, checked at every read | **on**, 24 hours | `tokenCache.idleTimeoutSec`; `0` turns it off |
| Absolute lifetime, checked at every read | **on**, 30 days | `tokenCache.absoluteLifetimeSec`; `0` turns it off |
| One refresh at a time per session, written back by compare-and-set | **on** | — |
| Tokens, keys and secrets kept out of every `toString()` | **on** | — |
| Plaintext and key bytes wiped after use | **on** (see *Wiping*) | — |
| Cached tokens removed on Shared Signals events | **on once a receiver is built with `.relyingParty(rp)`**; no receiver, nothing changes | `signals: false` turns signals off altogether |
| Encryption of an application's own (shared or persistent) store | **off**: entries kept as before, one warning | `rp.sessionStore(store, CacheKeyProvider)` |
| DPoP | unchanged: `dpop` `auto` (used when the provider advertises it) | `dpop`: `never`, `auto`, `always` |
| Process hardening (core dumps) | **off**; an operator's choice | see *Process hardening* |

```json
{ "tokenCache": { "idleTimeoutSec": 86400, "absoluteLifetimeSec": 2592000 } }
```

`tokenCache` accepts only those two keys; anything else is a configuration error.

## Encrypted entries

What a store holds for a session is an envelope, never the tokens:

```json
{"v":1,"kid":"…","g":"<sign-in marker>","nonce":"<12 random bytes, base64url>","ct":"<AES-256-GCM ciphertext and 128-bit tag, base64url>"}
```

The cipher is the JDK's `AES/GCM/NoPadding`, with a fresh random nonce for every write. The additional authenticated data is `iya-token-cache/v1`, the store namespace, the slot and the `kid`, each as a four-byte big-endian length and its UTF-8 bytes, so an envelope copied to another slot or another store does not open. The plaintext is the entry's JSON, including `createdAt` and `lastUsedAt`.

A session's envelope also carries `"g"`, its sign-in marker: a random value set when the session is signed in and kept unchanged when it is touched, refreshed or sealed again. It is in the clear, so a process that cannot open the entry can still tell one sign-in from the next, and it is a fifth part of the additional authenticated data, so it cannot be changed, added or removed without the envelope failing to open. An envelope written before the marker existed (only by a development build; the cache has not been released without it) has none: it is never captured, so a process that cannot open it keeps it until it expires. Index entries carry no marker.

A `SessionStore` stores a `SessionTokens` record. A sealed entry is a `SessionTokens` whose `tokenType` is `iya-token-cache/v1` and whose `accessToken` is the envelope, every other field empty (`SessionTokens.isSealed()`), so a shared store that already writes the seven fields of `SessionTokens` keeps sealed entries without change.

**An entry that is not sound is no session, and is deleted.** A changed byte, an envelope moved from another slot or namespace, or a plaintext entry in a store that now has a key: the entry is deleted, `sessionTokens()` returns null, `sessionAccessToken()` throws `OidcError` code `session` as for a signed-out session, and the person signs in again. It is never an error of its own kind.

**An entry under a key the provider cannot give now is kept.** When the envelope's `kid` is one the provider does not hold (another process already switched to a new key) or the provider throws (a KMS that did not answer), the entry is no session for that read, and nothing is deleted or overwritten. Once the provider has the key, or answers again, the session is there.

**A session is listed before it is written.** A sign-in first adds the session to the index entries for its subject, `sid` and email, and only then writes the session, so a session is not left in the store where a revocation cannot find it. A revocation of the same person that is processed while the sign-in is still running may miss that new session; the next revocation, or the session's idle and absolute lifetimes, cover it. When one of those index entries is sealed under a key this process does not hold yet, the sign-in is refused with `OidcError` code `session` (sign in again in a moment), and the index entries already written for it are taken back; so are they when the session write itself fails. Only the entries this sign-in added are taken back: a session it would have replaced stays listed.

**The index lists are bounded and kept clean.** A session leaves its lists when it is signed out, revoked, refused by the provider (`invalid_grant`) or found expired at read. A listed session that is absent from the store is pruned only after five minutes, because until then it may be a sign-in that has not written its session yet. A list holds at most 256 sessions per subject, `sid` or email, and the oldest go first. A session that goes from its subject or `sid` list is signed out, because every revocation of a person goes through the subject list and a `session-revoked` that names only a `sid` goes through the `sid` list; one that goes from an email list is only dropped from it. A sign-in again under a session that is already listed writes the list again, so a list lasts as long as the newest session in it. An email is listed only when the ID Token says `email_verified` is the boolean `true`; any other value, the string `"true"` included, is not verified. The same holds for the Shared Signals receiver's own index: an email is matched only when verified (`MemorySessionIndex.trackedFromLogin` lists it only then, and a session the application tracks with `"emailVerified"` set to anything but true is not listed under its email). Add Subject uses the email the index lists. For an event that names only a provider session, a session in it that cannot be opened here is captured from the provider session's listing; its owner not being known yet does not keep the capture from completing, and the next try decides it by the capture. What happens when that session is removed before its owner is known is under *A session this process cannot open*, below.

## Key providers

`CacheKeyProvider` has `current()` (the kid and key new entries are sealed with), `byId(kid)` (the key an envelope names, or null) and `indexKey()` (the HMAC key for slots).

- **The default store** (`MemorySessionStore`, also when installed with `rp.sessionStore(new MemorySessionStore())`) uses `CacheKeyProvider.random()`: a 32-byte AES key and a 32-byte index key from `SecureRandom`, held only in that object, never exported, never logged. Its sessions do not survive a restart, as before.
- **An application's own store** (Redis, SQL, anything several processes share) has no key unless the application gives one. Without one its entries are kept unsealed, as before, still under hashed slots, and the relying party logs one warning naming `RelyingParty.sessionStore(SessionStore, CacheKeyProvider)`.
- **`CacheKeyProvider.of(keys, currentKid, indexKey)`** takes keys from the application's configuration or secret store: every key that may still be needed by kid (32 bytes each), the kid to write with, and a 32-byte index key. Every process sharing the store needs the same provider.
- **A KMS** is the application's own implementation of the interface: `current()` and `byId()` return data keys the KMS released or unwrapped. No KMS SDK is a dependency of this library.

**Rotation:** first give every process the new key in `byId`, then make it current, and keep the old one in `byId` until entries sealed under it have expired (the absolute lifetime at most). A process that does not hold the new key yet keeps the entries sealed under it and treats them as signed out until it does. **Keep the index key** when rotating: a new index key moves every slot, and every session is lost.

## Slots

The store is keyed by `base64url(HMAC-SHA-256(indexKey, len‖namespace‖len‖sessionId))`, or SHA-256 of the same bytes for a store with no key. The same holds for the index the Shared Signals revocation uses (subject, provider session `sid`, email to sessions), which lives in the same store under namespaces of its own.

**`rp.sessionStore().get(...)` now returns sealed records** (`SessionTokens.isSealed()`), keyed by slot: code that read tokens straight from the store reads them through `rp.sessionTokens(sessionId)` instead. **Upgrading changes the slots**, so sessions an earlier version wrote to a persistent store are not found: each person signs in once more. `rp.storeSession(sessionId, tokens)` writes tokens obtained elsewhere (for example read from the old store) under the new rules. Read the cache through `rp.sessionTokens(sessionId)`, never through `rp.sessionStore()`.

## Lifetimes

Each entry carries `createdAt` and `lastUsedAt`. An entry without them (written by an earlier version) is stamped with the time of its first read, which it is written back with at once, so its lifetimes run from then. Its sign-in time is then recorded as not known, as a negative `createdAt` (first seen at `-createdAt`); so is that of a session `storeSession` is given without a `createdAt`. A refresh keeps the sign-in time. A revocation applied late (below) removes a session whose sign-in time is not known whatever its bound. **A store with no key keeps a session as the record's nine fields** (`subject`, `accessToken`, `tokenType`, `refreshToken`, `idToken`, `expiresAt`, `scope`, `createdAt`, `lastUsedAt`); one that keeps only the first seven loses the two times on every write, so its sessions are stamped anew at each read and never expire. A sealed entry carries the times inside its envelope. At every read, an entry idle for `tokenCache.idleTimeoutSec` or older than `tokenCache.absoluteLifetimeSec` is deleted and reported as no session. There are no timers. `lastUsedAt` is written back at most once a minute, by compare-and-set, so most reads write nothing. An entry written by an earlier version has no times and gains them at its first read.

## Refresh

- **Single-flight:** inside one process, one refresh runs per session; concurrent callers wait for its result.
- **Compare-and-set:** the refreshed tokens are written only if the entry is still the one that was read. A session signed out or revoked while the refresh ran stays removed; `sessionAccessToken()` reports that it ended.
- **A rotated refresh token:** when the provider answers `invalid_grant`, the entry is read again; if another process already rotated it, its tokens are used. Otherwise the entry is removed and the person is signed out.
- `SessionStore.compareAndSet(slot, expected, next)` (`next` null removes) is atomic in `MemorySessionStore`. The interface's default reads, compares and writes under the store object's monitor: atomic in one process only. **A shared store should implement it** with its own conditional write (a Redis transaction or script, `UPDATE … WHERE value = ?`); otherwise two processes refreshing the same session at once may both refresh, and the second write wins.

## Revocation on Shared Signals

A `SignalsReceiver` built with `.relyingParty(rp)` removes cached tokens through `rp.revokeCachedSessions(subject, sid, email)`, which goes through the store, so a session signed in through another process sharing the store is removed too. What the receiver already did (`onEndSessions`, Remove Subject, the handlers) is unchanged. A revocation goes on past a session it cannot open or remove now and fails once at the end (`OidcError` code `session`), so the other sessions go in the same pass and the rest stay listed for the next try.

**A session this process cannot open** (sealed under a key it does not hold yet, or a provider that failed) follows one rule. Within the 15-minute redelivery bound it is NOT deleted: the revocation fails, so the SET stays unacknowledged and is delivered again, and an owner whose session cannot be read yet is found again on redelivery. The sessions that could not be opened at the SET's first failure are captured with their sign-in markers. Past the bound, the retry deletes, by compare-and-set, only those captured sign-ins that it still cannot open; a different marker in the same place is a newer sign-in and is kept. When the person's list was read at the first failure, a session not on it is a newer sign-in: it is kept, and is no failure. When the list could not be read then (or a session on it could not be fetched), nothing was captured: until a capture is complete the retry deletes nothing it cannot open and counts as a failure. Each attempt takes a fresh capture of what it cannot open; the first attempt that reads every listing it needs becomes the capture, and the same rule applies from then on, so a session listed after it is kept. A retry past its deadline is dropped and logged once, as before. For an event that names only a provider session, the capture is complete only once the provider session's listing and every owner's lists have been read. A captured session in it whose owner cannot be found yet is removed, and what it held is kept in memory with the retry until it can be opened (the bytes of a removed session are kept by the same compare-and-set that removes it, and the kept bytes cover every pass, up to 64 MiB in all, past which it is not removed and the revocation stays pending); then the owner's other sessions are revoked under the same cut-off, and at the retry deadline the receiver gives up with one log line. A session that keeps changing while it is being removed is not counted as kept: the revocation fails and is tried again. A sign-out (`removeSession`) still removes a session it cannot open. `rp.revokeCachedSessions(subject, sid, email, createdAtOrBefore, captured, unreadable)` and `rp.revokeCachedSession(sessionId, …)` are the forms the receiver uses; `RelyingParty.UnreadableSessions` holds a capture (at most 1,024 sessions). When a SET ends several sessions, `onEndSessions` is told about all of them before any is removed, so a redelivery after a partial failure loses none. A throw from `onEndSessions` is logged; the sessions still leave the receiver's index, the removals still run, and the SET is acknowledged. `rp.revokeCachedSessions(subject, sid, email, createdAtOrBefore)` removes only the sessions created at or before `createdAtOrBefore` (epoch milliseconds), and every session whose sign-in time is not known; the receiver uses it for a revocation it applies late.

| Event | What is removed |
|---|---|
| CAEP `session-revoked` | the provider session's sessions when the subject names one (`complex` with a `session`), otherwise every session of the person |
| CAEP `credential-change`, `token-claims-change` | every session of the person, even when the subject also names a provider session; the next request signs in again |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | every session of the person, even when the subject also names a provider session |

The person is the `iss_sub` subject's `sub`, else its email. Only `session-revoked` is narrowed to a provider session; an account-wide event ends every session of the person. An account-wide event whose subject names only a provider session ends every session of the people that provider session's sessions belong to (`rp.revokeCachedSessionsOfOwners(sid, createdAtOrBefore)` through the store, together with the owners the receiver's own index knows), and only that provider session's sessions when no owner is found. Every event in the table is acted on whenever it is delivered. When the store's index cannot be read by the receiving process (a key it does not hold yet, a provider that failed), the sessions the receiver's own index matched are still removed, and the SET is left unacknowledged, neither accepted nor refused, so the transmitter delivers it again; `onEndSessions` and the handlers may then see it twice. A batch in which nothing could be applied is not polled again at once; the receiver waits for its poll interval. A SET that cannot be applied is delivered again for at most 15 minutes from its first failure here, however often it comes in that time; one whose `iat` is already more than 15 minutes old is past the limit at its first failure. The first failures are remembered for at most 10,000 SETs; one whose record was evicted is past the limit at its next failure, never given a fresh window. Past the limit it is refused (`invalid_request`) and logged at error level as `ssf-redelivery-limit` with its `jti`, event types and the kind of failure, so it stops coming back. Its revocation is not dropped: the receiver keeps the event type and subject and applies them again at every poll (at most 100 of them, or for 2 seconds, per poll, each failing one moving to the back so every one gets its turn, and a poll whose budget runs out says so once in the log) until they succeed, for up to the absolute lifetime (30 days when that is off), after which it is dropped. Applied late, a revocation removes only the sessions created at or before the earlier of the end of the SET's `iat` second and the time the SET first failed here, plus an allowed clock skew (`revocationClockSkewSec`, 60 seconds by default), so a sign-in after the event stays and a provider clock far ahead cannot widen it; a SET without `iat` uses the receiver's clock at its delivery instead. The same event and subject kept twice keep the later of the two times. At most 10,000 are kept; when the list is full the oldest is dropped and logged as `ssf-retry-limit`. The list is in this process's memory only, and `retriesPending()` reports its length. An event the application names in `endOn` is also added to the stream's requested events. The default `eventsRequested` is unchanged, so an existing stream is not changed on upgrade; RISC `identifier-changed` is not in it, and an application that wants it adds it to `eventsRequested`. With no receiver, or one built without `.relyingParty(rp)`, nothing is removed by this library.

## Redaction

`SessionTokens`, `RelyingParty.Login`, `RelyingParty.Credentials`, `RelyingParty.Transaction`, `CacheKeyProvider` and its keys, `MemorySessionStore` and `RelyingParty` print no token, refresh token, ID token, state, nonce, code verifier, session handle, client secret or key in `toString()`. No log line or error message of the library carries one.

## Wiping

The sealed plaintext and every key array the library builds are overwritten with `Arrays.fill` after use. A token itself is a Java `String`, which cannot be wiped: it stays in the heap until it is collected.

## Process hardening

A library should not change its host process, so it does not. On Linux the operator can keep tokens out of core dumps with `ulimit -c 0` (or `LimitCORE=0` in a systemd unit) and `-XX:-CreateCoredumpOnCrash`, and should not run the JVM with heap dumps on error (`-XX:+HeapDumpOnOutOfMemoryError`) where a dump could be read by someone else.
