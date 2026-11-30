# ADR-0001: Short-lived SVIDs, single-use renewal and a pushed revocation feed

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

Every workload credential SpiffeBroker issues is a bearer credential to
whoever holds it (JWT-SVIDs), or proves possession of a key only the workload
holds (X.509-SVIDs). Three questions decide how much a stolen credential is
worth and what it costs to validate one:

1. **How long does a credential live?** Shorter means less value to a thief,
   but more issuance load and a tighter dependency on the broker.
2. **How does a workload keep a credential without re-attesting?**
   Attestation needs the platform's proof: a projected Kubernetes service
   account token, an OIDC token or a join token. Not every workload can
   present one again whenever it likes (a join token works once).
3. **How fast does a revocation take effect, and who has to be online for
   validation to work?** Relying parties validate on every request, so
   validation must be fast and must keep working through brief broker
   outages. It must also not trust revoked credentials for longer than a
   known bound.

The requirements add specific cases: expired and replayed tokens must be
refused, revocation must reach every replica, and validation must enforce
clock-skew bounds.

## Options considered

### A. Short-lived SVIDs, sessions, single-use renewal, pushed revocation feed

Credentials live minutes (JWT-SVIDs 5 minutes by default, at most 1 hour;
X.509-SVIDs 1 hour, at most 24). Attestation opens a **session** (24 hours by
default, at most 30 days), and every SVID carries its session ID. A workload
renews its broker SVID before expiry. Each SVID can be renewed **once**:
presenting an already-renewed SVID again is a replay, and the broker revokes
the whole session, as OAuth refresh-token rotation does on reuse. Revocations
(of an SVID, a session, a SPIFFE ID or everything a signing key signed) form
a sequenced feed in PostgreSQL. Replicas follow it with LISTEN/NOTIFY plus
polling, and SDK validators follow it through a `WatchRevocations` stream.
Validation is local: cached keys plus an in-memory revocation set.

- Validation needs no network call and no database: 9.9 µs per token on 16
  cores, 134,000/s in process through the SDK.
- A revocation reaches the other replicas in about a millisecond and SDK
  validators in under one.
- Theft of a renewable credential is **detected**: thief and owner both
  try to renew, and the second attempt revokes the session for both.
- Validators hold state (bundles, the revocation set) and must follow the
  feed; they must fail closed when they fall behind.

### B. Token introspection (RFC 7662) on every validation

Relying parties ask the broker whether a token is valid. Revocation is
immediate and validators are stateless.

- Every request of every service waits on a round trip to the broker, and
  an outage of the broker stops every service.
- Load on the broker scales with all traffic in the mesh, not with
  issuance.

### C. Short lifetimes only, no revocation

Tokens live minutes. Nothing is revoked: a compromised workload loses its
credentials when its registration entry is deleted and the last token
expires.

- Simplest. Validators need only the bundle.
- A stolen token stays valid until it expires, a stolen renewable
  credential is valid for the rest of its chain, and nobody notices either.
  There is no answer to a compromised signing key short of reissuing all
  bundles.

### D. Periodically pulled revocation lists (CRL-style) and OCSP

Validators download revocation lists every few minutes, or ask a responder
about X.509 certificates.

- A standard for X.509, but propagation takes the polling interval: with
  minutes-long tokens, revocation would barely beat expiry. OCSP brings
  back B's online dependency, and stapling does not fit JWTs.

### Summary

| | A | B | C | D |
| --- | --- | --- | --- | --- |
| Validation latency | µs, local | network round trip | µs, local | µs, local |
| Validation survives a broker outage | yes, until the staleness bound | no | yes | yes, until the list expires |
| Revocation delay | ~1 ms (push) | immediate | none possible | polling interval |
| Detects stolen renewable credentials | yes, on reuse | no | no | no |
| State in validators | bundles + revocation set | none | bundles | bundles + lists |

## Decision

Option A:

- **Lifetimes.** Defaults and maxima are configurable; registration entries
  choose within them. A token whose `exp - iat` exceeds the configured
  maximum is refused even when correctly signed (`lifetime_exceeded`), and
  so is one with an `nbf` or `iat` in the future (`not_yet_valid`).
  Clock-skew leeway is 30 s by default, at most 5 minutes.
- **Sessions and renewal.** Attestation creates a session bound to the
  registration entry. `RenewJWTSVID` marks the presented SVID renewed in the
  same transaction that issues its successor. A second renewal of the same
  SVID revokes the session (`token_replayed`), with an audit event. The
  successor keeps the session's expiry: a session ends no later than
  attestation allowed. An SVID that was renewed stays usable for exchanges
  until it expires, so in-flight requests during a renewal do not race.
- **Revocation.** `Revoke` accepts an SVID ID (JWT ID or X.509 serial), a
  session, a SPIFFE ID (every credential issued to it up to now), or a
  signing key (everything it signed). An emergency key rotation creates the
  key revocation itself. Each revocation is written in the same transaction
  as its audit event and expires when every credential it covers would have
  expired, which bounds the set's size.
- **Ordering.** Every revoking transaction increments a single feed-head
  row, so sequence numbers follow commit order and a reader that has seen
  sequence *n* has seen everything before it. Replicas apply the feed only
  in order. After its own revocation, a replica re-reads the feed rather
  than inserting out of order.
- **Fail closed.** A replica whose revocation data is older than
  `RevocationMaxStaleness` (1 minute) refuses to validate
  (`revocation_data_unavailable`) and reports itself unready. The age is
  measured on a monotonic clock, because a wall-clock step must not make
  stale data look fresh. SDK validators add the broker's own staleness to
  theirs (2 minutes in total by default).
- **Issuance re-checks the database.** The issuing transaction checks the
  stored revocations and the session. A replica whose in-memory set lags
  cannot exchange or renew a credential that was revoked elsewhere.

## Consequences

### Positive

- Relying parties validate locally in microseconds and keep working
  through broker outages shorter than the staleness bound.
- Stolen broker SVIDs are useful for minutes, and renewing one gives the
  theft away. Stolen exchanged tokens are additionally limited to one
  audience and its granted scopes.
- Replay is refused at every step: attestation tokens (single-use `jti` for
  OIDC sources that require it, and audience binding), join tokens (single
  use), renewals (single use with reuse detection) and revoked credentials
  at issuance.

### Negative, and accepted

- **A renewal retried after a lost response looks like a replay**, and
  revokes the session. The workload must attest again; the SDK does that
  automatically. Accepting retries would require an idempotency window, and
  a thief could hide inside it.
- **SPIFFE-ID revocations have one-second granularity.** `iat` is in whole
  seconds, so a credential issued in the same second as the revocation is
  revoked too. That is safe, but a workload that re-attests immediately can
  get a credential that is rejected at once; it then retries.
- **Relying parties that validate with only the JWKS** (generic OIDC
  libraries) do not see revocations; for them a token lives until it
  expires. They can use the SDK, or call `ValidateJWTSVID`.
- **Validators carry state and a stream per trust domain.** The revocation
  set grows with the revocation rate times the longest credential lifetime.
- Workloads depend on the broker every few minutes. A broker outage longer
  than the remaining lifetimes stops new issuance; SDK sources renew at half
  the lifetime, which leaves the other half as a buffer.

## Revisit when

- Revocation volume makes the in-memory set too large, e.g. if SPIFFE-ID
  revocations become routine: compact the feed into per-identity watermarks.
- Deployments span regions with separate databases: the feed needs
  per-region sequencing or a replicated log.
- Relying parties need sender-constrained JWT-SVIDs (proof of possession,
  e.g. DPoP), to make a stolen token useless rather than short-lived.
