# Threat model

SpiffeBroker issues the credentials that services use to prove who they are
to each other, so its failures become other systems' authorization failures.
This document maps the trust boundaries, walks through the threats at each
(STRIDE), and looks closely at the three that matter most for a token broker:
**token theft, replay and key compromise**. Design rationale is in
[ADR-0001](adr/0001-short-lived-svids-and-revocation-feed.md) (lifetimes,
renewal, revocation) and
[ADR-0002](adr/0002-per-tenant-trust-domains-and-key-custody.md) (tenancy,
key custody, rotation).

## Assets

| Asset | Why it matters |
| --- | --- |
| Tenant signing keys (JWT keys, X.509 CAs) | Whoever holds one can be any workload of the tenant |
| Key encryption key (KEK) | Opens every tenant's stored signing keys |
| Platform administrator token | Creates tenants and administers all of them |
| SVIDs, sessions | Bearer credentials (JWT-SVIDs) and the right to renew them |
| Attestation tokens, join tokens | Proof that buys a workload its first SVID |
| Registration entries, trust sources | Decide which workload gets which identity and scopes |
| Revocation feed | A missed revocation keeps a stolen credential alive |
| Audit log | The record of who issued, renewed, revoked and rotated what |

## Trust boundaries

```mermaid
flowchart LR
  subgraph TB1["TB1: tenant workloads (untrusted, per tenant)"]
    W["Workload pod<br/>projected SA token, SDK Source"]
    RP["Relying party<br/>SDK Validator or JWKS"]
    TA["Tenant administrator<br/>SVID with broker:* scopes"]
  end
  subgraph TB2["TB2: attestation authorities (trusted per trust source)"]
    K8S["Kubernetes API server<br/>service account issuer"]
    IDP["OIDC issuers"]
  end
  subgraph TB3["TB3: broker (trusted)"]
    B1["Broker replica"]
    B2["Broker replica"]
  end
  subgraph TB4["TB4: data and secrets"]
    PG[("PostgreSQL<br/>RLS, sealed keys, append-only audit")]
    KS["Secret store<br/>KEK, platform token, DB URLs"]
  end
  PA["Platform administrator<br/>static token"]

  K8S -- "projected token, aud spiffe://td" --> W
  W -- "attest / exchange / renew (TLS or mesh mTLS)" --> B1
  W -- "JWT-SVID, X.509 mTLS" --> RP
  RP -- "bundles, WatchRevocations" --> B2
  TA -- "admin RPCs" --> B1
  PA -- "tenant creation" --> B1
  B1 -- "JWKS over HTTPS, SSRF-guarded" --> K8S
  B1 -- "JWKS over HTTPS, SSRF-guarded" --> IDP
  B1 <-- "SQL + LISTEN/NOTIFY" --> PG
  B2 <-- "SQL + LISTEN/NOTIFY" --> PG
  KS -- "files, read at startup" --> B1
  KS -- "files, read at startup" --> B2
```

| Boundary | What crosses it | Main controls |
| --- | --- | --- |
| TB1 → TB3 | Attestation tokens, SVIDs, CSRs, admin RPCs | Signature, issuer, audience, expiry and replay checks; tenant binding; least-privilege grants; TLS or mesh mTLS; 1 MiB request limit |
| TB2 → TB3 | JWKS documents | HTTPS only; dial-time refusal of private, loopback and metadata addresses; no proxies; rate-limited refresh; or keys pinned inline |
| TB3 → TB4 | Tenant data, sealed keys, revocations, audit events | Least-privilege database role; row-level security per tenant; constraints and append-only triggers; verified TLS (`sslmode=verify-full`) |
| Secret store → TB3 | KEK, platform token, database URL | Files readable by the broker's group only, never environment variables or logs |
| TB3 → TB1 | Bundles, revocation feed, SVIDs | Bundles are public; the feed only reveals revoked IDs; SVIDs go only to the authenticated caller |

## STRIDE

| Threat | Example | Mitigation | Residual |
| --- | --- | --- | --- |
| **S**poofing a workload | Forged or foreign attestation token | Asymmetric signature against the trust source's JWKS; `iss`, `aud`, `exp`, `nbf`, `iat` checked with leeway; audience must be `spiffe://<td>`, so tokens for another tenant fail | A compromised Kubernetes node can request tokens for the pods it runs; pin entries to pod or node selectors where that matters |
| Spoofing a workload | A pod of the right namespace with the wrong service account | Entries match on every selector (`k8s:ns`, `k8s:sa`, ...); no match, no SVID (`no_matching_entry`) | Entries that select too broadly grant too broadly |
| Spoofing the broker | A rogue endpoint collecting tokens | TLS on the API (`tls.enabled`) or a mesh; clients can pin the CA (`sbctl --ca-file`, or the SDK's HTTP client) | Plaintext deployments without a mesh |
| **T**ampering | Editing keys, entries or audit rows in the database | RLS per tenant; CHECK constraints; sealed keys bound to their row by AEAD associated data; audit events and revocations append-only (triggers forbid UPDATE and TRUNCATE, even for the owner) | A database superuser can still rewrite history |
| Tampering | Altering a token's claims or algorithm | ES256 only; no `none`, HMAC or algorithm switching; strict SPIFFE ID parsing | |
| **R**epudiation | "I never revoked that" | Every issuance, renewal, revocation, rotation and admin change writes an audit event in the same transaction, with actor (SPIFFE ID or `platform-admin`), subject and request ID | Retention is configurable (at least 24 h) |
| **I**nformation disclosure | Tokens in logs | The broker never logs credentials; refusals log the reason and a description | Clients and proxies may log `Authorization` headers |
| Information disclosure | Stolen database dump | Private keys sealed with the KEK, which is not in the database; retired keys have no private half | Dump plus KEK yields current keys |
| Information disclosure | SSRF through a trust source's JWKS URL | JWKS URLs must be HTTPS and resolve to public addresses at dial time; redirects stay HTTPS; NetworkPolicy blocks the metadata service | |
| **D**enial of service | Request floods, oversized requests | Body limit, header limits and timeouts; tenant lookups cache misses too; JWKS refreshes rate-limited; watch streams capped at 15 minutes | No per-client rate limiting in the broker: put it in the ingress or mesh |
| Denial of service | PostgreSQL unavailable | Validation continues from memory for `revocationMaxStaleness` (1 min), then fails closed; issuance fails at once | Fail-closed trades availability for safety by design |
| **E**levation of privilege | A tenant administrator granting itself more | Admin scopes checked per operation; tenant admins may grant only broker scopes they hold, also via join tokens | |
| Elevation of privilege | Acting on another tenant | Every admin call is authorized against the target trust domain (`cross_tenant_request`); RLS beneath | |
| Elevation of privilege | Platform token theft | At least 32 characters, compared as SHA-256 digests in constant time, mounted as a file; can be disabled after onboarding (`platformAdmin.enabled=false`) | A long-lived static secret while enabled |

## Token theft

**A stolen audience-scoped JWT-SVID** (e.g. from a log line, a proxy or a
compromised relying party) is worth little:

- It is valid for one audience and the scopes the entry granted for it. A
  `ledger-api` token with `ledger:read` cannot write, and other services
  refuse it (`audience_mismatch`).
- It expires in minutes (5 by default, at most 1 hour), and validators
  refuse tokens whose lifetime exceeds the configured maximum, even if
  correctly signed.
- It can be revoked individually, with its session, or by SPIFFE ID. The
  revocation reaches other replicas in about a millisecond and SDK
  validators in under one (see [benchmarks](benchmarks.md)).

**A stolen broker SVID** is worth more: until it expires, the thief can
exchange it for tokens of any audience the entry grants. Renewing it gives
the theft away. The broker accepts each SVID's renewal once, so when both
the thief and the workload renew, the second renewal is detected as a replay
(`token_replayed`). The whole session is then revoked, for both of them. The
workload re-attests with its platform credential, which the thief does not
have, and the audit log records `svid.renewal_replayed`.

**A stolen X.509-SVID certificate** is useless without its private key. The
key is generated by the workload and never sent: the broker signs only CSRs
whose signature proves possession, and ignores any names the CSR requests.

**Not covered.** JWT-SVIDs are bearer tokens: within its lifetime, a stolen
token works for its intended audience. Sender-constrained tokens (DPoP or
mTLS-bound) would close this, and are future work. Relying parties that
validate with only the JWKS do not see revocations.

## Replay

| What is replayed | Defense |
| --- | --- |
| Kubernetes attestation token | Audience-bound to one tenant and required to carry `exp`; projected tokens are short-lived (10 minutes in the [example](../deploy/kubernetes/example-workload.yaml)) and rotated by the kubelet. The broker does not cap their lifetime: use projected tokens, not long-lived Secret-based ones |
| OIDC attestation token | Optionally single use: trust sources created with `--single-use` remember each `jti` until the token expires (`attestation.replayed` audit event) |
| Join token | Single use, enforced in the issuing transaction; stored only as a hash |
| Broker SVID at renewal | Single-use renewal with reuse detection, revoking the session |
| A revoked credential at another replica | Issuance re-checks the stored revocations in its transaction, so a lagging replica cannot exchange or renew it |
| JWT-SVID at a relying party | Expiry, audience and scope restrictions; local revocation checks. Within its lifetime and audience a bearer token can be replayed (see above) |

Expiry is checked with a bounded clock-skew leeway (30 s by default, at most
5 minutes), on both sides: `exp` in the past and `nbf` or `iat` in the future
are refused. Revocation staleness is measured on a monotonic clock, so a
wall-clock step cannot make stale revocation data look fresh
(`TestRevocationStalenessIgnoresWallClockSteps`).

## Key rotation and compromise

| Event | Response |
| --- | --- |
| Scheduled JWT key rotation (24 h) | A successor is published 1 h before it signs. The retired key's private half is destroyed at once, and its public key stays published until every token it signed has expired |
| Scheduled CA rotation (7 d) | The same, with 24 h of pre-publication. CAs are name-constrained to their trust domain, and a CA nearing expiry is replaced early |
| A tenant's key is compromised | `sbctl keys rotate --emergency`: a new key signs at once, the old keys are unpublished, and a key revocation rejects everything they signed. Every replica follows within milliseconds |
| The KEK is compromised | Rotate the KEK (new keys sealed with the new one), then emergency-rotate every tenant's keys, since the old KEK opens the current ones |
| The KEK is lost | Stored keys cannot be opened. Emergency-rotate every tenant: relying parties fetch the new bundles, and workloads re-attest |
| A trust source's signing key rotates | JWKS URLs are refetched when an unknown `kid` appears (rate-limited). Inline JWKS must be updated by an administrator |
| A cluster or IdP is compromised | Delete the trust source (refused while entries use it), then revoke the affected SPIFFE IDs |

All key transitions are written with their audit events, and the bundle
sequence advances, in one transaction. At most one active and one staged key
per kind exist at any time, enforced by unique indexes, so concurrent
replicas cannot fork the lifecycle.

## Residual risks

1. **Bearer JWT-SVIDs** can be replayed to their audience within their
   lifetime. Mitigated by minutes-long lifetimes, audience and scope limits,
   and revocation; closed only by sender-constrained tokens.
2. **Renewal retries look like replays.** A renewal whose response was lost,
   retried, revokes the session; the workload must attest again (the SDK
   does).
3. **SPIFFE-ID revocations cover the whole second** in which they are made,
   because `iat` has one-second precision. This errs on the safe side.
4. **No rate limiting in the broker.** Deploy behind an ingress or mesh that
   limits per client.
5. **KEK plus database dump yields current signing keys.** Keep the KEK in
   a secret store, and rotate it.
6. **Validation fails closed** when a replica cannot refresh revocations for
   a minute: a PostgreSQL outage becomes a validation outage after
   `revocationMaxStaleness`. SDK validators fail closed after their own
   bound, 2 minutes by default.
7. **JWKS-only relying parties** see expiry but not revocation.
8. **The platform administrator token** is a long-lived static secret.
   Disable it after onboarding.
9. **The development issuer** (`cmd/devissuer`) mints tokens for any
   workload. It exists for compose and tests only; compose binds every port
   to localhost.
