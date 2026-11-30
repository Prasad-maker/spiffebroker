# ADR-0002: Per-tenant trust domains, envelope-encrypted keys in PostgreSQL, staged rotation

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

SpiffeBroker is multi-tenant. Each tenant registers its own workloads,
trusts its own attestation sources (clusters, OIDC issuers) and is
administered by its own people. The signing keys behind its SVIDs are the
most valuable thing the broker holds: whoever has them can be any workload
of the tenant to every relying party.

Two decisions follow:

1. **Isolation.** What separates one tenant's identities and keys from
   another's? A mistake in one tenant's configuration, or the compromise of
   one tenant's key, must not reach the others. A relying party of one
   tenant must not accept another tenant's tokens by accident.
2. **Custody and rotation.** Where do private keys live, who can read them,
   and how do they rotate without breaking validation? Relying parties cache
   bundles, so a new key must be published before it signs, and an old one
   must stay published while tokens it signed are still valid. A compromised
   key must be replaceable at once.

Signing sits on the issuance path, which every workload hits every few
minutes; the benchmarks run at about 10,000 issuances per second.

## Options considered

### Isolation

- **A. One trust domain per tenant** (`spiffe://acme.example`), with its own
  JWT signing keys and X.509 CA, its own bundle, its own OIDC issuer URL
  (`<public URL>/td/<trust domain>`) and its own revocation feed.
- **B. One shared trust domain** with a path prefix per tenant
  (`spiffe://broker/tenants/acme/...`) and shared keys. One bundle to
  distribute, but every relying party must check the prefix, or it accepts
  every tenant's tokens. One compromised key compromises every tenant.
- **C. One broker deployment per tenant.** The strongest separation, but
  N deployments and databases to operate, upgrade and monitor.

### Custody

- **1. A cloud KMS or HSM signs every token** (AWS KMS, Cloud KMS). Private
  keys never leave the HSM, but every issuance pays a network round trip,
  per-request cost and the provider's request quotas, and a KMS outage stops
  issuance. Per-tenant keys rotating daily multiply the KMS keys to manage.
- **2. HashiCorp Vault transit.** Like 1, plus a Vault cluster to operate.
- **3. Envelope encryption in PostgreSQL.** The broker generates keys,
  seals each private key with a key encryption key (KEK) that never touches
  the database, and signs in process. The KEK itself can come from any
  secret store, including a KMS.

## Decision

**A and 3**, with a staged rotation lifecycle.

### Isolation

- Every request names its trust domain, and every credential is checked
  against it: an SVID of `acme.test` cannot obtain credentials in
  `globex.test` (`trust_domain_mismatch`), and a tenant administrator's
  SVID cannot act on another tenant (`cross_tenant_request`).
- An attestation token is bound to one tenant by its audience, which must
  be `spiffe://<trust domain>` or a path under it. Two tenants can trust the
  same Kubernetes cluster, and a pod's token for one is refused by the other
  (`attestation_failed`).
- PostgreSQL row-level security confines the broker's database role to one
  tenant per transaction (`spiffebroker.tenant_id`). A bug that forgets a
  `WHERE tenant_id` returns nothing rather than another tenant's rows.
- Each tenant's CA is **name-constrained** to its trust domain (a critical
  `PermittedURIDomains` extension, path length zero), so even a leaked CA
  cannot sign SVIDs that conforming validators accept for another trust
  domain.
- Tenant administrators can grant only the broker scopes they hold
  themselves, including through join tokens (no privilege escalation).

### Custody

- Keys are ECDSA P-256. JWT-SVIDs use ES256, the only algorithm validators
  accept (no `none`, no HMAC, no algorithm confusion).
- Private keys are sealed with AES-256-GCM under the KEK. The associated
  data binds each ciphertext to its tenant, kind and key ID, so a sealed key
  copied to another row does not open. Each ciphertext records a 4-byte
  fingerprint of its KEK, so KEKs can rotate: new keys are sealed with the
  current KEK, and previous KEKs only open existing keys.
- The broker unseals keys into an in-memory key ring per tenant, refreshed
  on change notifications or after 30 seconds.
- The KEK reaches the broker as a file (`SPIFFEBROKER_KEY_ENCRYPTION_KEY_FILE`),
  never through the database, so a database dump alone yields no usable key.

### Rotation lifecycle

```
staged ──(pre-publication: 1 h JWT, 24 h CA)──▶ active ──(period: 24 h JWT, 7 d CA)──▶ retired ──(overlap)──▶ expired
published, not signing                         signing                               published, private key destroyed   unpublished
```

- A successor is **staged** (published in bundles and JWKS) at least the
  bundle refresh hint before it signs, so relying parties have it first.
- At the end of the period the successor becomes **active** and the old key
  **retires**: its private key is destroyed in the same transaction (a
  CHECK constraint forbids a retired key with one), but its public key stays
  published for the **overlap**: the longest credential lifetime plus clock
  leeway, the key ring cache time and a minute. Then it **expires** and is
  unpublished.
- CA certificates are valid for twice the whole lifecycle, and a CA close
  to its `NotAfter` is replaced early, so no leaf outlives its issuer.
- Partial unique indexes allow at most one active and one staged key per
  kind and tenant, so concurrent rotations on several replicas cannot fork
  the lifecycle. Every transition increments the tenant's bundle sequence
  and writes an audit event in the same transaction.
- **Emergency rotation** for a compromised key: a new key signs at once,
  every old key of that kind expires and is unpublished immediately, and a
  key revocation rejects everything they signed, through the revocation
  feed (ADR-0001).

## Consequences

### Positive

- The blast radius of a key compromise, a misconfigured trust source or a
  hostile tenant administrator is one tenant.
- Signing takes about 10 µs in process, with no external dependency on the
  issuance path.
- Scheduled rotation needs no coordination with relying parties beyond
  refreshing bundles at the advertised interval, and emergency rotation
  takes effect on every replica within milliseconds.
- Destroying private keys at retirement means a database dump plus the KEK
  yields only staged and active keys, never the history.

### Negative, and accepted

- **The KEK is the master secret.** With it and a database dump, an
  attacker gets every tenant's current keys. Mitigations: it is mounted as
  a file from a secret store and never logged; it rotates without downtime;
  current keys live at most a day (JWT) or a week (CA). Emergency rotation
  of every tenant is the recovery.
- **Unsealed keys live in broker memory**, so a heap dump or core dump of a
  broker exposes them. Pods run as non-root with a read-only filesystem and
  no capabilities, and they mount no service account token.
- **No HSM custody.** Compliance regimes that require keys to stay in a
  FIPS 140-3 Level 3 module are not met.
- More bundles: a relying party that trusts several tenants fetches one per
  trust domain (the SDK does this per configured trust domain).

## Revisit when

- Compliance requires HSM custody: keep the KEK in a KMS and decrypt it at
  startup (signing stays local), or sign X.509 CAs' certificates in the KMS.
- A tenant needs to bring its own keys or its own upstream CA: support an
  intermediate CA signed by the tenant's PKI instead of a self-signed root.
- The number of tenants makes per-tenant key rings a memory concern: load
  key rings lazily and evict idle tenants.
