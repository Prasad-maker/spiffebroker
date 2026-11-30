# SpiffeBroker Helm chart

Deploys SpiffeBroker on Kubernetes: the broker replicas and the database
migrations. The chart includes autoscaling, a disruption budget,
NetworkPolicies, restricted pod security, optional TLS from cert-manager and
optional Prometheus Operator integration.

Requirements: Kubernetes 1.29+, and Helm 3 or 4. The chart is tested with
Helm 3.20 and 4.0, both statically (`scripts/chart-check.sh`) and on a live
kind cluster (`scripts/kind-e2e.sh`). On the cluster, real pods attest with
their projected service account tokens.

## What gets installed

`<fullname>` is the release name, or `<release>-spiffebroker` when the release
name does not contain `spiffebroker`.

| Resource | Purpose |
| --- | --- |
| Deployment `<fullname>` | Broker replicas: API on port 8080 (Connect, gRPC, gRPC-Web, HTTP/JSON, OIDC discovery, RFC 8693 token endpoint), admin on 9090 |
| Service `<fullname>` | The API, on port 443 with `tls.enabled`, otherwise 80 |
| Service `<fullname>-headless` | Every ready replica, for gRPC clients that balance per request |
| Service `<fullname>-admin` | Admin port 9090: `/metrics`, `/healthz`, `/readyz` |
| Job `<fullname>-migrate` | Pre-install and pre-upgrade hook that runs `spiffebroker migrate up` as the schema owner |
| ConfigMap `<fullname>-config` | `SPIFFEBROKER_*` settings from `config.*` |
| Secret `<fullname>-secrets` | Credentials from inline values, only when `secrets.existingSecret` is empty |
| Certificate `<fullname>` | Optional cert-manager certificate for the API (`tls.certManager`) |
| HorizontalPodAutoscaler | CPU-based scaling |
| PodDisruptionBudget | At most one replica voluntarily evicted at a time |
| NetworkPolicies | Ingress and egress allow-lists for the broker and the migration Job |
| Ingress | Optional, for relying parties and clients outside the cluster |
| ServiceMonitor, PrometheusRule | Optional Prometheus Operator integration ([alert rules](files/alerts.yml)) |
| `helm test` hooks | A pod that checks a replica's `/readyz`, and the egress policy it needs |

## Prerequisites

- **PostgreSQL 15+ with the SpiffeBroker roles.** Run
  [`deploy/sql/bootstrap-roles.sql`](../../sql/bootstrap-roles.sql) once as a
  superuser or a role with `CREATEROLE`; the command is in the file's header.
  The broker connects as `spiffebroker_broker`, which row-level security
  confines to one tenant per transaction. Only the migration Job uses
  `spiffebroker_owner`.
- **A key encryption key (KEK):** 32 random bytes (`openssl rand -hex 32`).
  It seals every tenant's signing keys in the database. Back it up: without
  it, the stored keys cannot be opened and every tenant needs an emergency
  rotation.

## Installing

1. Create the credentials Secret outside the chart, for example with External
   Secrets Operator, Sealed Secrets or kubectl:

   ```sh
   kubectl create namespace identity
   kubectl -n identity create secret generic spiffebroker-credentials \
     --from-literal=database-url='postgres://spiffebroker_broker:...@db.internal:5432/spiffebroker?sslmode=verify-full&sslrootcert=/etc/spiffebroker/database-ca/ca.crt' \
     --from-literal=migrate-database-url='postgres://spiffebroker_owner:...@db.internal:5432/spiffebroker?sslmode=verify-full&sslrootcert=/etc/spiffebroker/database-ca/ca.crt' \
     --from-literal=key-encryption-key="$(openssl rand -hex 32)" \
     --from-literal=platform-admin-token="$(openssl rand -hex 32)"
   ```

2. If the database certificate is not signed by a public CA, put the CA
   bundle in a ConfigMap and set `databaseCA.configMap`:

   ```sh
   curl -fsSLo global-bundle.pem https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
   kubectl -n identity create configmap rds-ca --from-file=global-bundle.pem
   ```

3. Install:

   ```sh
   helm install spiffebroker deploy/helm/spiffebroker -n identity \
     --set secrets.existingSecret=spiffebroker-credentials \
     --set databaseCA.configMap=rds-ca --set databaseCA.key=global-bundle.pem \
     --set config.publicURL=https://identity.example.com
   ```

   [`ci/production-values.yaml`](ci/production-values.yaml) is a complete
   production-like example: a pinned image digest, TLS from cert-manager, a
   public ingress and Prometheus Operator.

4. Onboard a tenant and trust the cluster's service account issuer: the
   release notes print the commands. For EKS, GKE and AKS, the issuer
   publishes its keys at a public HTTPS URL, so register it with
   `--jwks-url` and the broker follows key rotations. For other clusters,
   pass the keys inline: `--jwks-file <(kubectl get --raw /openid/v1/jwks)`.
   The broker refuses JWKS URLs that resolve to private addresses (SSRF
   protection), and inline keys must be updated when the cluster rotates
   its service account signing key.

5. Register workloads (`sbctl entry create`) and give their pods a projected
   service account token for the audience `spiffe://<trust domain>`; see
   [`deploy/kubernetes/example-workload.yaml`](../../kubernetes/example-workload.yaml).

## Configuration

Every value is documented in [`values.yaml`](values.yaml), and
[`values.schema.json`](values.schema.json) rejects unknown keys, malformed
durations and invalid enums when Helm renders the chart. The most important
settings:

| Value | Default | Meaning |
| --- | --- | --- |
| `config.publicURL` | ingress host or Service URL | Base URL of the API. JWT-SVID issuers are `<publicURL>/td/<trust domain>`: changing it invalidates the tokens in circulation |
| `config.ttl.*` | JWT 5m (max 1h), X.509 1h (max 24h), session 24h (max 30d) | Credential lifetimes; entries choose within the bounds |
| `config.rotation.*` | JWT keys 24h, CAs 7d; pre-published 1h and 24h | Signing key rotation schedule |
| `config.revocationMaxStaleness` | 1m | Replicas refuse to validate once their revocation data is older (fail closed) |
| `config.clockSkewLeeway` | 30s | Clock difference tolerated on `exp`, `nbf` and `iat` |
| `platformAdmin.enabled` | true | Mount the platform administrator token; see [Security](#security) |
| `tls.enabled` | false | TLS on the API port; otherwise cleartext HTTP/1.1 and HTTP/2 for a mesh or ingress |
| `env` | `{}` | Any other `SPIFFEBROKER_*` setting |

The broker reads every credential from a file under
`/etc/spiffebroker/secrets` (`SPIFFEBROKER_*_FILE`), never from environment
variables. Pods read the files at startup, so restart them after changing
an existing Secret. With inline values, the checksum annotation rolls the
pods automatically.

## Upgrades, hooks and uninstall

- The migration Job runs before every install and upgrade as a hook, using
  only the owner's database URL. The previous release keeps serving during
  the rollout, so migrations stay backward compatible (expand, then contract
  in a later release).
- Rollouts never reduce capacity (`maxUnavailable: 0`). A terminating replica
  first fails readiness for `drainDelay`, so endpoints stop routing to it,
  then finishes in-flight requests within `shutdownTimeout`. It also closes
  revocation watch streams, so SDK validators reconnect to another replica
  without missing a revocation: they resume from their last sequence number.
- Helm keeps hook resources on uninstall: delete the inline-values Secret by
  hand if you used one. The database is untouched.

### Rotating the key encryption key

New signing keys are sealed with the current KEK. Older keys stay sealed
with the KEK that was current when they were created. A key's private half
is destroyed when it retires, so an old KEK is only needed while keys it
sealed are staged or active. That lasts at most the longest rotation period
plus its pre-publication: 7d + 24h for X.509 CAs by default.

1. Generate a new KEK. Store it under `key-encryption-key`, and the old one
   under `previous-key-encryption-keys` (comma-separated if there are several).
2. Upgrade with `--set secrets.rotatingKeyEncryptionKey=true`, and restart
   the pods if the Secret is external. New keys are now sealed with the new
   KEK.
3. Once that window has passed, every key sealed with the old KEK has
   retired. Upgrade with `rotatingKeyEncryptionKey=false` and delete the old
   KEK.

## Network policies

With `networkPolicy.enabled` (the default), the broker accepts:

- the API port from every source (`networkPolicy.apiIngressFrom` narrows
  it), since workloads in any namespace attest, renew and validate.
- the admin port from `networkPolicy.metricsFrom` (by default, the
  `monitoring` namespace) and the chart's test pod.

Egress is allowed to DNS, PostgreSQL and HTTPS, except to the cloud
instance metadata address. HTTPS is needed to fetch the trust sources' JWKS
documents. The migration Job gets the same egress through a hook policy, so
it also works in namespaces whose default policy denies egress.
`scripts/kind-e2e.sh` checks these rules from allowed and denied peers in a
namespace that denies everything else.

## Monitoring

`serviceMonitor.enabled` scrapes the admin Service. `prometheusRule.enabled`
installs [`files/alerts.yml`](files/alerts.yml), which alerts on:

- revocation data going stale, before validation starts failing closed
- lost change notifications, which slow propagation to the polling interval
- detected replays, a sign of token theft
- server errors
- slow issuance
- database pool saturation

`promtool check rules` validates the file in `scripts/chart-check.sh`.

## Security

- Pods run as non-root (UID 65532) with a read-only root filesystem, no
  capabilities and the `RuntimeDefault` seccomp profile. They pass the
  restricted Pod Security Standard. The service account has no Kubernetes
  API token: the broker never calls the API server.
- The KEK, database URLs and platform token reach the broker as files
  readable only by its group (mode 0440). `scripts/chart-check.sh` verifies
  that no credential appears in any rendered manifest other than the Secret.
- The platform administrator token is the only long-lived credential, and
  only it can create tenants. Tenant administrators use their own
  short-lived SVIDs, carrying the `broker:*` scopes their registration entry
  grants. Once tenants are onboarded, set `platformAdmin.enabled=false` and
  treat the token as break-glass.

## Testing the chart

```sh
make chart-check   # promtool, helm lint/template with every ci/*-values.yaml, kubeconform, credential and failure checks
make kind-e2e      # live install on kind: hooks, helm test, NetworkPolicies, real pod attestation, verified database TLS, upgrade
```
