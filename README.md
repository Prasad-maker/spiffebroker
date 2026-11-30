# SpiffeBroker

[![CI](https://github.com/Prasad-maker/spiffebroker/actions/workflows/ci.yml/badge.svg)](https://github.com/Prasad-maker/spiffebroker/actions/workflows/ci.yml)

SpiffeBroker is a multi-tenant workload identity and authorization broker
written in Go. Workloads prove what they are with credentials their platform
already gives them: Kubernetes service account tokens, OIDC tokens or
single-use join tokens. In exchange they get short-lived
[SPIFFE](https://spiffe.io) identities, as JWT-SVIDs and X.509-SVIDs, scoped
to exactly the audiences and permissions their registration grants. Relying
parties validate those credentials locally in microseconds, and learn of
revocations within a millisecond.

- **Attestation, not secrets.** A pod's projected service account token is
  verified against its cluster's issuer, turned into selectors
  (`k8s:ns:payments`, `k8s:sa:api`, ...) and matched to a registration entry
  that names its SPIFFE ID. No long-lived secret is ever handed out.
- **Short-lived credentials with replay detection.** JWT-SVIDs live 5
  minutes and X.509-SVIDs 1 hour by default. Renewal is single use: a
  renewed SVID presented again is a replay, and the broker revokes its whole
  session.
- **Least privilege.** Entries grant audiences and scopes. A workload trades
  its broker SVID for a token scoped to one audience (token exchange, also
  as [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)), and gets nothing it
  was not granted.
- **Revocation that propagates.** Revoke an SVID, a session, a SPIFFE ID or
  everything a key signed. Replicas learn through PostgreSQL LISTEN/NOTIFY,
  and SDK validators through a stream. Both fail closed if they fall behind.
- **Tenant isolation.** Every tenant is its own SPIFFE trust domain, with
  its own signing keys, name-constrained X.509 CA, bundle, OIDC issuer and
  revocation feed. Isolation holds in the API, in the service layer and in
  PostgreSQL row-level security.
- **Keys handled carefully.** Signing keys are envelope-encrypted in
  PostgreSQL, pre-published before they sign and destroyed when they retire.
  Rotation is scheduled; emergency rotation takes effect everywhere at once.
- **One API, four protocols.** [Connect](https://connectrpc.com) serves
  gRPC, gRPC-Web and HTTP/JSON from the same handlers, next to OIDC
  discovery, JWKS and SPIFFE bundle endpoints. Every change writes its audit
  event in the same transaction.

It ships with a Go SDK, the `sbctl` CLI, Docker Compose and a Helm chart
tested on a live cluster, plus a [threat model](docs/threat-model.md), two
[ADRs](docs/adr) and a [benchmark note](docs/benchmarks.md).

## Architecture

```mermaid
flowchart LR
  subgraph cluster["Kubernetes cluster"]
    W["Workload<br/>(SDK Source)"]
    RP["Relying party<br/>(SDK Validator)"]
  end
  K8S["Service account issuer<br/>(JWKS)"]
  subgraph broker["SpiffeBroker replicas"]
    A["broker A"]
    B["broker B"]
  end
  PG[("PostgreSQL<br/>tenants, entries, sessions, SVIDs,<br/>sealed keys, revocation feed, audit")]

  W -- "1. attest: projected SA token" --> A
  A -- "verify token" --> K8S
  A -- "2. broker JWT-SVID, X.509-SVID" --> W
  W -- "3. exchange for aud=ledger-api" --> A
  W -- "4. Bearer JWT-SVID / mTLS" --> RP
  RP -- "bundle + WatchRevocations" --> B
  A <--> PG
  B <--> PG
  PG -. "LISTEN/NOTIFY" .-> B
```

1. A workload **attests** with a credential from its platform. The broker
   verifies it against the trust source the tenant registered (issuer,
   audience `spiffe://<trust domain>`, signature, expiry), derives selectors
   and finds the registration entry they match.
2. It gets a **broker SVID**, a JWT-SVID for the audience `spiffebroker`,
   tied to a new session. It can also get an **X.509-SVID** for a key it
   generated (the broker signs only CSRs that prove possession).
3. To call a service, it **exchanges** the broker SVID for a JWT-SVID scoped
   to that service's audience and the scopes the entry grants. Before the
   broker SVID expires, the workload **renews** it, once per SVID.
4. Relying parties **validate** with the tenant's bundle and the revocation
   feed, either in process (SDK) or through `ValidateJWTSVID`.

Every replica is stateless apart from caches. PostgreSQL holds the state,
assigns revocations their sequence numbers and notifies replicas of changes.
Replicas also poll, in case notifications are lost.

## Quick start

Requirements: Docker with Compose; the demo also needs curl, jq and
openssl, and builds `sbctl` with Go 1.27 if it is installed (otherwise it
runs `sbctl` from the image).

```sh
make up     # PostgreSQL, migrations, two broker replicas, a development token issuer
make demo   # scripts/demo.sh: the walkthrough below, failing on any surprise
make down   # stop and delete the data
```

| Service | URL |
| --- | --- |
| broker-a API, admin | http://localhost:8080, http://localhost:9090 (`/readyz`, `/metrics`) |
| broker-b API, admin | http://localhost:8082, http://localhost:9092 |
| devissuer (development only) | http://localhost:8081: mints Kubernetes-style tokens for any workload |

The demo creates two tenants, `acme.test` and `globex.test`, that trust the
same development "cluster". Then it walks through the product, and checks
every refusal for its reason (output abridged):

```
==> payments/api attests with its service account token and gets a broker JWT-SVID
  {"sub":"spiffe://acme.test/ns/payments/sa/api","aud":"spiffebroker","sid":"01a22bb9-...","exp_in_s":299}
==> Token exchange: the broker SVID buys a token scoped to ledger-api
  {"sub":"spiffe://acme.test/ns/payments/sa/api","aud":"ledger-api","scope":"ledger:write","sid":"01a22bb9-..."}
==> Replica B validates a token replica A minted
==> Least privilege: nothing beyond the entry's grants
  refused as expected: scope_not_granted
  refused as expected: audience_not_granted
  refused as expected: insufficient_scope
==> Tenant isolation
  refused as expected: trust_domain_mismatch
  refused as expected: attestation_failed
  refused as expected: cross_tenant_request
  refused as expected: platform_admin_required
==> An X.509-SVID for a fresh key, verified with openssl against the trust bundle
  svid.pem: OK
==> Renewal, then a replay of the renewed SVID
  refused as expected: token_replayed
  the broker cannot tell the thief from the workload, so it revoked the whole session
  refused as expected: revoked
==> Standards: OIDC discovery and RFC 8693 token exchange
==> Emergency key rotation by the tenant administrator
  replica B rejects tokens of the compromised key
==> The audit trail, written in the same transaction as each change
```

## Using the API

The API listens on one port for Connect, gRPC, gRPC-Web and HTTP/JSON, at
`/spiffebroker.v1.<Service>/<Method>` ([protos](proto/spiffebroker/v1)):

| Service | Methods | Called by |
| --- | --- | --- |
| `WorkloadService` | `MintJWTSVID`, `RenewJWTSVID`, `MintX509SVID` | Workloads, authenticated by the credential in the request |
| `TrustService` | `ValidateJWTSVID`, `GetBundle`, `ListRevocations`, `WatchRevocations` | Relying parties; unauthenticated, as bundles are public |
| `AdminService` | Tenants, trust sources, entries, join tokens, `Revoke`, `ListKeys`, `RotateKeys`, `ListAuditEvents` | The platform administrator (bearer token) or tenant administrators (bearer SVID with `broker:*` scopes) |

Per trust domain, plain HTTP endpoints serve standard clients:
`/td/<trust domain>/.well-known/openid-configuration`, `/td/<trust domain>/jwks`,
`/td/<trust domain>/bundle` (SPIFFE bundle) and `/td/<trust domain>/token`
(RFC 8693 token exchange).

### Onboarding a tenant

```sh
export SPIFFEBROKER_URL=http://localhost:8080 SPIFFEBROKER_TRUST_DOMAIN=acme.test
export SPIFFEBROKER_TOKEN=dev-platform-admin-token-do-not-use-in-production
sbctl tenant create        # trust domain, JWT key, X.509 CA
sbctl source create --name prod-cluster --kind kubernetes \
  --issuer https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE \
  --jwks-url https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE/keys
sbctl entry create --spiffe-id spiffe://acme.test/ns/payments/sa/api --source prod-cluster \
  --selector k8s:ns:payments --selector k8s:sa:api --grant 'ledger-api=ledger:read,ledger:write'
```

Tenant administrators are workloads too: give an entry a grant for the
audience `spiffebroker` with `broker:*` scopes (`broker:entries:read`,
`broker:entries:write`, `broker:revoke`, `broker:keys:rotate`,
`broker:audit:read`), and its SVID administers that tenant, and only that
tenant. They can grant only the scopes they hold themselves.

### Workloads

```sh
# Attest with a Kubernetes token (the pod's projected token, audience spiffe://acme.test).
sbctl mint jwt --oidc-token-file /var/run/secrets/spiffebroker/token --audience spiffebroker > broker.jwt
# Exchange it for a token for one service.
sbctl mint jwt --svid-file broker.jwt --audience ledger-api --scope ledger:read > ledger.jwt
sbctl validate --jwt-file ledger.jwt --audience ledger-api --scope ledger:read
sbctl renew --svid-file broker.jwt > broker2.jwt
sbctl mint x509 --svid-file broker2.jwt --cert-out svid.pem --key-out key.pem --bundle-out bundle.pem
```

The same exchange over HTTP/JSON with curl, and through the RFC 8693
endpoint:

```sh
curl -s localhost:8080/spiffebroker.v1.WorkloadService/MintJWTSVID -H 'Content-Type: application/json' \
  -d "{\"trustDomain\":\"acme.test\",\"credential\":{\"svid\":\"$(cat broker.jwt)\"},\"audience\":[\"ledger-api\"],\"scopes\":[\"ledger:read\"]}"

curl -s localhost:8080/td/acme.test/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token="$(cat k8s.token)" \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  --data-urlencode audience=ledger-api --data-urlencode scope=ledger:read
```

The server supports gRPC reflection, so `grpcurl -plaintext localhost:8080
list` shows the services.

### Go SDK

A workload keeps its SVIDs current with a `Source`. It attests, renews at
half-life, attests again if its session is revoked, and rotates its X.509
key with every certificate:

```go
client := sdk.New("https://spiffebroker.identity.svc")
src, err := sdk.NewSource(ctx, sdk.SourceConfig{
	Client:      client,
	TrustDomain: "acme.test",
	Attestor:    sdk.KubernetesAttestor("/var/run/secrets/spiffebroker/token"),
	X509:        true, // also maintain an X.509-SVID for mTLS
})
if err != nil {
	return err
}
defer src.Close()

tok, err := src.JWTSVID(ctx, "ledger-api", "ledger:read") // cached until close to expiry
req.Header.Set("Authorization", "Bearer "+tok.Token)
```

A relying party validates locally against the bundle and the revocation
feed:

```go
v, err := sdk.NewValidator(ctx, sdk.ValidatorConfig{Client: client, TrustDomains: []string{"acme.test"}})
if err != nil {
	return err
}
defer v.Close()
claims, err := v.Validate(ctx, token, "ledger-api", "ledger:read")
```

And both sides of an mTLS connection authenticate with SVIDs, checking
revocations too:

```go
td := spiffeid.RequireTrustDomain("acme.test")
server := &http.Server{TLSConfig: src.ServerTLSConfig(sdk.AuthorizeMemberOf(td), sdk.WithRevocationCheck(v))}
```

### Refusals

Every refusal carries a machine-readable reason, in the Connect/gRPC error
details (`ErrorInfo`, domain `spiffebroker.dev`) and in `sdk.Reason(err)`:

| Reason | Meaning |
| --- | --- |
| `attestation_failed` | The platform credential is invalid, expired, or meant for another tenant |
| `no_matching_entry` | No registration entry matches the attested selectors |
| `audience_not_granted`, `scope_not_granted` | The entry does not grant what was asked for |
| `expired`, `not_yet_valid`, `lifetime_exceeded` | Time checks, with clock-skew leeway |
| `revoked`, `session_inactive` | The credential, its session, its SPIFFE ID or its key was revoked |
| `token_replayed` | A renewed SVID was renewed again: the session is now revoked |
| `trust_domain_mismatch`, `cross_tenant_request` | A credential of one tenant used for another |
| `insufficient_scope` | Validation asked for scopes the token lacks |
| `revocation_data_unavailable` | The validator's revocation data is too old: it fails closed |

## Security model

The [threat model](docs/threat-model.md) maps the trust boundaries and covers
token theft, replay and key compromise in detail. In short:

- **Credentials are short-lived and narrow.** Minutes-long, one audience,
  granted scopes only. Validators refuse tokens whose lifetime exceeds the
  maximum, even if correctly signed.
- **Replays are refused at every step**: attestation tokens (audience
  binding, optional single-use `jti`), join tokens (single use), renewals
  (single use, reuse revokes the session), and revoked credentials at
  issuance (re-checked in the issuing transaction).
- **Validation fails closed.** A replica whose revocation data is more than
  a minute old (on a monotonic clock) refuses to validate and reports
  itself unready.
- **Keys** are ES256/P-256, sealed with AES-256-GCM under a key encryption
  key that never reaches the database, pre-published before they sign and
  destroyed at retirement. CAs are name-constrained to their trust domain.
- **Tenants** are isolated by trust domain at every layer, down to
  PostgreSQL row-level security. The broker's database role cannot rewrite
  audit events or revocations.
- **Trust source JWKS URLs** must be HTTPS and resolve to public addresses,
  which blocks SSRF through a malicious trust source.

## Observability

- JSON logs with request IDs (`X-Request-Id`). Refusals log their reason at
  `WARN`, server errors at `ERROR`; credentials are never logged.
- Prometheus metrics on the admin port (`:9090/metrics`): request rate,
  latency and in-flight requests by procedure, issuances by kind and
  attestation method, validations by result, replays, denials by reason,
  revocation set size, feed head, data age, notification status, key
  lifecycle transitions and database pool usage.
- [Alert rules](deploy/helm/spiffebroker/files/alerts.yml) for stale
  revocation data, lost notifications, detected replays, errors, slow
  issuance and pool saturation.
- `/healthz` (liveness) and `/readyz`: ready when the database answers and
  revocation data is fresh, and unready while draining.

## Performance

From the [benchmark note](docs/benchmarks.md), on one laptop where the load
generator, two replicas and PostgreSQL share 8 CPUs:

| Path | Throughput | p99 |
| --- | ---: | ---: |
| Token exchange, saturated (64 clients) | 10,380/s | 12.3 ms |
| Token exchange at 4,000/s | 4,000/s | 3.2 ms |
| Validation by another replica, saturated | 45,713/s | 6.2 ms |
| Validation by another replica at 10,000/s | 10,000/s | 0.93 ms |
| Validation in process (SDK) | 134,236/s | 0.30 ms |
| Revocation reaching another replica | | 0.09–1.3 ms |

`make benchmark` reruns the load scenarios against the compose stack, and
`make bench` runs the micro-benchmarks.

## Deploying

- **Helm**: [`deploy/helm/spiffebroker`](deploy/helm/spiffebroker) installs
  the replicas, a migration hook, autoscaling, a disruption budget,
  NetworkPolicies, optional cert-manager TLS and Prometheus Operator
  resources. Pods pass the restricted Pod Security Standard and read
  credentials from files. The chart's [README](deploy/helm/spiffebroker/README.md)
  covers installation, KEK rotation and onboarding.
- **Workloads** attest with a projected service account token for the
  audience `spiffe://<trust domain>`: see
  [`deploy/kubernetes/example-workload.yaml`](deploy/kubernetes/example-workload.yaml).
- **Database**: PostgreSQL 15 or newer. Create the roles once with
  [`deploy/sql/bootstrap-roles.sql`](deploy/sql/bootstrap-roles.sql); the
  broker connects as `spiffebroker_broker` and migrations run as
  `spiffebroker_owner` (`spiffebroker migrate up`).
- **Configuration** is environment variables, `SPIFFEBROKER_*` (secrets also
  as `*_FILE`), validated at startup with every problem reported at once
  ([`internal/config`](internal/config/config.go)). Required:
  `SPIFFEBROKER_DATABASE_URL` and `SPIFFEBROKER_KEY_ENCRYPTION_KEY`
  (`openssl rand -hex 32`).

`make kind-e2e` installs the chart into a kind cluster under the restricted
Pod Security Standard and default-deny NetworkPolicies. It runs helm test,
probes the NetworkPolicies, and lets the cluster's own service account
tokens attest a pod. It also checks that every database connection uses
verified TLS and upgrades the release in place.

## Development

```sh
make test               # unit tests with the race detector
make test-integration   # plus PostgreSQL integration tests (disposable container)
make lint               # go mod tidy, go vet, golangci-lint, buf lint
make bench              # micro-benchmarks
make chart-check        # promtool, helm lint/template, kubeconform, credential and failure checks
make proto              # regenerate gen/ from proto/ with buf
make help               # everything else
```

The tests cover the requirements directly:

- **Expired and replayed tokens.** Expiry and leeway, future `iat`,
  excessive lifetime, renewal replay revoking the session (also across
  replicas, concurrently), join-token reuse and single-use attestation.
- **Cross-tenant requests.** Exchange, renewal and administration across
  trust domains, attestation tokens for another tenant's audience, and RLS.
- **Revocation propagation.** In process, between replicas over PostgreSQL
  LISTEN/NOTIFY, to SDK validators over the stream, at issuance on lagging
  replicas, and failing closed when stale, including across wall-clock
  steps.

The store has one contract suite that runs against both the in-memory store
and PostgreSQL.

## Repository layout

```
cmd/spiffebroker     the broker: serve, migrate, healthcheck
cmd/sbctl            the CLI
cmd/devissuer        development-only Kubernetes/OIDC token issuer
sdk/                 Go SDK: Client, Source (workloads), Validator (relying parties), mTLS
pkg/                 spiffeid, jwtsvid, x509svid, bundle, revocation: reusable building blocks
internal/service     the broker's logic: attestation, issuance, renewal, validation, admin, rotation
internal/store       the persistence port, its contract tests, memstore and postgres
internal/keys        key generation, sealing, rotation planning, key rings, X.509 issuance
internal/attest      attestation token verification, cached JWKS, SSRF-guarded HTTP client
internal/policy      entry selection and least-privilege authorization
internal/transport   Connect handlers, OAuth/OIDC endpoints, interceptors, admin endpoints
proto/, gen/         API definitions and generated code
migrations/          PostgreSQL schema (embedded)
deploy/              Helm chart, kind and Kubernetes manifests, SQL role bootstrap, compose's PostgreSQL init
loadtest/sbload      load generator
docs/                threat model, ADRs, benchmarks
```

## Design decisions

- [ADR-0001](docs/adr/0001-short-lived-svids-and-revocation-feed.md):
  short-lived SVIDs, single-use renewal and a pushed revocation feed,
  rather than introspection, revocation lists or expiry alone.
- [ADR-0002](docs/adr/0002-per-tenant-trust-domains-and-key-custody.md): a
  trust domain per tenant, envelope-encrypted keys in PostgreSQL and staged
  rotation, rather than a shared trust domain or per-signature KMS calls.
- **Connect** rather than grpc-go: one set of handlers serves gRPC for
  services, HTTP/JSON for curl and scripts, and gRPC-Web for browsers, on
  plain `net/http`.
- **JWT-SVIDs are ES256 only**, one of the algorithms the JWT-SVID
  specification allows, so validators never choose between algorithms and
  algorithm-confusion attacks have nothing to work with.

## Engineering notes

Problems the tests, load tests and the live cluster found, and how they were
fixed:

- **Revocations must apply in commit order.** Sequence numbers come from a
  single feed-head row that every revoking transaction locks, so sequence
  order is commit order. A reader fetches the head and the rows in one
  statement, so it sees one snapshot. A page-size clamp in Go that differed
  from the SQL function's made a full page look like the last one, which
  would have skipped revocations; both now use the same limit.
- **Wall-clock steps defeated the staleness bound.** `time.Time.UTC()`
  strips the monotonic clock reading, so revocation data age was computed
  on the wall clock. A laptop's sleep stepped the VM clock forward and
  failed validations closed; a backward step would have failed them open.
  The age now comes from a monotonic clock.
- **`uuid.Parse` accepts 32 hex digits**, so an X.509 serial number looked
  like a JWT ID to revocation. Only the dashed 36-character form is a JWT
  ID now.
- **`VerifyPeerCertificate` is skipped on TLS session resumption.** The SDK's
  SVID checks run in `VerifyConnection`, which runs on every handshake.
- **Retired keys kept their private halves** until they expired. They are
  destroyed at retirement now, and a CHECK constraint enforces it.
- **The default `GOGC` halved signing throughput** under parallel load:
  half the CPU went to runtime lock contention around garbage collection.
  The broker sets `GOGC=400` when a memory limit bounds its heap.
- **The load generator cancelled its own requests**: Connect forwards
  context deadlines to the server, so the end of the measurement window
  cancelled in-flight requests server-side.

## Future work

- Sender-constrained JWT-SVIDs (DPoP or mTLS-bound), so a stolen token is
  useless, not just short-lived.
- OpenTelemetry tracing, and per-client rate limiting in the broker.
- A KMS-held KEK or KMS-signed CAs, for HSM custody.
- An entry cache, to remove one database round trip per exchange.

## License

[MIT](LICENSE)
