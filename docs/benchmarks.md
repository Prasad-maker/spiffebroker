# Benchmarks

Throughput and latency of token issuance and validation under concurrent
load, measured with [`sbload`](../loadtest/sbload/main.go) against the
docker compose stack, plus Go micro-benchmarks of the cryptographic hot
paths. Reproduce with `make up && make benchmark` and `make bench`.

## Summary

| Path | Throughput | Latency | Load |
| --- | ---: | --- | --- |
| Token exchange (broker SVID → audience-scoped JWT-SVID) | 10,380/s | p50 5.9 ms, **p99 12.3 ms** | 64 concurrent clients, saturated |
| Token exchange at a steady rate | 4,000/s | p50 1.4 ms, **p99 3.2 ms** | open loop |
| Attestation (Kubernetes token → new session + SVID) | 9,940/s | p99 12.4 ms | 64 concurrent clients |
| X.509-SVID for a CSR | 9,046/s | p99 15.5 ms | 64 concurrent clients |
| Validation by a replica that did not issue the token | 45,713/s | p99 6.2 ms | 64 concurrent clients, saturated |
| Validation by a replica at a steady rate | 10,000/s | p50 0.29 ms, **p99 0.93 ms** | open loop |
| Validation in process (Go SDK) | 134,236/s | **p99 0.30 ms** | 8 goroutines |
| Revocation reaching another replica | | 0.09–1.3 ms | PostgreSQL LISTEN/NOTIFY |
| Revocation reaching an SDK validator | | 0.05–0.19 ms | `WatchRevocations` stream |

No request failed in any run. Every issuance commits its SVID record and
audit event to PostgreSQL before it returns.

## Environment

- Apple M4 Max (12 performance and 4 efficiency cores), macOS, Docker
  Desktop with an 8-CPU, 7 GiB Linux VM. **Everything shares those 8 CPUs**:
  the load generator, both broker replicas and PostgreSQL.
- `make up` stack: PostgreSQL 18.7 (defaults except
  `max_connections=200`, so `synchronous_commit` is on), two broker replicas
  (512 MiB memory limit each, 32 database connections each), Go 1.27.4.
- `sbload` runs in a container on the compose network and talks to the
  replicas directly, as pods in the cluster would, without a load balancer.
  It uses Connect over HTTP/1.1 (or gRPC over cleartext HTTP/2 with
  `-grpc`), the protocol the Go SDK speaks by default.

## Method

Each scenario provisions a fresh tenant: a trust domain with its own keys,
a Kubernetes trust source (the development issuer), a registration entry
and one session per worker. The scenarios are:

| Scenario | One operation |
| --- | --- |
| `exchange` | `MintJWTSVID` with a broker SVID: an audience-scoped token, the steady-state path of every workload |
| `attest` | `MintJWTSVID` with a Kubernetes service account token: verify it against the issuer's JWKS, match selectors to an entry, open a session |
| `renew` | `RenewJWTSVID`: single-use successor of the worker's current SVID |
| `x509` | `MintX509SVID` for a CSR: check proof of possession, sign a certificate |
| `validate` | `ValidateJWTSVID` on replica B for tokens replica A issued |
| `validate-local` | `sdk.Validator.Validate` in process: the SDK holds the bundle and follows the revocation feed |

- **Closed loop** (`-concurrency N`): N workers send requests back to back.
  It finds the saturation throughput; latency then includes queueing in the
  broker.
- **Open loop** (`-rate R`): requests are scheduled at a constant rate and
  each latency counts from its scheduled time, so a stall delays every
  request behind it and shows in the percentiles (no coordinated omission).
- 5 s of warm-up are discarded, then 20 s are measured. Percentiles are
  exact, computed from every sample.

## Results

`scripts/benchmark.sh` output (`loadtest/results/`, not committed):

| scenario | protocol | load | ops/s | p50 ms | p90 ms | p99 ms | p99.9 ms | errors |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| exchange | connect | closed loop, 64 workers | 10380 | 5.89 | 8.48 | 12.28 | 21.05 | 0 |
| exchange | grpc | closed loop, 64 workers | 8890 | 7.11 | 10.08 | 13.18 | 21.45 | 0 |
| attest | connect | closed loop, 64 workers | 9940 | 6.11 | 8.60 | 12.38 | 38.88 | 0 |
| renew | connect | closed loop, 64 workers | 9427 | 6.50 | 8.98 | 12.74 | 38.29 | 0 |
| x509 | connect | closed loop, 64 workers | 9046 | 6.65 | 10.42 | 15.54 | 24.63 | 0 |
| validate | connect | closed loop, 64 workers | 45713 | 0.98 | 3.17 | 6.19 | 9.78 | 0 |
| validate-local | in process | closed loop, 8 workers | 134236 | 0.05 | 0.07 | 0.30 | 1.03 | 0 |
| exchange | connect | open loop, 2000 req/s | 2000 | 1.20 | 1.71 | 2.34 | 6.40 | 0 |
| exchange | connect | open loop, 4000 req/s | 4000 | 1.41 | 1.79 | 3.20 | 8.88 | 0 |
| validate | connect | open loop, 10000 req/s | 10000 | 0.29 | 0.45 | 0.93 | 1.88 | 0 |

### Micro-benchmarks

`make bench` on the host (16 cores), `go test -bench`:

| Benchmark | 1 CPU | 16 CPUs | 16 CPUs, `GOGC=400` |
| --- | ---: | ---: | ---: |
| `BenchmarkSign`: sign a JWT-SVID (ES256) | 21.5 µs | 9.9 µs | 2.7 µs |
| `BenchmarkValidate`: parse, verify, check claims and 1,000 revocations | 44.0 µs | 9.9 µs | 4.1 µs |
| `BenchmarkIssueX509SVID`: verify the CSR, sign the certificate | 110.7 µs | 32.2 µs | 10.7 µs |
| `BenchmarkExchange`: the broker's whole exchange on the in-memory store | 75 µs | | |

With 16 CPUs, `ns/op` is wall time per operation across all goroutines, so
signing alone sustains about 100,000 tokens per second at the default
`GOGC`, and 370,000 at `GOGC=400`.

## Where the time goes

- **Issuance is bounded by the shared CPUs.** At 10,200 exchanges per
  second, replica A uses 2.5 cores and PostgreSQL 2.1 cores, and the load
  generator most of the rest. That is about 250 µs of broker CPU and 200 µs
  of PostgreSQL CPU per exchange. Each exchange runs three transactions,
  i.e. 33,000 commits per second: a session lookup and an entry lookup
  (each one round trip, pipelining `set_config` with the query), then the
  issuance transaction, which checks the session and revocations and
  inserts the SVID and its audit event in two pipelined round trips. On
  dedicated hardware the numbers would be higher. Within one PostgreSQL,
  throughput scales with replicas until PostgreSQL's commit rate is the
  limit; a cache of entries would remove one of the lookups.
- **Validation never touches the database.** Keys come from a cached key
  ring and revocations from an in-memory set that the feed keeps current.
  So validation scales with broker CPUs, and the SDK, validating in process,
  removes the network hop entirely.
- **Attestation and renewal** have the same median as an exchange, but
  their p99.9 is higher (38 ms): they write more (attestation opens a
  session, renewal marks the parent SVID renewed so it cannot be renewed
  again), and attestation also verifies the RSA signature of the Kubernetes
  token.
- **gRPC is 15% slower than Connect here.** gRPC multiplexes all 64 streams
  over one HTTP/2 connection, while Connect over HTTP/1.1 uses 64
  connections. Both are served by the same handlers.

## Findings

Benchmarking found four problems, all fixed and covered by tests:

1. **Wall-clock steps defeated the revocation staleness bound.** A replica
   refuses to validate once its revocation data is older than
   `RevocationMaxStaleness`. It computed that age from wall-clock times
   whose monotonic reading `time.Time.UTC()` had stripped. When the laptop
   slept, the Docker VM's clock stepped forward on wake, and 135,000
   validations failed closed until the next poll. A backward step would
   have been worse: stale data would have looked fresh, and validation would
   have failed **open**. The age now comes from a monotonic clock, and the
   `SyncedAt` the broker reports to SDK validators is derived from it, so
   their staleness estimate is immune too
   (`TestRevocationStalenessIgnoresWallClockSteps`).
2. **The default garbage collector setting halved crypto throughput.** A
   CPU profile of parallel signing at `GOGC=100` showed half the samples in
   runtime lock contention around garbage collection, not in ECDSA. Signing
   allocates briskly while the live heap stays a few megabytes, so the
   collector runs constantly. At `GOGC=400`, the parallel micro-benchmarks
   run 2.4–3.7 times faster, and end to end, exchange throughput rises 6%
   and remote validation 14% (p99 7.5 → 6.0 ms). The broker now sets
   `GOGC=400` whenever a memory limit bounds the heap: the container limit
   the Helm chart passes through the downward API, or `GOMEMLIMIT`. An
   explicit `GOGC` still wins.
3. **The load generator cancelled the requests it was measuring.** The end
   of the measurement window was a context deadline, which Connect forwards
   to the server. Requests in flight when the window closed were cancelled
   by the broker and counted as errors. Now each request has its own
   timeout, and the end of the window stops only new requests.
4. **Client cancellations were logged as internal errors**, with
   `reason: internal`. Only domain errors carry a reason now.

Also, in-process validation with 64 goroutines on 8 CPUs showed a p99 of
4 ms and a p99.9 of 94 ms. That is the Go scheduler time-slicing CPU-bound
goroutines in 10 ms quanta, not the validator, so that scenario runs one
worker per CPU.

## Caveats

- Everything shares one machine, so the numbers are good for comparing
  changes and spotting regressions, not for capacity planning. Measure on
  your hardware with `sbload -broker <url>`. It provisions its own tenant
  and needs the platform administrator token and a trust source it can mint
  tokens for: the development issuer.
- The database disk is the Docker VM's virtual disk; commit latency on
  production storage differs.
- Propagation latencies come from the integration tests
  (`TestReplicasOverPostgres`,
  `TestValidatorValidatesLocallyAndFollowsRevocations`) on one host. Across
  zones, add the network round trips. If notifications are lost, replicas
  still poll every 5 s (`SPIFFEBROKER_REVOCATION_POLL_INTERVAL`).
