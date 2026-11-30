#!/usr/bin/env bash
# Runs every load scenario of loadtest/sbload against the compose stack
# (make up) and prints one markdown table, also saved under loadtest/results.
# Each scenario provisions its own tenant; sbload runs in a container on the
# compose network, so it shares the Docker VM's CPUs with the brokers and
# PostgreSQL.
#
# Environment: DURATION (default 20s) and WARMUP (5s) per scenario,
# CONCURRENCY (64) for the closed-loop runs, RATES (open-loop exchange
# rates, default "2000 4000") and SCENARIOS (a subset of the row names below).
set -euo pipefail
cd "$(dirname "$0")/.."

duration=${DURATION:-20s}
warmup=${WARMUP:-5s}
concurrency=${CONCURRENCY:-64}
read -r -a rates <<<"${RATES:-2000 4000}"
compose=(docker compose --profile loadtest)

for admin in 9090 9092; do
  curl -fsS -o /dev/null "http://localhost:$admin/readyz" ||
    { echo "benchmark.sh: the compose stack is not ready; run make up" >&2; exit 1; }
done
"${compose[@]}" build -q sbload

cpus=$(docker info --format '{{.NCPU}}')
# Rows: name, then sbload flags. In-process validation never blocks, so it
# runs one worker per CPU: more would only measure the Go scheduler's 10ms
# time slices between CPU-bound goroutines.
rows=(
  "exchange|-scenario exchange -concurrency $concurrency"
  "exchange-grpc|-scenario exchange -concurrency $concurrency -grpc"
  "attest|-scenario attest -concurrency $concurrency"
  "renew|-scenario renew -concurrency $concurrency"
  "x509|-scenario x509 -concurrency $concurrency"
  "validate|-scenario validate -concurrency $concurrency -validate-broker http://broker-b:8080"
  "validate-local|-scenario validate-local -concurrency $cpus"
)
for rate in "${rates[@]}"; do
  rows+=("exchange-open-$rate|-scenario exchange -rate $rate -concurrency 512")
done
rows+=("validate-open-10000|-scenario validate -rate 10000 -concurrency 512 -validate-broker http://broker-b:8080")

mem=$(docker info --format '{{.MemTotal}}' | awk '{printf "%.0f GiB", $1 / 1073741824}')
host=$( (sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2) | xargs)
mkdir -p loadtest/results
out=loadtest/results/$(date -u +%Y%m%dT%H%M%SZ).md
{
  echo "Host: $host; Docker VM: $cpus CPUs, $mem; $duration per scenario after $warmup warm-up."
  echo
  echo "| scenario | protocol | load | ops/s | p50 ms | p90 ms | p99 ms | p99.9 ms | errors |"
  echo "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"
} | tee "$out"
for row in "${rows[@]}"; do
  name=${row%%|*}
  read -r -a flags <<<"${row#*|}"
  if [[ -n ${SCENARIOS:-} && " $SCENARIOS " != *" $name "* ]]; then
    continue
  fi
  "${compose[@]}" run --rm --no-deps sbload -markdown -duration "$duration" -warmup "$warmup" "${flags[@]}" 2>/dev/null | tee -a "$out"
done
echo
echo "saved to $out"
