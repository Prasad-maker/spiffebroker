#!/usr/bin/env bash
# kind-e2e.sh installs the Helm chart into a kind cluster next to an
# in-cluster PostgreSQL that accepts verified TLS only (deploy/kind), runs
# helm test, and probes the NetworkPolicies from allowed and denied peers.
# Then Kubernetes itself attests workloads: the kubelet and the TokenRequest
# API issue the service account tokens, and the broker verifies them against
# the cluster's service account issuer. Finally the release is upgraded in
# place, so the pre-upgrade hooks run against a populated database. The
# release namespace (namespace.yaml) enforces the restricted Pod Security
# Standard and denies all traffic to and from SpiffeBroker pods by default,
# so everything has to work through the chart's security contexts and
# NetworkPolicies.
#
# Requires docker, kind, kubectl, helm, go, jq and openssl. Environment:
#   KIND_CLUSTER  cluster name (default spiffebroker), created when missing.
#                 The script only talks to the kind-$KIND_CLUSTER context.
#   SKIP_BUILD=1  reuse the spiffebroker:dev image instead of rebuilding it
set -euo pipefail

cd "$(dirname "$0")/.."
cluster=${KIND_CLUSTER:-spiffebroker}
ctx=kind-$cluster
image=docker.io/library/spiffebroker:dev
api_port=18080

for tool in docker kind kubectl helm go jq openssl; do
  command -v "$tool" >/dev/null || { echo "kind-e2e.sh: $tool is required" >&2; exit 1; }
done

k() { kubectl --context "$ctx" "$@"; }
h() { helm --kube-context "$ctx" "$@"; }
bold='' reset=''
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then bold=$'\033[1m' reset=$'\033[0m'; fi
step() { printf '\n%s==> %s%s\n' "$bold" "$*" "$reset"; }
info() { printf '  %s\n' "$*"; }
fail() { echo "kind-e2e.sh: $*" >&2; exit 1; }
# quiet CMD... shows the command's output only when it fails.
quiet() {
  local out
  out=$("$@" 2>&1) || { echo "$out" >&2; return 1; }
}
# cleaned_up COMPONENT KINDS: hook resources must be gone once their hooks
# succeeded (the hook-succeeded delete policy).
cleaned_up() {
  local left
  left=$(k -n spiffebroker get "$2" -l "app.kubernetes.io/component=$1" -o name)
  [[ -z $left ]] || fail "$1 hook resources left behind: ${left//$'\n'/ }"
  info "$1 hook resources cleaned up"
}
helm_test() {
  local out
  out=$(h test spiffebroker -n spiffebroker 2>&1) || { echo "$out" >&2; return 1; }
  awk '/^TEST SUITE:/ { name = $3 } /^Phase:/ { printf "  helm test %s: %s\n", name, $2 }' <<<"$out"
}

diagnose() {
  echo "--- diagnostics ---"
  k get pods -A -o wide
  k -n spiffebroker get events --sort-by=.lastTimestamp | tail -n 30
  for component in migrate broker; do
    k -n spiffebroker logs -l "app.kubernetes.io/component=$component" --prefix --tail=40
  done
  k -n payments logs -l app.kubernetes.io/name=spiffebroker-attest-example --prefix --tail=20
} >&2
work=$(mktemp -d)
forward_pid=''
finish() {
  local rc=$?
  ((rc == 0)) || diagnose || true
  [[ -z $forward_pid ]] || kill "$forward_pid" 2>/dev/null || true
  rm -rf "$work"
  exit "$rc"
}
trap finish EXIT

step "Cluster $ctx"
kind get clusters 2>/dev/null | grep -qx "$cluster" || kind create cluster --name "$cluster" --wait 2m
if [[ ${SKIP_BUILD:-} != 1 ]]; then
  docker build --load --target runtime -t "$image" .
fi
# Only the locally built image is loaded; the node pulls PostgreSQL itself.
# (kind cannot load pulled multi-platform images from Docker's containerd
# image store: the index names platforms whose content is not stored.)
kind load docker-image --name "$cluster" "$image"
go build -o bin/sbctl ./cmd/sbctl

step "PostgreSQL, TLS only (namespace spiffebroker-deps)"
k create namespace spiffebroker-deps --dry-run=client -o yaml | k apply -f -
# The init script and roles are the files docker compose mounts.
k -n spiffebroker-deps create configmap postgres-init --dry-run=client -o yaml \
  --from-file=10-spiffebroker-roles.sh=deploy/docker/postgres-init.sh \
  --from-file=bootstrap-roles.sql=deploy/sql/bootstrap-roles.sql | k apply -f -
# A throwaway CA and server certificate, so the release connects with
# sslmode=verify-full as it would to a managed database. Created once per
# cluster: the running server keeps the certificate it started with.
if ! k -n spiffebroker-deps get secret postgres-tls >/dev/null 2>&1; then
  tls=$work/tls
  mkdir "$tls"
  cat >"$tls/openssl.cnf" <<-'EOF'
	[req]
	distinguished_name = dn
	[dn]
	[ca]
	basicConstraints = critical, CA:TRUE
	keyUsage = critical, keyCertSign, cRLSign
	[server]
	subjectAltName = DNS:postgres.spiffebroker-deps
	extendedKeyUsage = serverAuth
	EOF
  quiet openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj /CN=spiffebroker-kind-ca -config "$tls/openssl.cnf" -extensions ca -keyout "$tls/ca.key" -out "$tls/ca.crt"
  quiet openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=postgres.spiffebroker-deps \
    -config "$tls/openssl.cnf" -keyout "$tls/tls.key" -out "$tls/tls.csr"
  quiet openssl x509 -req -days 365 -in "$tls/tls.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -extfile "$tls/openssl.cnf" -extensions server -out "$tls/tls.crt"
  k -n spiffebroker-deps create secret generic postgres-tls \
    --from-file="$tls/ca.crt" --from-file="$tls/tls.crt" --from-file="$tls/tls.key"
fi
k apply -f deploy/kind/dependencies.yaml
k -n spiffebroker-deps rollout status deploy/postgres --timeout=3m

step "Installing the chart into a hardened namespace (hooks: Secret, migration NetworkPolicy, migrate Job)"
k apply -f deploy/kind/namespace.yaml
# The CA bundle the release verifies PostgreSQL with (databaseCA).
k -n spiffebroker create configmap database-ca --dry-run=client -o yaml \
  --from-literal=ca.crt="$(k -n spiffebroker-deps get secret postgres-tls -o go-template='{{index .data "ca.crt" | base64decode}}')" |
  k apply -f -
# Fresh credentials per cluster, so none is committed. A re-run keeps the
# existing ones: the signing keys in the database are sealed with the KEK.
secret() { k -n spiffebroker get secret spiffebroker-secrets -o go-template="{{index .data \"$1\" | base64decode}}"; }
if k -n spiffebroker get secret spiffebroker-secrets >/dev/null 2>&1; then
  kek=$(secret key-encryption-key) platform_token=$(secret platform-admin-token)
else
  kek=$(openssl rand -hex 32) platform_token=$(openssl rand -hex 32)
fi
helm_install() {
  h upgrade --install spiffebroker deploy/helm/spiffebroker -n spiffebroker -f deploy/kind/values.yaml \
    --set secrets.keyEncryptionKey="$kek" --set secrets.platformAdminToken="$platform_token" \
    --wait --timeout 5m "$@" >/dev/null
}
helm_install
k -n spiffebroker get pods -l app.kubernetes.io/component=broker -o wide | sed 's/^/  /'
cleaned_up migrate jobs,networkpolicies
helm_test
cleaned_up test pods,networkpolicies

step "NetworkPolicies"
# from_pod NAMESPACE URL fetches URL from a throwaway pod without the chart's
# labels; from_exec URL fetches it from inside a broker pod.
from_pod() {
  local pod=e2e-probe-$RANDOM phase='' restricted
  restricted=$(jq -cn --arg name "$pod" '{apiVersion: "v1", spec: {
    securityContext: {runAsNonRoot: true, seccompProfile: {type: "RuntimeDefault"}},
    containers: [{name: $name, securityContext: {
      allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}}]}}')
  k -n "$1" run "$pod" --image="$image" --image-pull-policy=Never --restart=Never \
    --labels=app.kubernetes.io/name=spiffebroker-e2e-probe \
    --override-type=strategic --overrides="$restricted" -- healthcheck "$2" >/dev/null
  for _ in {1..120}; do
    phase=$(k -n "$1" get pod "$pod" -o jsonpath='{.status.phase}')
    [[ $phase == Succeeded || $phase == Failed ]] && break
    sleep 0.5
  done
  if [[ $phase == Succeeded ]]; then echo ok; else k -n "$1" logs "$pod" 2>&1; fi
  k -n "$1" delete pod "$pod" --wait=false >/dev/null
}
from_exec() { k -n spiffebroker exec deploy/spiffebroker -- spiffebroker healthcheck "$1" 2>&1 && echo ok; }
# A probe is open when it got any HTTP response and blocked when the
# connection never completed. DNS failures and timeouts after connecting
# are neither.
blocked_re='dial tcp [^ ]+: (i/o timeout|connect: )'
failures=0
expect() {
  local want=$1 what=$2 out=$3 got
  if [[ $out == ok || $out == *" returned "* ]]; then
    got=open
  elif [[ $out =~ $blocked_re ]]; then
    got=blocked
  else
    got="inconclusive: $out"
  fi
  if [[ $got == "$want" ]]; then
    printf '  %-8s %s\n' "$want" "$what"
  else
    printf '  FAIL     %s: want %s, got %s\n' "$what" "$want" "$got" >&2
    ((++failures))
  fi
}
api=http://spiffebroker.spiffebroker.svc
admin_url=http://spiffebroker-admin.spiffebroker.svc:9090/readyz
k create namespace monitoring --dry-run=client -o yaml | k apply -f - >/dev/null
expect open "any namespace -> API port (workloads everywhere attest)" "$(from_pod default "$api/")"
expect blocked "any namespace -> admin port" "$(from_pod default "$admin_url")"
expect open "namespace monitoring -> admin port (metricsFrom)" "$(from_pod monitoring "$admin_url")"
expect blocked "broker pod -> API port (egress allows PostgreSQL and HTTPS only)" "$(from_exec "$api/")"
((failures == 0)) || fail "$failures NetworkPolicy probe(s) failed"

# forward (re)starts the port-forward to the API, e.g. after a rollout
# replaced the pod it was attached to.
forward() {
  [[ -z $forward_pid ]] || kill "$forward_pid" 2>/dev/null || true
  k -n spiffebroker port-forward svc/spiffebroker "$api_port:80" >/dev/null 2>&1 &
  forward_pid=$!
  for _ in {1..50}; do
    [[ $(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$api_port/" || true) != 000 ]] && return
    sleep 0.2
  done
  fail "the port-forward to the API did not come up"
}
sbctl() { bin/sbctl "$@"; }
export SPIFFEBROKER_URL=http://localhost:$api_port SPIFFEBROKER_TRUST_DOMAIN=acme.test
printf '%s' "$platform_token" >"$work/platform.token"
admin=(--token-file "$work/platform.token")
# expect_failure REASON COMMAND... requires COMMAND to fail with REASON.
expect_failure() {
  local want=$1 out
  shift
  if out=$("$@" 2>&1); then fail "expected '$want', but the command succeeded: $*"; fi
  [[ $out == *"reason: $want"* ]] || fail "expected '$want', got: $out"
  info "refused as expected: $want"
}
# once COMMAND... tolerates objects left by an earlier run.
once() {
  local out
  out=$("$@" 2>&1) && { info "$out"; return; }
  [[ $out =~ reason:\ (tenant|trust_source|entry)_exists ]] || fail "$out"
  info "already exists, from an earlier run"
}

step "Onboarding tenant acme.test, trusting this cluster's service account issuer"
forward
issuer=$(k get --raw /.well-known/openid-configuration | jq -r .issuer)
k get --raw /openid/v1/jwks >"$work/cluster-jwks.json"
once sbctl tenant create "${admin[@]}"
once sbctl source create "${admin[@]}" --name this-cluster --kind kubernetes --issuer "$issuer" \
  --jwks-file "$work/cluster-jwks.json"
once sbctl entry create "${admin[@]}" --spiffe-id spiffe://acme.test/ns/payments/sa/api --source this-cluster \
  --selector k8s:ns:payments --selector k8s:sa:api --grant 'ledger-api=ledger:read'

step "A pod attests with its projected service account token (deploy/kubernetes/example-workload.yaml)"
# run_job NAME SERVICE_ACCOUNT runs the example Job under another name and
# service account, and prints its log once it has finished.
run_job() {
  k -n payments delete job "$1" --ignore-not-found >/dev/null
  sed -e "s|ghcr.io/prasad-maker/spiffebroker:0.1.0|$image|" -e "s|name: spiffebroker-attest-example|name: $1|" \
    -e "s|serviceAccountName: api|serviceAccountName: $2|" deploy/kubernetes/example-workload.yaml | k apply -f - >/dev/null
  local state=''
  for _ in {1..120}; do
    state=$(k -n payments get job "$1" -o jsonpath='{.status.conditions[?(@.status=="True")].type}')
    [[ $state == *Complete* || $state == *Failed* ]] && break
    sleep 1
  done
  [[ -n $state ]] || fail "job $1 did not finish"
  k -n payments logs "job/$1" 2>&1
}
out=$(run_job spiffebroker-attest-example api)
[[ $out == spiffe://acme.test/ns/payments/sa/api* ]] || fail "the example workload did not get its SVID: $out"
info "$out"
k -n payments create serviceaccount intruder --dry-run=client -o yaml | k apply -f - >/dev/null
out=$(run_job spiffebroker-attest-intruder intruder)
[[ $out == *"reason: no_matching_entry"* ]] || fail "a pod of service account intruder was not refused: $out"
info "payments/intruder refused as expected: no_matching_entry"

step "Token exchange with a TokenRequest token, validation, audit"
k -n payments create token api --audience spiffe://acme.test --duration 10m >"$work/api.k8s"
sbctl mint jwt --oidc-token-file "$work/api.k8s" --audience spiffebroker >"$work/broker.jwt"
sbctl mint jwt --svid-file "$work/broker.jwt" --audience ledger-api --scope ledger:read >"$work/ledger.jwt"
info "$(sbctl validate --jwt-file "$work/ledger.jwt" --audience ledger-api --scope ledger:read)"
k -n payments create token api --audience spiffe://globex.test --duration 10m >"$work/wrong-audience.k8s"
expect_failure attestation_failed sbctl mint jwt --oidc-token-file "$work/wrong-audience.k8s" --audience spiffebroker
sbctl audit list "${admin[@]}" --limit 6 | sed 's/^/  /'

step "Database connections use verified TLS"
read -r tls_conns all_conns < <(k -n spiffebroker-deps exec deploy/postgres -- psql -U postgres -d spiffebroker -AtF ' ' -c \
  "select count(*) filter (where s.ssl), count(*) from pg_stat_activity a join pg_stat_ssl s using (pid) where a.usename = 'spiffebroker_broker'")
((all_conns > 0 && tls_conns == all_conns)) || fail "$tls_conns of $all_conns broker connections use TLS"
info "$tls_conns of $all_conns broker connections use TLS (pg_hba.conf rejects the rest)"

step "Upgrading in place: the pre-upgrade hooks run against the populated database"
helm_install --set config.logLevel=debug
cleaned_up migrate jobs,networkpolicies
forward
info "$(sbctl validate --jwt-file "$work/ledger.jwt" --audience ledger-api --scope ledger:read)"
info "tenants: $(sbctl tenant list "${admin[@]}" | tail -n +2 | awk '{print $2}' | xargs)"

printf '\nkind e2e passed (cluster %s is kept: kind delete cluster --name %s)\n' "$cluster" "$cluster"
