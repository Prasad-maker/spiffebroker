#!/usr/bin/env bash
# Walks the running compose stack (make up) through SpiffeBroker, and exits
# non-zero if any step misbehaves. Needs curl, jq and openssl; sbctl is
# built with Go if it is installed, and run from the broker image otherwise.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT=$PWD

PLATFORM_TOKEN=dev-platform-admin-token-do-not-use-in-production
DEVISSUER_SECRET=dev-issuer-secret
WORK=$ROOT/.demo
rm -rf "$WORK" && mkdir -p "$WORK" && cd "$WORK"

if command -v go >/dev/null 2>&1 && [[ -z ${SBCTL_IN_DOCKER:-} ]]; then
  (cd "$ROOT" && go build -o bin/sbctl ./cmd/sbctl)
  A=http://localhost:8080 B=http://localhost:8082
  sbctl() { "$ROOT/bin/sbctl" "$@"; }
else
  A=http://broker-a:8080 B=http://broker-b:8080
  sbctl() { docker run --rm -i --user "$(id -u):$(id -g)" --network spiffebroker_default -v "$WORK:/work" -w /work --entrypoint sbctl spiffebroker:dev "$@"; }
fi
A_HOST=http://localhost:8080

step() { printf '\n==> %s\n' "$*"; }
info() { printf '  %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# claims FILE prints the JSON claims of the JWT in FILE.
claims() {
  local p
  p=$(cut -d. -f2 <"$1" | tr '_-' '/+')
  while (( ${#p} % 4 )); do p+="="; done
  printf '%s' "$p" | openssl base64 -d -A
}

# k8s_token NAMESPACE SERVICE_ACCOUNT TRUST_DOMAIN FILE asks the development
# issuer for a projected service account token, as the kubelet would mount.
k8s_token() {
  curl -fsS -H "Authorization: Bearer $DEVISSUER_SECRET" \
    -d "{\"namespace\":\"$1\",\"service_account\":\"$2\",\"audience\":\"spiffe://$3\"}" \
    http://localhost:8081/token/kubernetes | jq -r .token >"$4"
}

# expect_failure REASON COMMAND... runs COMMAND and requires it to fail with REASON.
expect_failure() {
  local want=$1 out
  shift
  if out=$("$@" 2>&1); then
    fail "expected '$want', but the command succeeded: $*"
  fi
  [[ $out == *"reason: $want"* ]] || fail "expected '$want', got: $out"
  info "refused as expected: $want"
}

# once COMMAND... runs a create command, tolerating state left by an earlier
# run of the demo against the same stack.
once() {
  local out
  if out=$("$@" 2>&1); then
    [[ -z $out ]] || printf '%s\n' "$out" | sed 's/^/  /'
    return
  fi
  [[ $out =~ reason:\ (tenant|trust_source|entry)_exists ]] || fail "$out"
  info "already exists, from an earlier run"
}

admin=(--broker "$A" --token "$PLATFORM_TOKEN")

step "Creating two tenants, each with its own trust domain, signing key and X.509 CA"
for td in acme.test globex.test; do
  once sbctl tenant create "${admin[@]}" --trust-domain "$td" --name "${td%%.*}"
done

step "Both trust the same Kubernetes cluster (the development issuer) to attest workloads"
for td in acme.test globex.test; do
  once sbctl source create "${admin[@]}" --trust-domain "$td" --name dev-cluster --kind kubernetes \
    --issuer http://devissuer:8081 --jwks-url http://devissuer:8081/jwks
done

step "Registering workloads with least-privilege grants"
once sbctl entry create "${admin[@]}" --trust-domain acme.test --spiffe-id spiffe://acme.test/ns/payments/sa/api \
  --source dev-cluster --selector k8s:ns:payments --selector k8s:sa:api \
  --grant 'ledger-api=ledger:read,ledger:write' >/dev/null
once sbctl entry create "${admin[@]}" --trust-domain acme.test --spiffe-id spiffe://acme.test/ns/platform/sa/admin \
  --source dev-cluster --selector k8s:ns:platform --selector k8s:sa:admin \
  --grant 'spiffebroker=broker:entries:read,broker:entries:write,broker:revoke,broker:keys:rotate,broker:audit:read' >/dev/null
once sbctl entry create "${admin[@]}" --trust-domain globex.test --spiffe-id spiffe://globex.test/ns/payments/sa/api \
  --source dev-cluster --selector k8s:ns:payments --selector k8s:sa:api --grant 'ledger-api=ledger:read' >/dev/null
sbctl entry list "${admin[@]}" --trust-domain acme.test | sed 's/^/  /'

acme=(--broker "$A" --trust-domain acme.test)

step "payments/api attests with its service account token and gets a broker JWT-SVID"
k8s_token payments api acme.test api.k8s
sbctl mint jwt "${acme[@]}" --oidc-token-file api.k8s --audience spiffebroker >broker.jwt
claims broker.jwt | jq -c '{sub, aud, sid, exp_in_s: (.exp - now | floor)}' | sed 's/^/  /'

step "Token exchange: the broker SVID buys a token scoped to ledger-api"
sbctl mint jwt "${acme[@]}" --svid-file broker.jwt --audience ledger-api --scope ledger:write >ledger.jwt
claims ledger.jwt | jq -c '{sub, aud, scope, sid}' | sed 's/^/  /'

step "Replica B validates a token replica A minted"
sbctl validate --broker "$B" --trust-domain acme.test --jwt-file ledger.jwt --audience ledger-api --scope ledger:write | sed 's/^/  /'

step "Least privilege: nothing beyond the entry's grants"
expect_failure scope_not_granted sbctl mint jwt "${acme[@]}" --svid-file broker.jwt --audience ledger-api --scope ledger:admin
expect_failure audience_not_granted sbctl mint jwt "${acme[@]}" --svid-file broker.jwt --audience payroll-api
expect_failure insufficient_scope sbctl validate --broker "$B" --jwt-file ledger.jwt --audience ledger-api --scope ledger:delete

step "Tenant isolation"
expect_failure trust_domain_mismatch sbctl mint jwt --broker "$A" --trust-domain globex.test --svid-file broker.jwt --audience ledger-api
# Same cluster, same issuer: but acme's token is bound to acme's audience.
expect_failure attestation_failed sbctl mint jwt --broker "$A" --trust-domain globex.test --oidc-token-file api.k8s --audience spiffebroker
k8s_token platform admin acme.test admin.k8s
sbctl mint jwt "${acme[@]}" --oidc-token-file admin.k8s --audience spiffebroker \
  --scope broker:entries:read --scope broker:revoke --scope broker:keys:rotate --scope broker:audit:read >admin.jwt
info "acme's administrator lists acme's entries: $(sbctl entry list --broker "$A" --trust-domain acme.test --token-file admin.jwt | tail -n +2 | wc -l | tr -d ' ') entries"
expect_failure cross_tenant_request sbctl entry list --broker "$A" --trust-domain globex.test --token-file admin.jwt
expect_failure platform_admin_required sbctl tenant list --broker "$A" --token-file admin.jwt

step "An X.509-SVID for a fresh key, verified with openssl against the trust bundle"
sbctl mint x509 "${acme[@]}" --svid-file broker.jwt --cert-out svid.pem --key-out svid-key.pem --bundle-out bundle.pem | sed 's/^/  /'
openssl verify -CAfile bundle.pem svid.pem | sed 's/^/  /'
info "$(openssl x509 -in svid.pem -noout -ext subjectAltName | tail -1 | xargs)"

step "Renewal, then a replay of the renewed SVID"
sbctl renew --broker "$A" --svid-file broker.jwt >broker2.jwt
info "renewed: $(claims broker2.jwt | jq -r '"jti \(.jti), same session \(.sid)"')"
expect_failure token_replayed sbctl renew --broker "$A" --svid-file broker.jwt
info "the broker cannot tell the thief from the workload, so it revoked the whole session"
for i in $(seq 1 50); do
  if ! sbctl validate --broker "$B" --jwt-file ledger.jwt --audience ledger-api >/dev/null 2>&1; then break; fi
  (( i < 50 )) || fail "replica B still accepts the revoked token"
  sleep 0.1
done
expect_failure revoked sbctl validate --broker "$B" --jwt-file ledger.jwt --audience ledger-api
expect_failure revoked sbctl validate --broker "$B" --jwt-file broker2.jwt --audience spiffebroker
k8s_token payments api acme.test api.k8s
sbctl mint jwt "${acme[@]}" --oidc-token-file api.k8s --audience spiffebroker >broker.jwt
info "re-attested: new session $(claims broker.jwt | jq -r .sid)"

step "Standards: OIDC discovery and RFC 8693 token exchange"
curl -fsS "$A_HOST/td/acme.test/.well-known/openid-configuration" | jq -c '{issuer, jwks_uri, grant_types_supported}' | sed 's/^/  /'
curl -fsS -X POST "$A_HOST/td/acme.test/token" \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode "subject_token=$(cat api.k8s)" \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  --data-urlencode audience=ledger-api --data-urlencode scope=ledger:read | jq -c '{issued_token_type, token_type, expires_in, scope}' | sed 's/^/  /'

step "Emergency key rotation by the tenant administrator"
sbctl mint jwt "${acme[@]}" --svid-file broker.jwt --audience ledger-api >old.jwt
sbctl keys rotate --broker "$A" --trust-domain acme.test --kind jwt --emergency --reason "demo: key compromise" --token-file admin.jwt | sed 's/^/  /'
for i in $(seq 1 50); do
  if ! sbctl validate --broker "$B" --jwt-file old.jwt --audience ledger-api >/dev/null 2>&1; then break; fi
  (( i < 50 )) || fail "replica B still accepts a token of the compromised key"
  sleep 0.1
done
info "replica B rejects tokens of the compromised key"
k8s_token payments api acme.test api.k8s
sbctl mint jwt "${acme[@]}" --oidc-token-file api.k8s --audience ledger-api >new.jwt
sbctl validate --broker "$B" --jwt-file new.jwt --audience ledger-api | sed 's/^/  /'

step "The audit trail, written in the same transaction as each change"
sbctl audit list --broker "$A" --trust-domain acme.test --token "$PLATFORM_TOKEN" --limit 14 | sed 's/^/  /'

printf '\nDemo completed successfully.\n'
