#!/usr/bin/env bash
# Checks the Helm chart: the alert rules pass promtool; the chart lints and
# renders with every ci/*-values.yaml; the manifests validate against the
# Kubernetes and CRD schemas; credentials reach pods only as mounted files;
# and invalid values are rejected.
#
# Uses helm, kubeconform and promtool when installed, otherwise their
# container images; override with HELM, KUBECONFORM and PROMTOOL.
set -euo pipefail
cd "$(dirname "$0")/.."

chart=deploy/helm/spiffebroker
k8s_version=${KUBERNETES_VERSION:-1.31.0}
crd_schemas='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'

# tool NAME IMAGE [ENTRYPOINT] prints the command to run NAME.
tool() {
  if command -v "$1" >/dev/null 2>&1; then
    echo "$1"
  else
    echo "docker run --rm -i -v $PWD:$PWD -w $PWD ${3:+--entrypoint $3} $2"
  fi
}
helm=${HELM:-$(tool helm alpine/helm:3.20.0)}
kubeconform=${KUBECONFORM:-$(tool kubeconform ghcr.io/yannh/kubeconform:v0.7.0)}
promtool=${PROMTOOL:-$(tool promtool prom/prometheus:v3.12.0 promtool)}

echo "==> $chart/files/alerts.yml"
$promtool check rules "$chart/files/alerts.yml"

for values in "$chart"/ci/*-values.yaml; do
  echo "==> $values"
  $helm lint --strict --kube-version "$k8s_version" "$chart" -f "$values"
  $helm template spiffebroker "$chart" --kube-version "$k8s_version" --namespace identity -f "$values" |
    $kubeconform -strict -summary -kubernetes-version "$k8s_version" \
      -schema-location default -schema-location "$crd_schemas" -
done

echo "==> credentials reach pods only as files"
# Every inline secret value of ci/default-values.yaml must appear in the
# Secret alone: never in a pod's environment, arguments or annotations.
rendered=$($helm template spiffebroker "$chart" --kube-version "$k8s_version" -f "$chart/ci/default-values.yaml" \
  --set secrets.keyEncryptionKey=kek-sentinel-value --set secrets.platformAdminToken=token-sentinel-value-0123456789abcdef)
pods=$(awk '/^# Source:/ { keep = ($3 !~ /secret\.yaml$/) } keep' <<<"$rendered")
for sentinel in kek-sentinel-value token-sentinel-value postgres://; do
  if grep -qF -- "$sentinel" <<<"$pods"; then
    echo "a credential ($sentinel) leaks outside the Secret" >&2
    exit 1
  fi
done
echo "no credential outside the Secret"

# expect_failure MESSAGE [helm template args...]
expect_failure() {
  local want=$1 out
  shift
  if out=$($helm template spiffebroker "$chart" --kube-version "$k8s_version" "$@" 2>&1 >/dev/null); then
    echo "rendering succeeded, want failure \"$want\": $*" >&2
    exit 1
  fi
  if ! grep -qF -- "$want" <<<"$out"; then
    echo "want failure \"$want\", got: $out" >&2
    exit 1
  fi
  echo "rejected: $want"
}

echo "==> invalid values"
base=(-f "$chart/ci/default-values.yaml")
expect_failure "secrets.databaseURL is required unless secrets.existingSecret is set"
expect_failure "secrets.keyEncryptionKey is required" "${base[@]}" --set secrets.keyEncryptionKey=
expect_failure "secrets.platformAdminToken must be at least 32 characters" "${base[@]}" --set secrets.platformAdminToken=short
expect_failure "secrets.previousKeyEncryptionKeys is required with secrets.rotatingKeyEncryptionKey" "${base[@]}" --set secrets.rotatingKeyEncryptionKey=true
expect_failure "tls.certManager.enabled requires tls.enabled" "${base[@]}" --set tls.certManager.enabled=true
expect_failure "autoscaling.minReplicas must not exceed autoscaling.maxReplicas" "${base[@]}" --set autoscaling.minReplicas=5 --set autoscaling.maxReplicas=3
expect_failure "additional properties 'replicas' not allowed" "${base[@]}" --set replicas=3
expect_failure "value must be one of 'debug', 'info', 'warn', 'error'" "${base[@]}" --set config.logLevel=verbose
expect_failure "/config/ttl/jwtMax': '1hour' does not match pattern" "${base[@]}" --set config.ttl.jwtMax=1hour
echo "chart OK"
