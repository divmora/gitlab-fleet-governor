#!/usr/bin/env bash
# Lints the Helm chart, renders it with every values file in ci/, checks the
# output against the Kubernetes schemas, and validates the chart's default
# policy with the governor itself.
#
# Requires: helm, kubeconform. GFG_BIN (optional) points at a governor binary;
# without it the policy is validated with `go run`.
#
# --policy-only skips lint/render/kubeconform (CI runs those through the shared
# divmora/.github helm-ci workflow) and needs only helm.
set -euo pipefail

CHART="${CHART:-deploy/helm/gitlab-fleet-governor}"
KUBE_VERSION="${KUBE_VERSION:-1.31.0}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

POLICY_ONLY=false
[[ "${1:-}" == "--policy-only" ]] && POLICY_ONLY=true

for values in "$CHART"/ci/*-values.yaml; do
  $POLICY_ONLY && break
  name="$(basename "$values" -values.yaml)"
  echo "==> $name"
  helm lint --strict "$CHART" -f "$values"
  helm template ci "$CHART" -f "$values" --namespace governance --kube-version "$KUBE_VERSION" > "$OUT/$name.yaml"
  kubeconform -strict -summary -kubernetes-version "$KUBE_VERSION" "$OUT/$name.yaml"
done

echo "==> values that must fail"
if helm template ci "$CHART" > /dev/null 2>&1; then
  echo "expected render without secret.gitlabToken or secret.existingSecret to fail" >&2
  exit 1
fi
if helm template ci "$CHART" --set cronJobs.audit.enabled=false --set cronJobs.enforce.enabled=false > /dev/null 2>&1; then
  echo "expected render with no CronJobs and the operator disabled to fail" >&2
  exit 1
fi

echo "==> token from the policy makes GITLAB_TOKEN optional"
token_optional() { grep -A5 'name: GITLAB_TOKEN$' "$1" | grep -c 'optional: true' || true; }
helm template ci "$CHART" -f "$CHART/ci/default-values.yaml" > "$OUT/token-in-secret.yaml"
helm template ci "$CHART" --set secret.gitlabTokenFromPolicy=true > "$OUT/token-from-policy.yaml"
helm template ci "$CHART" -f "$CHART/ci/secret-references-values.yaml" > "$OUT/secret-refs.yaml"
if [[ "$(token_optional "$OUT/token-in-secret.yaml")" != 0 ]]; then
  echo "GITLAB_TOKEN must stay required when the Secret holds the token" >&2
  exit 1
fi
for f in token-from-policy secret-refs; do
  if [[ "$(token_optional "$OUT/$f.yaml")" == 0 ]]; then
    echo "$f: GITLAB_TOKEN should be optional when the policy holds the token" >&2
    exit 1
  fi
done

echo "==> vault values set the VAULT_* env and mount the CA"
helm template ci "$CHART" -f "$CHART/ci/vault-values.yaml" > "$OUT/vault.yaml"
for want in 'name: VAULT_ADDR' 'name: GLFG_VAULT_AUTH_ROLE' 'value: /etc/vault-ca/ca.crt' 'mountPath: /etc/vault-ca'; do
  grep -q "$want" "$OUT/vault.yaml" || { echo "vault: missing '$want'" >&2; exit 1; }
done
if grep -q 'name: VAULT_ADDR' "$OUT/token-in-secret.yaml"; then
  echo "VAULT_ADDR must not be set without vault.address" >&2
  exit 1
fi
if helm template ci "$CHART" -f "$CHART/ci/vault-values.yaml" --set vault.role= > /dev/null 2>&1; then
  echo "expected vault.authMethod=kubernetes without vault.role to fail" >&2
  exit 1
fi
if helm template ci "$CHART" -f "$CHART/ci/vault-values.yaml" --set vault.caCert.secret=x > /dev/null 2>&1; then
  echo "expected vault.caCert with both configMap and secret to fail" >&2
  exit 1
fi

if helm template ci "$CHART" -f "$CHART/ci/webhook-values.yaml" --set secret.webhookSecret= > /dev/null 2>&1; then
  echo "expected webhook.enabled without secret.webhookSecret to fail" >&2
  exit 1
fi

# kubeconform has no schema for CustomResourceDefinition, so the ci/ values
# files set operator.crds.install=false and the CRD is checked here (the
# operator's envtest loads the same file into a real API server).
echo "==> chart CRD matches deploy/crds and renders"
diff -u deploy/crds/governor.divmora.com_gitlabfleetpolicies.yaml "$CHART/files/crds/governor.divmora.com_gitlabfleetpolicies.yaml"
helm template ci "$CHART" -f "$CHART/ci/operator-only-values.yaml" --set operator.crds.install=true \
  --show-only templates/operator/crd.yaml > "$OUT/crd.yaml"
grep -q '^kind: CustomResourceDefinition$' "$OUT/crd.yaml"
grep -q '^  name: gitlabfleetpolicies.governor.divmora.com$' "$OUT/crd.yaml"
grep -q 'helm.sh/resource-policy: keep' "$OUT/crd.yaml" && { echo "operator.crds.keep=false still sets resource-policy" >&2; exit 1; }
helm template ci "$CHART" -f "$CHART/ci/operator-values.yaml" --set operator.crds.install=true \
  --show-only templates/operator/crd.yaml | grep -q 'helm.sh/resource-policy: keep'

echo "==> default policy passes 'validate'"
helm template ci "$CHART" -f "$CHART/ci/default-values.yaml" --show-only templates/configmap.yaml \
  | sed -n '/^  policy.yaml: |$/,$p' | tail -n +2 | sed 's/^    //' > "$OUT/policy.yaml"
if [[ -n "${GFG_BIN:-}" ]]; then
  "$GFG_BIN" validate --config="$OUT/policy.yaml"
else
  go run ./cmd/gitlab-fleet-governor validate --config="$OUT/policy.yaml"
fi

for example in secret-references vault; do
  echo "==> $example example policy passes 'validate' (offline, no fetch)"
  helm template ci "$CHART" -f "$CHART/ci/$example-values.yaml" --show-only templates/configmap.yaml \
    | sed -n '/^  policy.yaml: |$/,$p' | tail -n +2 | sed 's/^    //' > "$OUT/$example-policy.yaml"
  if [[ -n "${GFG_BIN:-}" ]]; then
    "$GFG_BIN" validate --config="$OUT/$example-policy.yaml"
  else
    go run ./cmd/gitlab-fleet-governor validate --config="$OUT/$example-policy.yaml"
  fi
done
