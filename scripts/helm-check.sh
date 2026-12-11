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
  # kubeconform's default schemas have no CustomResourceDefinition; the CRD is
  # loaded into a real API server by the operator's envtest instead.
  kubeconform -strict -summary -skip CustomResourceDefinition -kubernetes-version "$KUBE_VERSION" "$OUT/$name.yaml"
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

echo "==> chart CRD matches deploy/crds"
diff -u deploy/crds/governor.divmora.com_gitlabfleetpolicies.yaml "$CHART/files/crds/governor.divmora.com_gitlabfleetpolicies.yaml"

echo "==> default policy passes 'validate'"
helm template ci "$CHART" -f "$CHART/ci/default-values.yaml" --show-only templates/configmap.yaml \
  | sed -n '/^  policy.yaml: |$/,$p' | tail -n +2 | sed 's/^    //' > "$OUT/policy.yaml"
if [[ -n "${GFG_BIN:-}" ]]; then
  "$GFG_BIN" validate --config="$OUT/policy.yaml"
else
  go run ./cmd/gitlab-fleet-governor validate --config="$OUT/policy.yaml"
fi
