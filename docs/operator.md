# Kubernetes Operator

The operator manages **`GitLabFleetPolicy`** resources (`governor.divmora.com/v1alpha1`). Each resource is one governed fleet: a policy document, a schedule, a mode, and references to the GitLab token and license Secrets. The operator is deliberately thin. It does not run the governor itself; it keeps a CronJob in sync and reads each run's result back into the resource's status, so you can see fleet health with `kubectl get gfp`.

```
$ kubectl -n governance get gfp
NAME                MODE      SCHEDULE      READY   LICENSED   LAST RUN    FAILED RUNS   PROJECTS   DRIFT   AGE
platform-baseline   enforce   0 */6 * * *   True    True       Succeeded   1             212        14      3d
```

## How it works

For every `GitLabFleetPolicy` the controller:

1. Reads the policy (`spec.policy.inline`, or a key of a ConfigMap in `spec.policy.configMapRef`) and runs the governor's own loader and validator on it, offline. The result is the `PolicyValid` condition. `${VAR}` references are not resolved by the operator; the run pod resolves them from its environment.
2. Verifies the license in `spec.licenseRef` (a Secret key) and sets the `Licensed` condition and `status.license` (plan, customer, expiry, project limit). Without a `licenseRef` the policy runs on the free Community tier.
3. If the policy is valid, creates or updates a ConfigMap `<name>-policy` holding the validated document and a CronJob `<name>`, both owned by the resource (deleted with it). An invalid edit never reaches the CronJob, which keeps running the last valid policy.
4. When a run finishes, reads the JSON summary the run writes to its pod's termination message (`--summary-file=/dev/termination-log`) and copies it into `status.lastRun`, `status.projectsGoverned` and `status.driftCount`. A failed run is also kept in `status.lastFailure` and counted in `status.failedRuns`.

There is no daemon state or extra storage: everything lives in the resource, its ConfigMap and its CronJob. Licenses are per product, so each policy points at its own license Secret instead of a shared license resource.

## Install

The operator ships in the [Helm chart](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/helm/gitlab-fleet-governor) behind `operator.enabled`. The chart also installs the CRD and RBAC.

```bash
# Operator only (no chart-managed CronJobs)
helm install governor oci://ghcr.io/divmora/charts/gitlab-fleet-governor \
  --namespace gitlab-fleet-governor --create-namespace \
  --set operator.enabled=true \
  --set cronJobs.audit.enabled=false \
  --set cronJobs.enforce.enabled=false
```

By default the operator watches the whole cluster with a ClusterRole. Set `operator.watchNamespaces` to limit it; the chart then creates a Role and RoleBinding in each listed namespace instead. The CRD is kept on `helm uninstall` (`operator.crds.keep`) so policies are not deleted by accident.

The operator is a separate binary (`gitlab-fleet-governor-operator`) in the same image as the CLI, so the CLI and the Lambda bootstrap stay free of Kubernetes libraries. Run pods default to the chart image; override with `operator.jobImage` or per policy with `spec.job.image`.

## Example

```yaml
apiVersion: governor.divmora.com/v1alpha1
kind: GitLabFleetPolicy
metadata:
  name: platform-baseline
  namespace: governance
spec:
  mode: enforce          # audit (default) or enforce
  dryRun: true           # enforce mode only: plan and report drift, change nothing
  schedule: "0 */6 * * *"
  gitlab:
    baseURL: https://gitlab.example.com/api/v4
    tokenSecretRef: { name: gitlab-token, key: GITLAB_TOKEN }
  licenseRef: { name: divmora-license, key: DIVMORA_LICENSE_KEY }
  policy:
    inline:
      version: "v1"
      targets:
        group_selector:
          group_paths_include: [platform]
      policies:
        push_rules:
          prevent_secrets: true
```

A complete sample is in [`deploy/crds/samples/gitlabfleetpolicy.yaml`](https://github.com/divmora/gitlab-fleet-governor/blob/main/deploy/crds/samples/gitlabfleetpolicy.yaml).

## Spec

| Field | Default | Description |
|---|---|---|
| `mode` | `audit` | `audit` runs `gitlab-fleet-governor audit` (read-only). `enforce` runs `gitlab-fleet-governor run`. |
| `dryRun` | `false` | With `mode: enforce`, plan only (`--dry-run=true`). Overrides `settings.dry_run` in the policy. |
| `schedule` | required | Cron expression, as in `CronJob.spec.schedule`. |
| `timeZone` | | As in `CronJob.spec.timeZone`. |
| `suspend` | `false` | Stop future runs without deleting anything. |
| `policy.inline` | | The policy document as YAML in the resource. |
| `policy.configMapRef` | | `{name, key}` of a ConfigMap in the same namespace (`key` defaults to `policy.yaml`). Exactly one of `inline` and `configMapRef`. |
| `gitlab.baseURL` | | Sets `GITLAB_BASE_URL` for the runs. |
| `gitlab.tokenSecretRef` | | Secret key exposed as `GITLAB_TOKEN` (key defaults to `GITLAB_TOKEN`). Leave it out when the policy's `settings.gitlab.token` is a [secret reference](#secret-references). |
| `licenseRef` | | Secret key holding this product's license, exposed as `DIVMORA_LICENSE_KEY`. |
| `job.image`, `imagePullPolicy`, `imagePullSecrets` | operator default | Run pod image. |
| `job.serviceAccountName` | | Service account for the run pods (needs no RBAC); use this for IRSA or Workload Identity (S3 policies, AWS notifications, [secret references](#secret-references)). |
| `job.automountServiceAccountToken` | `true` | Mount the service account token in run pods. A license bound to the cluster (`fp:k8s:`) reads the token, CA and namespace to identify the cluster, and fails with "node fingerprint mismatch" without them. Set `false` only for licenses that are not node-locked. |
| `job.resources` | 250m / 256Mi, 1Gi limit | |
| `job.env`, `job.envFrom` | | Extra variables, e.g. `SMTP_*` or webhook URLs referenced from the policy. |
| `job.nodeSelector`, `job.tolerations` | | |
| `job.activeDeadlineSeconds` | `3600` | Upper bound for one run. |

Each schedule runs one attempt (`backoffLimit: 0`, `concurrencyPolicy: Forbid`); a failed run is retried at the next schedule.

## Secret references

With an Enterprise licence, the policy can fetch its GitLab token, CI/CD variable values and webhook secrets from AWS Secrets Manager, SSM Parameter Store or HashiCorp Vault at run time (see [Secret References](configuration.md#secret-references)). The run pods resolve AWS references with their own AWS identity:

```yaml
spec:
  gitlab:
    baseURL: https://gitlab.example.com/api/v4
    # no tokenSecretRef: the token comes from the policy
  licenseRef: { name: divmora-license, key: DIVMORA_LICENSE_KEY }
  job:
    serviceAccountName: governor-runs   # annotated with eks.amazonaws.com/role-arn
    env:
      - { name: AWS_REGION, value: eu-west-1 }   # only for names that are not full ARNs
  policy:
    inline:
      version: "v1"
      settings:
        gitlab:
          token: "aws-secrets://prod/gitlab-fleet-governor#gitlab_token"
```

- The run pods' service account needs the IAM role (IRSA annotation or an EKS Pod Identity association), not the operator's.
- Keep `licenseRef` pointing at a Secret that holds the key itself. The operator verifies the licence for the `Licensed` condition without an AWS identity, so it can't follow a reference there.
- `PolicyValid` checks the reference syntax offline; a missing secret or permission shows up as a failed run in `lastRun`.

For `vault://` references the run pods log in with Vault's Kubernetes auth, using the service account token mounted in every run pod (`spec.job.automountServiceAccountToken`, on by default). Bind a Vault role to `spec.job.serviceAccountName` and its namespace, and pass the Vault settings as environment variables (or put them in the policy's `settings.secrets.vault`):

```yaml
spec:
  job:
    serviceAccountName: governor-runs
    env:
      - { name: VAULT_ADDR, value: "https://vault.example.com:8200" }
      - { name: GLFG_VAULT_AUTH_METHOD, value: kubernetes }
      - { name: GLFG_VAULT_AUTH_ROLE, value: gitlab-fleet-governor }
  policy:
    inline:
      version: "v1"
      settings:
        gitlab:
          token: "vault://secret/gitlab-fleet-governor#gitlab_token"
```

```bash
vault write auth/kubernetes/role/gitlab-fleet-governor \
  bound_service_account_names=governor-runs \
  bound_service_account_namespaces=governance \
  token_policies=gitlab-fleet-governor ttl=15m
```

## Status

| Field | Description |
|---|---|
| `conditions[PolicyValid]` | The policy parses and passes the governor's validator. The message carries the validation errors. |
| `conditions[Licensed]` | `Valid`, `GracePeriod`, `CommunityTier`, `Invalid`, `SecretUnavailable`, or `ProjectLimitExceeded` (an enforcing run governed more projects than the license or Community tier allows), or `RunRejected` (the operator verified the license but the last run rejected it, for example a node-locked license that does not match the run pod; the next successful run clears it). |
| `conditions[Ready]` | The ConfigMap and CronJob are in sync (`Scheduled` or `Suspended`). |
| `license` | Plan, ID, customer, expiry, days remaining and project limit. |
| `lastRun` | Job name, `Succeeded`/`Failed`, mode (`plan`, `apply`, `audit`), start and completion time, scanned, changed, failed, violations, and the error message. An audit that finds critical issues exits non-zero but is still `Succeeded`; see `violations`. For an audit, `failed` counts the projects and groups where a check failed, so their findings are missing; the run is `Failed` only with `--fail-on-audit-error`. |
| `lastFailure` | The most recent run that failed, with the same fields as `lastRun`. It stays after later runs succeed, so a failure between two successful runs is still visible. |
| `failedRuns` | Failed runs the operator has recorded. The operator reads every run that finished since the last one it recorded, so a failure is counted even when a later run finished before the next reconcile. Shown as `FAILED RUNS` in `kubectl get gfp`; `-o wide` adds `LAST FAILURE`. |
| `projectsGoverned` | Projects in scope on the last run. |
| `driftCount` | Targets with drift on the last run (in `enforce` without `dryRun`: targets changed; in `audit`: `policy_drift` findings). |

The license is re-checked hourly, so expiry shows up without a spec change.

## Validation

The API server checks the shape of the spec (types, the one-of on `policy`, `mode` values). The policy document itself is only loosely typed in the CRD at `v1alpha1`; the controller validates it with the same code as `gitlab-fleet-governor validate` and reports problems on `PolicyValid`. To check a policy before applying it:

```bash
gitlab-fleet-governor validate -c policy.yaml
```

## Development

```bash
make generate        # regenerate deepcopy code and the CRD (deploy/crds and the chart copy)
make generate-check  # fail if generated files are stale (CI)
make test-envtest    # run the controller against a real kube-apiserver
```
