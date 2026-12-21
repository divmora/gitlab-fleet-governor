# gitlab-fleet-governor Helm chart

Runs [GitLab Fleet Governor](https://github.com/divmora/gitlab-fleet-governor) on Kubernetes as scheduled CronJobs: a daily compliance **audit** and a policy **enforce** run every six hours. It packages the same hardened setup as the static manifests in [`deploy/kubernetes`](../../kubernetes/) (non-root UID 10001, read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp, `concurrencyPolicy: Forbid`) and makes it configurable.

## Install

The chart is published to GHCR as an OCI artifact with every release. Its version always matches the app version.

```bash
helm install governor oci://ghcr.io/divmora/charts/gitlab-fleet-governor \
  --namespace gitlab-fleet-governor --create-namespace \
  --set secret.gitlabToken=glpat-YOUR_TOKEN \
  --set-file policy.raw=./policy.yaml
```

Or from a checkout:

```bash
helm install governor deploy/helm/gitlab-fleet-governor -n gitlab-fleet-governor --create-namespace -f my-values.yaml
```

Then check the policy offline and run an audit without waiting for the schedule:

```bash
helm test governor -n gitlab-fleet-governor
kubectl -n gitlab-fleet-governor create job --from=cronjob/governor-gitlab-fleet-governor-audit audit-now
```

> **Enforce runs in dry-run mode by default.** The enforce job passes `--dry-run=true` until you set `cronJobs.enforce.dryRun=false`. Review a few dry-run reports first.

## Policy

Pick one source. The first one set wins:

| Source | Values | Notes |
|---|---|---|
| S3 | `policy.s3Uri: s3://bucket/key.yaml` | No ConfigMap is created. Grant S3 read through IRSA (see below). |
| Your own ConfigMap | `policy.existingConfigMap`, `policy.existingConfigMapKey` | For GitOps repos that already manage the policy. |
| Raw file | `--set-file policy.raw=policy.yaml` | Keeps comments and key order. |
| Inline values | `policy.config` | A YAML object. The default is a small example targeting `my-organization`. |

The policy format is documented in [docs/configuration.md](../../../docs/configuration.md) and [docs/schema.json](../../../docs/schema.json). `${ENV_VAR}` and `${ENV_VAR:-default}` references are expanded at runtime, so `base_url: "${GITLAB_BASE_URL:-https://gitlab.com/api/v4}"` picks up the value from the Secret.

## Credentials

By default the chart creates a Secret from `secret.*`. Only non-empty values are written.

| Value | Env var | Required |
|---|---|---|
| `secret.gitlabToken` | `GITLAB_TOKEN` | yes, unless the policy holds the token (see [Secret references](#secret-references)) |
| `secret.gitlabBaseUrl` | `GITLAB_BASE_URL` | no |
| `secret.licenseKey` | `DIVMORA_LICENSE_KEY` | no (needed above 25 projects; Enterprise for the webhook receiver) |
| `secret.webhookSecret` | `GLFG_WEBHOOK_SECRET` | with `webhook.enabled` (the GitLab hook's secret token) |
| `secret.vaultToken` | `VAULT_TOKEN` | no (Vault token login, see [Vault](#vault)) |
| `secret.vaultSecretId` | `VAULT_SECRET_ID` | no (Vault AppRole login, see [Vault](#vault)) |
| `secret.smtp.host`, `.port`, `.username`, `.password`, `.from`, `.to`, `.cc`, `.bcc` | `SMTP_*` | no (emails audit reports) |

To keep secrets out of Helm values, create the Secret yourself (External Secrets Operator, Sealed Secrets, Vault, `kubectl create secret`) with the env var names above as keys and set:

```yaml
secret:
  create: false
  existingSecret: gitlab-fleet-governor-credentials
```

## AWS IRSA / GCP Workload Identity

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/gitlab-fleet-governor
    # iam.gke.io/gcp-service-account: governor@PROJECT_ID.iam.gserviceaccount.com
jobDefaults:
  extraEnv:
    - name: AWS_REGION
      value: us-east-1
```

## Secret references

With an Enterprise licence the policy can fetch its credentials from AWS Secrets Manager, SSM Parameter Store or HashiCorp Vault ([below](#vault)) at run time instead of reading them from the Secret (see [docs/configuration.md](../../../docs/configuration.md#secret-references)). Give the service account an IAM role that can read them, and put the references in the policy:

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/gitlab-fleet-governor
secret:
  licenseKey: "aws-ssm:///divmora/gitlab-fleet-governor/license"
policy:
  config:
    settings:
      gitlab:
        token: "aws-secrets://prod/gitlab-fleet-governor#gitlab_token"
```

When `policy.config` sets `settings.gitlab.token` or `instances`, the chart no longer requires `secret.gitlabToken` and makes `GITLAB_TOKEN` optional. With `policy.raw`, `policy.existingConfigMap` or `policy.s3Uri` the chart can't see the policy, so set `secret.gitlabTokenFromPolicy: true`. `secret.licenseKey`, `secret.webhookSecret` and `secret.smtp.username` / `.password` can hold references too. The role needs `secretsmanager:GetSecretValue` / `ssm:GetParameter` on those secrets (and `kms:Decrypt` for customer managed keys); the CronJobs, the webhook receiver and the `helm test` pod all use this service account. `helm test` runs `validate`, which checks reference syntax but never fetches. See [`ci/secret-references-values.yaml`](ci/secret-references-values.yaml).

### Vault

`vault://` references are read from HashiCorp Vault KV v2. With Kubernetes auth the pods log in with their own service account token, so no Vault credential is stored:

```yaml
vault:
  address: https://vault.example.com:8200   # VAULT_ADDR
  namespace: ""                             # VAULT_NAMESPACE
  authMethod: kubernetes                    # GLFG_VAULT_AUTH_METHOD: kubernetes, approle or token
  authMount: ""                             # GLFG_VAULT_AUTH_MOUNT (defaults to the method name)
  role: gitlab-fleet-governor               # GLFG_VAULT_AUTH_ROLE (kubernetes)
  roleId: ""                                # VAULT_ROLE_ID (approle)
  caCert:                                   # mounted at /etc/vault-ca, passed as VAULT_CACERT
    configMap: vault-ca                     # or secret: <name>
    key: ca.crt
policy:
  config:
    settings:
      gitlab:
        token: "vault://secret/gitlab-fleet-governor#gitlab_token"
```

Nothing is set while `vault.address` is empty. The Vault role must bind this chart's service account and namespace (`automountServiceAccountToken` stays `true`), and its policy needs `read` on each secret's `<mount>/data/<path>`. For AppRole put the secret ID in `secret.vaultSecretId`, for token login the token in `secret.vaultToken` (or `VAULT_SECRET_ID` / `VAULT_TOKEN` in `existingSecret`). The policy's own `settings.secrets.vault` overrides these values. See [`ci/vault-values.yaml`](ci/vault-values.yaml).

## Jobs

Every entry under `cronJobs` becomes a CronJob named `<fullname>-<key>`. Each entry is laid over `jobDefaults` key by key, so a job that sets `resources` replaces the default `resources` block whole.

```yaml
cronJobs:
  enforce:
    dryRun: false            # apply changes
    schedule: "30 */4 * * *"
  audit:
    extraArgs: ["--smtp-to=security@example.com"]
  weekly-drift:              # add your own
    enabled: true
    schedule: "0 3 * * 0"
    subcommand: audit
    args: ["--modules=policy_drift", "--format=json", "--output-file=/reports/drift.json"]
```

The container command is `gitlab-fleet-governor <subcommand> --config=... --log-level=... --log-format=... [--dry-run=<dryRun>] <args> <extraArgs>`.

Audit reports go to `/reports`, an `emptyDir` unless `reports.existingClaim` names a PVC.

## Webhook receiver

`webhook.enabled=true` runs `gitlab-fleet-governor serve` as a Deployment with a Service, and with `webhook.ingress.enabled=true` an Ingress that exposes only `POST /hooks/gitlab`. GitLab system hooks or group/project webhooks pointed at it trigger a run of the chart's policy that reconciles only the project or group each event touched, within seconds. It needs an Enterprise licence (`runtime.webhook_receiver`) and `secret.webhookSecret`. See [docs/webhooks.md](../../../docs/webhooks.md).

```bash
helm upgrade --install governor oci://ghcr.io/divmora/charts/gitlab-fleet-governor \
  --namespace gitlab-fleet-governor --create-namespace \
  --set secret.gitlabToken=glpat-... --set secret.licenseKey=DIV1... \
  --set secret.webhookSecret="$(openssl rand -hex 32)" \
  --set webhook.enabled=true --set webhook.dryRun=false \
  --set webhook.ingress.enabled=true --set webhook.ingress.hosts[0].host=governor-hooks.example.com
```

Keep `replicaCount: 1` (events are batched in memory), and keep a scheduled job for full-fleet drift checks: events can be missed while the pod restarts, and not every GitLab setting change sends an event. `/metrics` (Prometheus) and the probes are served on the same port inside the cluster.

## Operator

`operator.enabled=true` adds the GitLabFleetPolicy operator: a Deployment running `gitlab-fleet-governor-operator` (shipped in the same image), its ServiceAccount and RBAC, and the `gitlabfleetpolicies.governor.divmora.com` CRD. Each `GitLabFleetPolicy` then gets its own validated ConfigMap and CronJob, and its status shows the last run, projects in scope, drift and license. See [docs/operator.md](../../../docs/operator.md).

The operator works next to the CronJobs above, or alone: disable every `cronJobs.<name>` and the chart renders no Secret, policy ConfigMap or test pod, since each policy references its own token and license Secrets.

```bash
helm install governor oci://ghcr.io/divmora/charts/gitlab-fleet-governor \
  --namespace gitlab-fleet-governor --create-namespace \
  --set operator.enabled=true \
  --set cronJobs.audit.enabled=false --set cronJobs.enforce.enabled=false
```

## Values

| Key | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/divmora/gitlab-fleet-governor` | Image repository |
| `image.tag` | `""` | Defaults to the chart `appVersion` |
| `image.digest` | release digest | `sha256:...`, overrides `tag`. Charts published from release tags set it to the digest of the matching release image; set `""` to pull by tag instead. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `nameOverride` / `fullnameOverride` | `""` | Fullname is capped at 40 characters so CronJob names fit |
| `commonLabels` | `{}` | Added to every resource |
| `serviceAccount.create` | `true` | |
| `serviceAccount.name` | `""` | Defaults to the fullname |
| `serviceAccount.annotations` | `{}` | IRSA / Workload Identity |
| `serviceAccount.automountServiceAccountToken` | `true` | Needed by cluster-bound (`fp:k8s:`) licenses, which read the token, CA and namespace to identify the cluster. No RBAC is needed. Set `false` only for licenses that are not node-locked |
| `logLevel` | `info` | `debug`, `info`, `warn`, `error` |
| `logFormat` | `json` | `text` or `json` |
| `policy.s3Uri` | `""` | `s3://bucket/key` |
| `policy.existingConfigMap` | `""` | |
| `policy.existingConfigMapKey` | `policy.yaml` | |
| `policy.raw` | `""` | Raw policy YAML |
| `policy.config` | example policy | Policy as a YAML object |
| `secret.create` | `true` | |
| `secret.existingSecret` | `""` | Use a Secret you manage |
| `secret.annotations` | `{}` | |
| `secret.gitlabToken` etc. | `""` | See [Credentials](#credentials) |
| `secret.gitlabTokenFromPolicy` | `false` | The policy holds the GitLab token; `GITLAB_TOKEN` becomes optional (auto-detected for `policy.config`) |
| `vault.address` | `""` | `VAULT_ADDR` for `vault://` references; nothing below is set while empty. See [Vault](#vault) |
| `vault.namespace`, `vault.authMount`, `vault.role`, `vault.roleId` | `""` | `VAULT_NAMESPACE`, `GLFG_VAULT_AUTH_MOUNT`, `GLFG_VAULT_AUTH_ROLE`, `VAULT_ROLE_ID` |
| `vault.authMethod` | `kubernetes` | `kubernetes`, `approle` or `token` |
| `vault.caCert.configMap` / `.secret` / `.key` | `""` / `""` / `ca.crt` | CA bundle mounted at `/etc/vault-ca` (`VAULT_CACERT`) |
| `reports.existingClaim` | `""` | PVC for `/reports` |
| `jobDefaults.*` | see `values.yaml` | `timeZone`, `suspend`, `concurrencyPolicy`, `startingDeadlineSeconds`, history limits, `backoffLimit`, `activeDeadlineSeconds`, `ttlSecondsAfterFinished`, `restartPolicy`, pod labels/annotations, security contexts, `resources`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `extraEnv`, `extraEnvFrom`, `extraVolumes`, `extraVolumeMounts` |
| `cronJobs.<name>.enabled` | | |
| `cronJobs.<name>.schedule` | | Cron expression |
| `cronJobs.<name>.subcommand` | | `audit`, `run`, ... |
| `cronJobs.<name>.dryRun` | `null` | `true`/`false` adds `--dry-run`; `null` leaves it to the policy |
| `cronJobs.<name>.args` / `extraArgs` | | Subcommand flags |
| `cronJobs.audit` | daily 01:00, xlsx report | |
| `cronJobs.enforce` | every 6 h, `dryRun: true` | |
| `tests.enabled` | `true` | `helm test` pod that runs `validate` |
| `webhook.enabled` | `false` | Run the real-time webhook receiver (`serve`) |
| `webhook.replicaCount` | `1` | Keep at 1 |
| `webhook.dryRun` | `true` | `true`/`false` adds `--dry-run`; `null` leaves it to the policy |
| `webhook.events` | `[]` | Events to act on; empty means all supported |
| `webhook.args` / `extraArgs` | `[]` | `serve` flags, e.g. `--debounce=10s` |
| `webhook.port` | `8080` | Container port |
| `webhook.service.*` | `ClusterIP`, port `80` | `type`, `port`, `annotations` |
| `webhook.ingress.*` | disabled | `enabled`, `className`, `annotations`, `hosts[].host`, `tls` |
| `webhook.*` pod settings | see `values.yaml` | `terminationGracePeriodSeconds`, `podAnnotations`, `podLabels`, security contexts, `resources`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `extraEnv`, `extraEnvFrom`, `extraVolumes`, `extraVolumeMounts` |
| `operator.enabled` | `false` | Install the GitLabFleetPolicy operator |
| `operator.crds.install` | `true` | Install the CRD with the chart |
| `operator.crds.keep` | `true` | Keep the CRD (and every policy) on `helm uninstall` |
| `operator.replicaCount` | `1` | |
| `operator.leaderElection` | `true` | |
| `operator.watchNamespaces` | `[]` | Empty: whole cluster (ClusterRole). Otherwise a Role per namespace |
| `operator.jobImage` | `""` | Default run pod image; defaults to the chart image |
| `operator.rbac.create` | `true` | |
| `operator.serviceAccount.*` | | `create`, `name` (default `<fullname>-operator`), `annotations` |
| `operator.metrics.port` / `operator.metrics.service.enabled` | `8080` / `false` | Prometheus metrics |
| `operator.*` pod settings | see `values.yaml` | `podAnnotations`, `podLabels`, security contexts, `resources`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `extraArgs`, `extraEnv` |

`values.schema.json` validates these on install and upgrade.

## Development

```bash
make helm-lint   # helm lint --strict + render every ci/*-values.yaml + kubeconform + validate the default policy
```
