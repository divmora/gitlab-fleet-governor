# Deployment & Fleet Automation Guide

GitLab Fleet Governor is engineered for automated, hands-off governance across three primary cloud-native deployment patterns:

1. **Kubernetes CronJobs**: Ideal for organizations running Kubernetes (EKS, GKE, AKS, or self-hosted) with GitOps (ArgoCD, Flux).
2. **AWS Lambda (Serverless)**: Ideal for event-driven governance and lightweight periodic runs (fleets under 1,000 repositories).
3. **AWS ECS Fargate**: Ideal for large enterprise fleets (>1,000 to >10,000 repositories) where scans require more than Lambda's 15-minute timeout.

---

## Deployment Architecture Comparison

```mermaid
flowchart TD
    subgraph K8s["1. Kubernetes (K8s CronJob)"]
        K8sCron[CronJob Schedule] -->|batch/v1 Pod| K8sPod[Governor Pod<br/>UID 10001]
        K8sCM[(ConfigMap Policy)] -.-> K8sPod
        K8sSec[(K8s Secret / Vault)] -.-> K8sPod
    end

    subgraph Lambda["2. AWS Lambda (Serverless)"]
        EBL[EventBridge Cron] -->|Invokes| LFunc[Governor Lambda<br/>Container Runtime]
        S3L[(S3 Policy Bucket)] -.-> LFunc
        SML[(Secrets Manager)] -.-> LFunc
    end

    subgraph ECS["3. AWS ECS (Fargate Scheduled Task)"]
        EBE[EventBridge Cron] -->|ecs:RunTask| ECSTask[Governor Fargate Task<br/>No Timeout Limit]
        S3E[(S3 Policy Bucket)] -.-> ECSTask
        SME[(Secrets Manager)] -.-> ECSTask
    end

    K8sPod -->|Reconcile / Audit| GL[(GitLab Fleet API)]
    LFunc -->|Reconcile / Audit| GL
    ECSTask -->|Reconcile / Audit| GL
```

| Deployment Model | Best For | Max Execution Time | Config Source | Secrets Management |
|---|---|---|---|---|
| **Kubernetes CronJob** | Self-hosted & Cloud K8s clusters | Unlimited | ConfigMap or S3 URI | K8s Secret, ESO, [secret references](#secret-references) via IRSA |
| **AWS Lambda** | Event-driven serverless runs | 15 minutes | S3 URI or Event payload | [Secret references](#secret-references) (Secrets Manager, SSM) |
| **AWS ECS Fargate** | Large fleets (>1,000 repos) | Unlimited | S3 URI or Volume | ECS secrets (`GitLabTokenSecretArn`) or [secret references](#secret-references) |

---

## 1. Kubernetes Deployment (CronJob)

Production manifests are located in [`deploy/kubernetes/`](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/kubernetes).

### Components

- **`cronjob-audit.yaml`**: Runs daily compliance posture audits (`audit` subcommand) and outputs Excel or JSON summaries.
- **`cronjob-enforce.yaml`**: Reconciles fleet configurations against desired state (`run --dry-run=false`).
- **`configmap.yaml`**: Mounts `policy.yaml` into containers at `/etc/gitlab-fleet-governor/`.
- **`serviceaccount.yaml`**: Non-root service account with optional Cloud IAM IRSA annotations.

### Quickstart with kubectl

```bash
# 1. Create the GitLab API token secret
kubectl create secret generic gitlab-fleet-governor-secret \
  --from-literal=GITLAB_TOKEN="glpat-YOUR_ACCESS_TOKEN" \
  --from-literal=GITLAB_BASE_URL="https://gitlab.com/api/v4"

# 2. Deploy all manifests via Kustomize
kubectl apply -k deploy/kubernetes/
```

### Helm Chart

The [Helm chart](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/helm/gitlab-fleet-governor) wraps the same CronJobs with values for schedules, policy source (inline, your own ConfigMap, or S3), an existing Secret, image, resources and IRSA annotations. It is published to GHCR with every release.

```bash
helm install governor oci://ghcr.io/divmora/charts/gitlab-fleet-governor \
  --namespace gitlab-fleet-governor --create-namespace \
  --set secret.gitlabToken=glpat-YOUR_TOKEN \
  --set-file policy.raw=./policy.yaml
```

The enforce job runs with `--dry-run=true` until you set `cronJobs.enforce.dryRun=false`.

### Kubernetes Operator

Set `operator.enabled=true` in the chart to manage fleets as `GitLabFleetPolicy` resources instead of (or next to) the chart's CronJobs. The operator validates each policy, keeps a CronJob per policy, and writes every run's result (projects in scope, drift, license) into the resource's status. See [Kubernetes Operator](operator.md).

### Real-Time Webhook Receiver

Set `webhook.enabled=true` in the chart to run `serve`, which receives GitLab system hooks and webhooks and reconciles each affected project or group within seconds (Enterprise). Keep a CronJob for full-fleet drift checks. See [Real-Time Webhook Receiver](webhooks.md).

### Manual Trigger

```bash
# Trigger an immediate run without waiting for cron schedule
kubectl create job --from=cronjob/gitlab-fleet-governor-audit manual-audit-01
kubectl logs -f job/manual-audit-01
```

---

## 2. AWS Lambda Serverless Deployment

Official AWS CloudFormation templates are maintained in [`deploy/cloudformation/`](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/cloudformation).

### Dual-Runtime Auto-Detection

When deployed to AWS Lambda, `cmd/gitlab-fleet-governor/main.go` automatically detects `AWS_LAMBDA_FUNCTION_NAME` and shifts from CLI mode to the serverless runtime adapter (`lambda.Start`).

### Deploying via AWS CloudFormation CLI

```bash
aws cloudformation deploy \
  --template-file deploy/cloudformation/lambda.yaml \
  --stack-name gitlab-fleet-governor-lambda \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    GitLabTokenSecretArn="arn:aws:secretsmanager:us-east-1:123456789012:secret:gitlab-token-xxxx" \
    ConfigSource="s3://my-governance-bucket/policies/production.yaml" \
    ScheduleCron="cron(0 2 * * ? *)"
```

`GitLabTokenSecretArn` grants the function read access to the secret and exposes its ARN as `GITLAB_TOKEN_SECRET_ARN`. Point the policy at it: `settings.gitlab.token: "aws-secrets://${GITLAB_TOKEN_SECRET_ARN}"` (see [Secret References](#secret-references)).

---

## 3. AWS ECS Fargate Deployment

Official AWS CloudFormation templates for ECS Fargate scheduled tasks are maintained in [`deploy/cloudformation/`](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/cloudformation).

### Why ECS for Large Fleets?

Scanning 5,000+ repositories with deep branch protection analysis, merge request approval rules, and member crawling may exceed AWS Lambda's 15-minute threshold. ECS Fargate allows tasks to run indefinitely with configurable CPU (0.25 to 16 vCPUs) and RAM (0.5 to 120 GB).

### Deploying via AWS CloudFormation CLI

```bash
aws cloudformation deploy \
  --template-file deploy/cloudformation/ecs-fargate.yaml \
  --stack-name gitlab-fleet-governor-ecs \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    VpcId="vpc-0123456789abcdef0" \
    SubnetIds="subnet-0123456789abcdef0,subnet-0abcdef0123456789" \
    GitLabTokenSecretArn="arn:aws:secretsmanager:us-east-1:123456789012:secret:gitlab-token-xxxx" \
    ConfigSource="s3://my-governance-bucket/policies/production.yaml" \
    ScheduleCron="cron(0 2 * * ? *)"
```

### Manual Trigger via AWS CLI

```bash
aws ecs run-task \
  --cluster gitlab-fleet-governor-cluster-prod \
  --task-definition gitlab-fleet-governor-prod \
  --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={subnets=[subnet-0123456789abcdef0],assignPublicIp=ENABLED}"
```

---

## Secret References

With an Enterprise licence the policy can name its credentials in AWS Secrets Manager, SSM Parameter Store or HashiCorp Vault (`aws-secrets://...`, `aws-ssm://...`, `vault://...`) instead of holding them; see [Secret References](configuration.md#secret-references) for the syntax and the fields that accept them. The governor fetches AWS secrets with the platform's own AWS identity, so no access keys are stored anywhere. Each deployment needs that identity and the IAM permissions below. For Vault, see [Vault](#vault) below.

| Reference | IAM actions on the secret's ARN |
|---|---|
| `aws-secrets://` | `secretsmanager:GetSecretValue` (+ `kms:Decrypt` for a customer managed KMS key) |
| `aws-ssm://` | `ssm:GetParameter` (+ `kms:Decrypt` for a `SecureString` with a customer managed KMS key) |

### Helm (IRSA or EKS Pod Identity)

Give the chart's service account an IAM role and put the reference in the policy. When the GitLab token comes from the policy, the chart's Secret no longer needs `GITLAB_TOKEN`:

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/gitlab-fleet-governor
secret:
  gitlabTokenFromPolicy: true   # set automatically when policy.config holds a token
  licenseKey: "aws-ssm:///divmora/gitlab-fleet-governor/license"   # also resolved
jobDefaults:
  extraEnv:
    - name: AWS_REGION          # only needed for names that are not full ARNs
      value: eu-west-1
policy:
  config:
    settings:
      gitlab:
        token: "aws-secrets://prod/gitlab-fleet-governor#gitlab_token"
```

[`ci/secret-references-values.yaml`](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/helm/gitlab-fleet-governor/ci/secret-references-values.yaml) is a complete example. The webhook receiver (`webhook.enabled`) uses the same service account, and `secret.webhookSecret` (`GLFG_WEBHOOK_SECRET`) can be a reference too.

### Kubernetes operator

Run pods use `spec.job.serviceAccountName`, so point it at a service account with the IRSA annotation (or an EKS Pod Identity association) and leave out `spec.gitlab.tokenSecretRef` when the policy holds the token reference. The service account token is mounted by default (`spec.job.automountServiceAccountToken`), and the EKS pod identity webhook adds its own projected token either way. See [operator.md](operator.md#secret-references).

### Vault

On Kubernetes, log in with Vault's Kubernetes auth: the pod's service account token is the credential, so nothing secret is stored. Create a role bound to the chart's service account and namespace with a policy that can `read` the secrets' data paths, then set the chart's `vault` values:

```yaml
vault:
  address: https://vault.example.com:8200
  authMethod: kubernetes
  role: gitlab-fleet-governor        # bound to this service account and namespace
  caCert:
    configMap: vault-ca               # optional: PEM bundle under key ca.crt
policy:
  config:
    settings:
      gitlab:
        token: "vault://secret/gitlab-fleet-governor#gitlab_token"
```

The chart turns these values into `VAULT_ADDR`, `VAULT_NAMESPACE`, `GLFG_VAULT_AUTH_*` and `VAULT_CACERT` (with the CA mounted at `/etc/vault-ca`) on every governor pod. AppRole (`vault.authMethod: approle`, `vault.roleId`, `secret.vaultSecretId`) and token (`secret.vaultToken`) logins work too. [`ci/vault-values.yaml`](https://github.com/divmora/gitlab-fleet-governor/tree/main/deploy/helm/gitlab-fleet-governor/ci/vault-values.yaml) is a complete example. Outside Kubernetes (Docker, CI, Lambda, ECS) set the same environment variables or `settings.secrets.vault`; see [configuration.md](configuration.md#vault).

### AWS Lambda and ECS Fargate (CloudFormation)

Both templates take three optional lists and grant exactly those resources to the identity the governor runs as (the Lambda execution role, or the ECS **task** role):

| Parameter | Grants |
|---|---|
| `SecretReferenceArns` | `secretsmanager:GetSecretValue` |
| `ParameterReferenceArns` | `ssm:GetParameter` |
| `SecretsKmsKeyArns` | `kms:Decrypt` (customer managed keys only; AWS managed keys need nothing) |

```bash
aws cloudformation deploy \
  --template-file deploy/cloudformation/lambda.yaml \
  --stack-name gitlab-fleet-governor-lambda \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    ConfigSource="s3://my-governance-bucket/policies/production.yaml" \
    SecretReferenceArns="arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/gitlab-fleet-governor-AbCdEf" \
    ParameterReferenceArns="arn:aws:ssm:eu-west-1:123456789012:parameter/divmora/gitlab-fleet-governor/*"
```

Secrets Manager ARNs end in a random six-character suffix; grant `...:secret:prod/gitlab-fleet-governor-??????` to match any version of the name. Event-supplied Lambda configs (invocation payloads, S3 objects named by an event) may not hold references; only the function's own `CONFIG_*` policy can.
