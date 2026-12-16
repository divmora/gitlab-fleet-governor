# GitLab Fleet Governor Deployment Guide

This directory contains production-ready deployment configurations for orchestrating **GitLab Fleet Governor** across cloud-native environments:

| Target Platform | Technology Stack | Best Suited For | Location |
|---|---|---|---|
| **Kubernetes** | CronJob / Kustomize / Helm | Self-hosted Kubernetes, EKS, GKE, AKS clusters with GitOps (ArgoCD, Flux) | [`deploy/kubernetes`](./kubernetes/), [`deploy/helm`](./helm/gitlab-fleet-governor/) |
| **AWS Lambda** | CloudFormation / Serverless | Cloud-native serverless periodic runs & S3 event triggers (fleets < 1,000 repos) | [`deploy/cloudformation`](./cloudformation/) |
| **AWS ECS Fargate** | CloudFormation / Scheduled Tasks | Large enterprise fleets (> 1,000 to > 10,000 repos) with long runtimes (> 15 mins) | [`deploy/cloudformation`](./cloudformation/) |

---

## Architectural Comparison Matrix

| Capability | Kubernetes CronJob | AWS Lambda | AWS ECS Fargate |
|---|---|---|---|
| **Max Execution Time** | Unlimited (configurable timeout) | 15 minutes (hard limit) | Unlimited (configurable timeout) |
| **Execution Trigger** | Cron (`batch/v1` schedule) | EventBridge cron, S3 Put, Direct JSON | EventBridge cron, CLI run-task |
| **Policy Source** | ConfigMap, Git volume, or S3 URI | S3 URI (`s3://bucket/key`) or JSON payload | S3 URI (`s3://bucket/key`) or mounted volume |
| **Secret Management** | Kubernetes Secret, External Secrets, or secret references via IRSA / Pod Identity or Vault Kubernetes auth | Secret references (Secrets Manager, SSM) via the execution role | ECS secret injection, or secret references via the task role |
| **Scaling & Resource Limits** | Customizable CPU/Memory limits | 128 MB to 10 GB RAM | 0.25 to 16 vCPU, up to 120 GB RAM |
| **Network Isolation** | Pod Network / Calico / Cilium | AWS VPC Lambda ENI | Dedicated AWS VPC Subnets & Security Groups |

---

## Getting Started

- Deploy on Kubernetes: See [`deploy/kubernetes/README.md`](./kubernetes/README.md)
- Deploy on Kubernetes with Helm: See [`deploy/helm/gitlab-fleet-governor/README.md`](./helm/gitlab-fleet-governor/README.md)
- Deploy on AWS Lambda (CloudFormation): See [`deploy/cloudformation/README.md`](./cloudformation/README.md#1-aws-lambda-deployment-lambdayaml)
- Deploy on AWS ECS Fargate (CloudFormation): See [`deploy/cloudformation/README.md`](./cloudformation/README.md#2-aws-ecs-fargate-deployment-ecs-fargateyaml)
