{{/* Chart name. */}}
{{- define "gfg.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Fully qualified app name, truncated so CronJob names fit in 52 chars. */}}
{{- define "gfg.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 40 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 40 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "gfg.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "gfg.selectorLabels" -}}
app.kubernetes.io/name: {{ include "gfg.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "gfg.labels" -}}
helm.sh/chart: {{ include "gfg.chart" . }}
{{ include "gfg.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: fleet-governance
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "gfg.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "gfg.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "gfg.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* Name of the Secret holding credentials. */}}
{{- define "gfg.secretName" -}}
{{- default (include "gfg.fullname" .) .Values.secret.existingSecret }}
{{- end }}

{{/* True when the chart renders its own policy ConfigMap. */}}
{{- define "gfg.createPolicyConfigMap" -}}
{{- if and (not .Values.policy.s3Uri) (not .Values.policy.existingConfigMap) }}true{{ end }}
{{- end }}

{{- define "gfg.policyConfigMapName" -}}
{{- default (printf "%s-policy" (include "gfg.fullname" .)) .Values.policy.existingConfigMap }}
{{- end }}

{{- define "gfg.policyConfigMapKey" -}}
{{- if .Values.policy.existingConfigMap }}{{ .Values.policy.existingConfigMapKey }}{{ else }}policy.yaml{{ end }}
{{- end }}

{{/* Value of the --config flag. */}}
{{- define "gfg.configPath" -}}
{{- if .Values.policy.s3Uri }}{{ .Values.policy.s3Uri }}{{ else }}/etc/gitlab-fleet-governor/policy.yaml{{ end }}
{{- end }}

{{/*
True when the GitLab token comes from the policy (settings.gitlab.token or
instances[].token, typically a secret reference such as aws-secrets://...),
so the Secret need not hold GITLAB_TOKEN. Set by secret.gitlabTokenFromPolicy,
or detected from policy.config.
*/}}
{{- define "gfg.tokenFromPolicy" -}}
{{- $cfg := .Values.policy.config | default dict }}
{{- $gitlab := (($cfg.settings | default dict).gitlab | default dict) }}
{{- if or .Values.secret.gitlabTokenFromPolicy $gitlab.token $cfg.instances }}true{{ end }}
{{- end }}

{{/* Secret keys injected as env vars. GITLAB_TOKEN is required unless the token comes from the policy; the rest are optional. */}}
{{- define "gfg.secretEnv" -}}
{{- $secret := include "gfg.secretName" . }}
- name: GITLAB_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: GITLAB_TOKEN
      {{- if include "gfg.tokenFromPolicy" . }}
      optional: true
      {{- end }}
{{- range list "GITLAB_BASE_URL" "DIVMORA_LICENSE_KEY" "VAULT_TOKEN" "VAULT_SECRET_ID" "SMTP_HOST" "SMTP_PORT" "SMTP_USERNAME" "SMTP_PASSWORD" "SMTP_FROM" "SMTP_TO" "SMTP_CC" "SMTP_BCC" }}
- name: {{ . }}
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ . }}
      optional: true
{{- end }}
{{- end }}

{{/* Vault settings for vault:// references, as environment variables. */}}
{{- define "gfg.vaultEnv" -}}
{{- $v := .Values.vault }}
{{- if $v.address }}
- name: VAULT_ADDR
  value: {{ $v.address | quote }}
{{- range $name, $val := dict "VAULT_NAMESPACE" $v.namespace "GLFG_VAULT_AUTH_METHOD" $v.authMethod "GLFG_VAULT_AUTH_MOUNT" $v.authMount "GLFG_VAULT_AUTH_ROLE" $v.role "VAULT_ROLE_ID" $v.roleId }}
{{- if $val }}
- name: {{ $name }}
  value: {{ $val | quote }}
{{- end }}
{{- end }}
{{- if or $v.caCert.configMap $v.caCert.secret }}
- name: VAULT_CACERT
  value: /etc/vault-ca/{{ $v.caCert.key }}
{{- end }}
{{- end }}
{{- end }}

{{- define "gfg.vaultVolume" -}}
{{- $ca := .Values.vault.caCert }}
{{- if and .Values.vault.address (or $ca.configMap $ca.secret) }}
- name: vault-ca
  {{- if $ca.configMap }}
  configMap:
    name: {{ $ca.configMap }}
  {{- else }}
  secret:
    secretName: {{ $ca.secret }}
  {{- end }}
    items:
      - key: {{ $ca.key }}
        path: {{ $ca.key }}
{{- end }}
{{- end }}

{{- define "gfg.vaultVolumeMount" -}}
{{- $ca := .Values.vault.caCert }}
{{- if and .Values.vault.address (or $ca.configMap $ca.secret) }}
- name: vault-ca
  mountPath: /etc/vault-ca
  readOnly: true
{{- end }}
{{- end }}

{{/* Volumes shared by job and test pods. */}}
{{- define "gfg.policyVolume" -}}
{{- if not .Values.policy.s3Uri }}
- name: config-volume
  configMap:
    name: {{ include "gfg.policyConfigMapName" . }}
    items:
      - key: {{ include "gfg.policyConfigMapKey" . }}
        path: policy.yaml
{{- end }}
{{- end }}

{{- define "gfg.policyVolumeMount" -}}
{{- if not .Values.policy.s3Uri }}
- name: config-volume
  mountPath: /etc/gitlab-fleet-governor
  readOnly: true
{{- end }}
{{- end }}

{{/* Fail early on inconsistent values. */}}
{{- define "gfg.validate" -}}
{{- with .Values.vault }}
{{- if and .caCert.configMap .caCert.secret }}
{{- fail "vault.caCert: set configMap or secret, not both" }}
{{- end }}
{{- if and .address (eq .authMethod "kubernetes") (not .role) }}
{{- fail "vault.role is required with vault.authMethod=kubernetes" }}
{{- end }}
{{- end }}
{{- if include "gfg.governorEnabled" . }}
{{- if and (not .Values.secret.create) (not .Values.secret.existingSecret) }}
{{- fail "secret.create=false requires secret.existingSecret" }}
{{- end }}
{{- if and .Values.secret.create (not .Values.secret.existingSecret) (not .Values.secret.gitlabToken) (not (include "gfg.tokenFromPolicy" .)) }}
{{- fail "set secret.gitlabToken, point secret.existingSecret at a Secret holding GITLAB_TOKEN, or set secret.gitlabTokenFromPolicy=true when the policy holds the token (e.g. aws-secrets://...)" }}
{{- end }}
{{- else if not .Values.operator.enabled }}
{{- fail "nothing to install: enable a job under cronJobs, set webhook.enabled=true or set operator.enabled=true" }}
{{- end }}
{{- if and .Values.webhook.enabled .Values.secret.create (not .Values.secret.existingSecret) (not .Values.secret.webhookSecret) }}
{{- fail "webhook.enabled=true needs secret.webhookSecret (the GitLab hook's secret token), or secret.existingSecret holding GLFG_WEBHOOK_SECRET" }}
{{- end }}
{{- if and .Values.webhook.enabled .Values.webhook.ingress.enabled (not .Values.webhook.ingress.hosts) }}
{{- fail "webhook.ingress.enabled=true needs at least one entry in webhook.ingress.hosts" }}
{{- end }}
{{- if and .Values.policy.s3Uri (not (hasPrefix "s3://" .Values.policy.s3Uri)) }}
{{- fail "policy.s3Uri must start with s3://" }}
{{- end }}
{{- end }}


{{/* True when at least one CronJob from cronJobs is enabled. */}}
{{- define "gfg.cronJobsEnabled" -}}
{{- range $name, $job := .Values.cronJobs }}{{ if and $job $job.enabled }}true{{ end }}{{ end }}
{{- end }}

{{/* True when the chart runs the governor itself (CronJobs or the webhook receiver), which needs the Secret and policy. */}}
{{- define "gfg.governorEnabled" -}}
{{- if or (include "gfg.cronJobsEnabled" .) .Values.webhook.enabled }}true{{ end }}
{{- end }}

{{/* Webhook receiver resource names. */}}
{{- define "gfg.webhook.fullname" -}}
{{- printf "%s-webhook" (include "gfg.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "gfg.webhook.selectorLabels" -}}
{{ include "gfg.selectorLabels" . }}
app.kubernetes.io/component: webhook
{{- end }}

{{/* Operator resource names. */}}
{{- define "gfg.operator.fullname" -}}
{{- printf "%s-operator" (include "gfg.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "gfg.operator.selectorLabels" -}}
{{ include "gfg.selectorLabels" . }}
app.kubernetes.io/component: operator
{{- end }}

{{- define "gfg.operator.serviceAccountName" -}}
{{- if .Values.operator.serviceAccount.create }}
{{- default (include "gfg.operator.fullname" .) .Values.operator.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.operator.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Default image for policy run pods: operator.jobImage, else the chart image. */}}
{{- define "gfg.operator.jobImage" -}}
{{- default (include "gfg.image" .) .Values.operator.jobImage }}
{{- end }}

{{/* RBAC rules the operator needs in every namespace it watches. */}}
{{- define "gfg.operator.rules" -}}
- apiGroups: ["governor.divmora.com"]
  resources: ["gitlabfleetpolicies"]
  verbs: ["get", "list", "watch", "update", "patch"]
- apiGroups: ["governor.divmora.com"]
  resources: ["gitlabfleetpolicies/status"]
  verbs: ["get", "update", "patch"]
- apiGroups: ["governor.divmora.com"]
  resources: ["gitlabfleetpolicies/finalizers"]
  verbs: ["update"]
- apiGroups: [""]
  resources: ["configmaps"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
- apiGroups: ["batch"]
  resources: ["cronjobs"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
- apiGroups: ["batch"]
  resources: ["jobs"]
  verbs: ["get", "list", "watch"]
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["list"]
# Read on demand (never cached) to verify the license referenced by a policy.
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get"]
- apiGroups: ["", "events.k8s.io"]
  resources: ["events"]
  verbs: ["create", "patch"]
{{- end }}
