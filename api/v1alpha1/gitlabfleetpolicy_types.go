package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Mode selects what each scheduled run does.
// +kubebuilder:validation:Enum=audit;enforce
type Mode string

const (
	// ModeAudit runs the read-only compliance audit (`gitlab-fleet-governor audit`).
	ModeAudit Mode = "audit"
	// ModeEnforce reconciles the fleet towards the policy (`gitlab-fleet-governor run`).
	// With spec.dryRun it only plans and reports drift.
	ModeEnforce Mode = "enforce"
)

// Condition types reported in .status.conditions.
const (
	// ConditionPolicyValid is True when the policy parses and passes the
	// governor's offline validator.
	ConditionPolicyValid = "PolicyValid"
	// ConditionLicensed is True when the referenced license verifies (or no
	// license is referenced and the fleet fits the free tier).
	ConditionLicensed = "Licensed"
	// ConditionReady is True when the ConfigMap and CronJob are in sync with
	// the spec.
	ConditionReady = "Ready"
)

// GitLabFleetPolicySpec is the desired state of a GitLabFleetPolicy.
// +kubebuilder:validation:XValidation:rule="has(self.policy.inline) != has(self.policy.configMapRef)",message="exactly one of policy.inline or policy.configMapRef must be set"
type GitLabFleetPolicySpec struct {
	// Mode is "audit" (read-only compliance audit) or "enforce" (reconcile
	// the fleet; combine with dryRun to only plan).
	// +kubebuilder:default=audit
	// +optional
	Mode Mode `json:"mode,omitempty"`

	// Schedule is a cron expression for the run, as in CronJob.spec.schedule.
	// +kubebuilder:validation:MinLength=1
	Schedule string `json:"schedule"`

	// TimeZone for the schedule, as in CronJob.spec.timeZone (e.g. "Etc/UTC").
	// +optional
	TimeZone *string `json:"timeZone,omitempty"`

	// DryRun makes enforce mode plan and report drift without changing
	// GitLab. Ignored in audit mode, which never writes.
	// +optional
	DryRun bool `json:"dryRun,omitempty"`

	// Suspend stops future runs without deleting anything.
	// +optional
	Suspend bool `json:"suspend,omitempty"`

	// Policy is the governor policy document (the same YAML the CLI takes
	// with -c), inline or from a ConfigMap.
	Policy PolicySource `json:"policy"`

	// GitLab sets the instance URL and the token used by the runs.
	// +optional
	GitLab GitLabConnection `json:"gitlab,omitempty"`

	// LicenseRef points at the Secret key holding this product's Divmora
	// license token. Without it the runs use the free Community tier.
	// +optional
	LicenseRef *corev1.SecretKeySelector `json:"licenseRef,omitempty"`

	// Job tunes the pods that execute each run.
	// +optional
	Job JobSettings `json:"job,omitempty"`
}

// PolicySource holds the policy document. Exactly one field must be set.
type PolicySource struct {
	// Inline is the policy document written directly in the resource. It is
	// validated by the controller (see the PolicyValid condition), not by the
	// API server.
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:validation:Type=object
	// +optional
	Inline *apiextensionsv1.JSON `json:"inline,omitempty"`

	// ConfigMapRef reads the policy from a key of a ConfigMap in the same
	// namespace (key defaults to policy.yaml).
	// +optional
	ConfigMapRef *ConfigMapKeyRef `json:"configMapRef,omitempty"`
}

// ConfigMapKeyRef selects a key of a ConfigMap in the same namespace.
type ConfigMapKeyRef struct {
	// Name of the ConfigMap.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Key in the ConfigMap. Defaults to policy.yaml.
	// +optional
	Key string `json:"key,omitempty"`
}

// GitLabConnection configures how runs reach GitLab.
type GitLabConnection struct {
	// BaseURL of the GitLab instance (sets GITLAB_BASE_URL). Defaults to
	// whatever the policy's settings.gitlab says, then gitlab.com.
	// +optional
	BaseURL string `json:"baseURL,omitempty"`

	// TokenSecretRef points at the Secret key holding the GitLab token
	// (exposed to runs as GITLAB_TOKEN).
	// +optional
	TokenSecretRef *corev1.SecretKeySelector `json:"tokenSecretRef,omitempty"`
}

// JobSettings tunes the run pods.
type JobSettings struct {
	// Image of gitlab-fleet-governor. Defaults to the operator's own image.
	// +optional
	Image string `json:"image,omitempty"`
	// +optional
	ImagePullPolicy corev1.PullPolicy `json:"imagePullPolicy,omitempty"`
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`
	// ServiceAccountName for the run pods. The service account needs no
	// RBAC.
	// +optional
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
	// AutomountServiceAccountToken mounts the service account token in the
	// run pods. Defaults to true: the license check reads the token, CA and
	// namespace to identify the cluster, so a license bound to the cluster
	// (fp:k8s:) fails without it. Set false only for licenses that are not
	// node-locked.
	// +optional
	AutomountServiceAccountToken *bool `json:"automountServiceAccountToken,omitempty"`
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
	// Env adds environment variables (for example SMTP_* or notification
	// webhooks referenced from the policy).
	// +optional
	Env []corev1.EnvVar `json:"env,omitempty"`
	// +optional
	EnvFrom []corev1.EnvFromSource `json:"envFrom,omitempty"`
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// ActiveDeadlineSeconds bounds a single run. Defaults to 3600.
	// +kubebuilder:validation:Minimum=60
	// +optional
	ActiveDeadlineSeconds *int64 `json:"activeDeadlineSeconds,omitempty"`
}

// GitLabFleetPolicyStatus is the observed state of a GitLabFleetPolicy.
type GitLabFleetPolicyStatus struct {
	// ObservedGeneration is the spec generation the status reflects.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions: PolicyValid, Licensed and Ready.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// CronJobName is the CronJob the controller owns for this policy.
	// +optional
	CronJobName string `json:"cronJobName,omitempty"`

	// License summarises the verified license.
	// +optional
	License *LicenseStatus `json:"license,omitempty"`

	// LastRun is the outcome of the most recent finished run.
	// +optional
	LastRun *RunStatus `json:"lastRun,omitempty"`

	// LastFailure is the most recent finished run that failed. It stays
	// after later runs succeed, so a failure between two successful runs is
	// still visible.
	// +optional
	LastFailure *RunStatus `json:"lastFailure,omitempty"`

	// FailedRuns counts the failed runs the controller has recorded.
	// +optional
	FailedRuns int `json:"failedRuns,omitempty"`

	// ProjectsGoverned is the number of projects in scope on the last run.
	// +optional
	ProjectsGoverned int `json:"projectsGoverned,omitempty"`

	// DriftCount is the number of targets with drift on the last run (in
	// enforce mode without dryRun: the number of targets changed).
	// +optional
	DriftCount int `json:"driftCount,omitempty"`
}

// LicenseStatus summarises the license referenced by spec.licenseRef.
type LicenseStatus struct {
	// Plan is the license plan, or "community" without a license.
	Plan string `json:"plan"`
	// ID of the license.
	// +optional
	ID string `json:"id,omitempty"`
	// Customer named on the license.
	// +optional
	Customer string `json:"customer,omitempty"`
	// ExpiresAt is when the license expires.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
	// DaysRemaining until expiry (negative inside the grace period).
	// +optional
	DaysRemaining int `json:"daysRemaining,omitempty"`
	// MaxProjects allowed by the license; 0 means unlimited.
	// +optional
	MaxProjects int `json:"maxProjects,omitempty"`
}

// RunStatus is the outcome of one run.
type RunStatus struct {
	// JobName of the Job that ran.
	JobName string `json:"jobName"`
	// Result is Succeeded or Failed.
	Result string `json:"result"`
	// Mode the run used: plan, apply or audit.
	// +optional
	Mode string `json:"mode,omitempty"`
	// +optional
	StartTime *metav1.Time `json:"startTime,omitempty"`
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
	// Scanned is the number of groups and projects inspected.
	// +optional
	Scanned int `json:"scanned,omitempty"`
	// Changed is the number of targets with drift (plan) or changed (apply).
	// +optional
	Changed int `json:"changed,omitempty"`
	// Failed is the number of targets whose operations failed (run), or the
	// projects and groups an audit could not fully check (audit).
	// +optional
	Failed int `json:"failed,omitempty"`
	// Violations is the number of audit findings.
	// +optional
	Violations int `json:"violations,omitempty"`
	// Message is the error, if the run failed.
	// +optional
	Message string `json:"message,omitempty"`
}

// GitLabFleetPolicy runs gitlab-fleet-governor on a schedule against a GitLab
// fleet and reports the result in its status.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=gfp;gfpolicy,categories=divmora
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Schedule",type=string,JSONPath=`.spec.schedule`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Licensed",type=string,JSONPath=`.status.conditions[?(@.type=="Licensed")].status`
// +kubebuilder:printcolumn:name="Last Run",type=string,JSONPath=`.status.lastRun.result`
// +kubebuilder:printcolumn:name="Failed Runs",type=integer,JSONPath=`.status.failedRuns`
// +kubebuilder:printcolumn:name="Last Failure",type=date,JSONPath=`.status.lastFailure.completionTime`,priority=1
// +kubebuilder:printcolumn:name="Projects",type=integer,JSONPath=`.status.projectsGoverned`
// +kubebuilder:printcolumn:name="Drift",type=integer,JSONPath=`.status.driftCount`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type GitLabFleetPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GitLabFleetPolicySpec   `json:"spec,omitempty"`
	Status GitLabFleetPolicyStatus `json:"status,omitempty"`
}

// GitLabFleetPolicyList contains a list of GitLabFleetPolicy.
//
// +kubebuilder:object:root=true
type GitLabFleetPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GitLabFleetPolicy `json:"items"`
}
