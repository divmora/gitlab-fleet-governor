package operator

import (
	"fmt"
	"strconv"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	governorv1alpha1 "github.com/divmora/gitlab-fleet-governor/api/v1alpha1"
)

const (
	// LabelPolicy marks the ConfigMap, CronJob, Jobs and Pods of a policy.
	LabelPolicy = "governor.divmora.com/policy"

	labelName      = "app.kubernetes.io/name"
	labelComponent = "app.kubernetes.io/component"
	labelManagedBy = "app.kubernetes.io/managed-by"
	managedBy      = "gitlab-fleet-governor-operator"

	policyKey       = "policy.yaml"
	policyMountPath = "/etc/gitlab-fleet-governor"
	containerName   = "governor"

	defaultDeadlineSeconds int64 = 3600

	// maxCronJobNameLen keeps the generated Job names (CronJob name plus an
	// 11 character suffix) within the 63 character label limit.
	maxCronJobNameLen = 52
)

func policyLabels(p *governorv1alpha1.GitLabFleetPolicy) map[string]string {
	component := "governance-reconciler"
	if mode(p) == governorv1alpha1.ModeAudit {
		component = "audit-engine"
	}
	return map[string]string{
		labelName:      "gitlab-fleet-governor",
		labelComponent: component,
		labelManagedBy: managedBy,
		LabelPolicy:    p.Name,
	}
}

func mode(p *governorv1alpha1.GitLabFleetPolicy) governorv1alpha1.Mode {
	if p.Spec.Mode == "" {
		return governorv1alpha1.ModeAudit
	}
	return p.Spec.Mode
}

// configMapName is the ConfigMap holding the validated policy document.
func configMapName(p *governorv1alpha1.GitLabFleetPolicy) string {
	return truncateName(p.Name, 253-len("-policy")) + "-policy"
}

// cronJobName is the CronJob that runs the policy.
func cronJobName(p *governorv1alpha1.GitLabFleetPolicy) string {
	return truncateName(p.Name, maxCronJobNameLen)
}

func truncateName(name string, n int) string {
	if len(name) <= n {
		return name
	}
	return name[:n]
}

// containerArgs builds the governor command line for the policy's mode.
func containerArgs(p *governorv1alpha1.GitLabFleetPolicy) []string {
	cfg := "--config=" + policyMountPath + "/" + policyKey
	common := []string{"--log-format=json", "--summary-file=/dev/termination-log"}
	if mode(p) == governorv1alpha1.ModeAudit {
		return append([]string{"audit", cfg, "--format=json"}, common...)
	}
	return append([]string{"run", cfg, "--dry-run=" + strconv.FormatBool(p.Spec.DryRun), "--report-format=json"}, common...)
}

func containerEnv(p *governorv1alpha1.GitLabFleetPolicy) []corev1.EnvVar {
	env := []corev1.EnvVar{{Name: "HOME", Value: "/tmp"}}
	if p.Spec.GitLab.BaseURL != "" {
		env = append(env, corev1.EnvVar{Name: "GITLAB_BASE_URL", Value: p.Spec.GitLab.BaseURL})
	}
	if ref := p.Spec.GitLab.TokenSecretRef; ref != nil {
		env = append(env, secretEnv("GITLAB_TOKEN", ref, "GITLAB_TOKEN"))
	}
	if ref := p.Spec.LicenseRef; ref != nil {
		env = append(env, secretEnv("DIVMORA_LICENSE_KEY", ref, "DIVMORA_LICENSE_KEY"))
	}
	return append(env, p.Spec.Job.Env...)
}

func secretEnv(name string, ref *corev1.SecretKeySelector, defaultKey string) corev1.EnvVar {
	sel := ref.DeepCopy()
	if sel.Key == "" {
		sel.Key = defaultKey
	}
	return corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: sel}}
}

func defaultResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("250m"),
			corev1.ResourceMemory: resource.MustParse("256Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceMemory: resource.MustParse("1Gi"),
		},
	}
}

// automountToken reports whether run pods mount the service account token.
// It defaults to true because the license check resolves the cluster
// fingerprint (fp:k8s:) from the mounted token, CA and namespace; without
// them it falls back to a per-node host fingerprint and a cluster-bound
// license can never match.
func automountToken(job governorv1alpha1.JobSettings) bool {
	if job.AutomountServiceAccountToken != nil {
		return *job.AutomountServiceAccountToken
	}
	return true
}

// buildCronJobSpec renders the desired CronJob spec for a policy.
func buildCronJobSpec(p *governorv1alpha1.GitLabFleetPolicy, image string) (batchv1.CronJobSpec, error) {
	if image == "" {
		return batchv1.CronJobSpec{}, fmt.Errorf("no job image: set spec.job.image or the operator's --job-image")
	}
	job := p.Spec.Job
	resources := job.Resources
	if len(resources.Requests) == 0 && len(resources.Limits) == 0 {
		resources = defaultResources()
	}
	deadline := defaultDeadlineSeconds
	if job.ActiveDeadlineSeconds != nil {
		deadline = *job.ActiveDeadlineSeconds
	}
	pullPolicy := job.ImagePullPolicy
	if pullPolicy == "" {
		pullPolicy = corev1.PullIfNotPresent
	}
	labels := policyLabels(p)

	return batchv1.CronJobSpec{
		Schedule:                   p.Spec.Schedule,
		TimeZone:                   p.Spec.TimeZone,
		Suspend:                    new(p.Spec.Suspend),
		ConcurrencyPolicy:          batchv1.ForbidConcurrent,
		StartingDeadlineSeconds:    new(int64(300)),
		SuccessfulJobsHistoryLimit: new(int32(3)),
		FailedJobsHistoryLimit:     new(int32(3)),
		JobTemplate: batchv1.JobTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: labels},
			Spec: batchv1.JobSpec{
				// One attempt per schedule: the result is read from the
				// pod's termination message, and the next schedule retries.
				BackoffLimit:          new(int32(0)),
				ActiveDeadlineSeconds: new(deadline),
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: labels},
					Spec: corev1.PodSpec{
						RestartPolicy:                corev1.RestartPolicyNever,
						ServiceAccountName:           job.ServiceAccountName,
						AutomountServiceAccountToken: new(automountToken(job)),
						ImagePullSecrets:             job.ImagePullSecrets,
						NodeSelector:                 job.NodeSelector,
						Tolerations:                  job.Tolerations,
						SecurityContext: &corev1.PodSecurityContext{
							RunAsNonRoot:   new(true),
							RunAsUser:      new(int64(10001)),
							RunAsGroup:     new(int64(10001)),
							FSGroup:        new(int64(10001)),
							SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
						},
						Containers: []corev1.Container{{
							Name:                     containerName,
							Image:                    image,
							ImagePullPolicy:          pullPolicy,
							Args:                     containerArgs(p),
							Env:                      containerEnv(p),
							EnvFrom:                  job.EnvFrom,
							Resources:                resources,
							TerminationMessagePath:   corev1.TerminationMessagePathDefault,
							TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
							SecurityContext: &corev1.SecurityContext{
								ReadOnlyRootFilesystem:   new(true),
								AllowPrivilegeEscalation: new(false),
								Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
							},
							VolumeMounts: []corev1.VolumeMount{
								{Name: "policy", MountPath: policyMountPath, ReadOnly: true},
								{Name: "tmp", MountPath: "/tmp"},
							},
						}},
						Volumes: []corev1.Volume{
							{Name: "policy", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
								LocalObjectReference: corev1.LocalObjectReference{Name: configMapName(p)},
								Items:                []corev1.KeyToPath{{Key: policyKey, Path: policyKey}},
							}}},
							{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						},
					},
				},
			},
		},
	}, nil
}
