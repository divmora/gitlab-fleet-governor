package operator

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	governorv1alpha1 "github.com/divmora/gitlab-fleet-governor/api/v1alpha1"
	"github.com/divmora/gitlab-fleet-governor/internal/jobsummary"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
)

const ns = "governance"

const validPolicy = `
version: "v1"
settings:
  gitlab:
    base_url: "${GITLAB_BASE_URL:-https://gitlab.com/api/v4}"
targets:
  group_selector:
    group_paths_include: ["my-org"]
policies:
  push_rules:
    prevent_secrets: true
`

func inline(t *testing.T, doc string) *apiextensionsv1.JSON {
	t.Helper()
	raw, err := yaml.YAMLToJSON([]byte(doc))
	require.NoError(t, err)
	return &apiextensionsv1.JSON{Raw: raw}
}

func newPolicy(t *testing.T, doc string) *governorv1alpha1.GitLabFleetPolicy {
	return &governorv1alpha1.GitLabFleetPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "fleet", Namespace: ns, Generation: 1, UID: "policy-uid"},
		Spec: governorv1alpha1.GitLabFleetPolicySpec{
			Mode:     governorv1alpha1.ModeEnforce,
			Schedule: "0 */6 * * *",
			Policy:   governorv1alpha1.PolicySource{Inline: inline(t, doc)},
			GitLab: governorv1alpha1.GitLabConnection{
				BaseURL:        "https://gitlab.example.com",
				TokenSecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "gitlab"}},
			},
		},
	}
}

func newReconciler(t *testing.T, objs ...client.Object) (*Reconciler, client.Client) {
	t.Helper()
	scheme, err := NewScheme()
	require.NoError(t, err)
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithStatusSubresource(&governorv1alpha1.GitLabFleetPolicy{}).
		Build()
	return &Reconciler{Client: c, APIReader: c, Scheme: scheme, JobImage: "ghcr.io/divmora/gitlab-fleet-governor:test"}, c
}

func reconcileOnce(t *testing.T, r *Reconciler) *governorv1alpha1.GitLabFleetPolicy {
	t.Helper()
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "fleet"}})
	require.NoError(t, err)
	got := &governorv1alpha1.GitLabFleetPolicy{}
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, got))
	return got
}

func condition(p *governorv1alpha1.GitLabFleetPolicy, typ string) *metav1.Condition {
	return meta.FindStatusCondition(p.Status.Conditions, typ)
}

func TestReconcileCreatesConfigMapAndCronJob(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.DryRun = true
	r, c := newReconciler(t, p)

	got := reconcileOnce(t, r)
	assert.Equal(t, metav1.ConditionTrue, condition(got, governorv1alpha1.ConditionPolicyValid).Status)
	assert.Equal(t, metav1.ConditionTrue, condition(got, governorv1alpha1.ConditionReady).Status)
	assert.Equal(t, "CommunityTier", condition(got, governorv1alpha1.ConditionLicensed).Reason)
	assert.Equal(t, "fleet", got.Status.CronJobName)
	assert.Equal(t, int64(1), got.Status.ObservedGeneration)

	cm := &corev1.ConfigMap{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet-policy"}, cm))
	assert.Contains(t, cm.Data[policyKey], "prevent_secrets: true")
	assert.Contains(t, cm.Data[policyKey], "${GITLAB_BASE_URL:-https://gitlab.com/api/v4}", "env references are left for the run pod")
	assert.True(t, metav1.IsControlledBy(cm, got))

	cj := &batchv1.CronJob{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, cj))
	assert.True(t, metav1.IsControlledBy(cj, got))
	assert.Equal(t, "0 */6 * * *", cj.Spec.Schedule)
	assert.Equal(t, batchv1.ForbidConcurrent, cj.Spec.ConcurrencyPolicy)
	assert.Equal(t, "fleet", cj.Spec.JobTemplate.Labels[LabelPolicy])

	pod := cj.Spec.JobTemplate.Spec.Template.Spec
	assert.Equal(t, corev1.RestartPolicyNever, pod.RestartPolicy)
	assert.True(t, *pod.AutomountServiceAccountToken, "cluster-bound licenses read the service account mount")
	ctr := pod.Containers[0]
	assert.Equal(t, "ghcr.io/divmora/gitlab-fleet-governor:test", ctr.Image)
	assert.Equal(t, []string{"run", "--config=/etc/gitlab-fleet-governor/policy.yaml", "--dry-run=true", "--report-format=json", "--log-format=json", "--summary-file=/dev/termination-log"}, ctr.Args)
	assert.Equal(t, corev1.TerminationMessageFallbackToLogsOnError, ctr.TerminationMessagePolicy)

	env := map[string]corev1.EnvVar{}
	for _, e := range ctr.Env {
		env[e.Name] = e
	}
	assert.Equal(t, "https://gitlab.example.com", env["GITLAB_BASE_URL"].Value)
	assert.Equal(t, "GITLAB_TOKEN", env["GITLAB_TOKEN"].ValueFrom.SecretKeyRef.Key, "token key defaults to GITLAB_TOKEN")
	assert.NotContains(t, env, "DIVMORA_LICENSE_KEY")
}

func TestReconcileAuditModeArgs(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.Mode = governorv1alpha1.ModeAudit
	p.Spec.Suspend = true
	r, c := newReconciler(t, p)

	got := reconcileOnce(t, r)
	assert.Equal(t, "Suspended", condition(got, governorv1alpha1.ConditionReady).Reason)

	cj := &batchv1.CronJob{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, cj))
	assert.True(t, *cj.Spec.Suspend)
	assert.Equal(t, "audit", cj.Spec.JobTemplate.Spec.Template.Spec.Containers[0].Args[0])
}

func TestReconcileInvalidPolicyKeepsLastGoodCronJob(t *testing.T) {
	p := newPolicy(t, validPolicy)
	r, c := newReconciler(t, p)
	reconcileOnce(t, r)

	// Break the policy: unknown top-level field fails strict parsing.
	cur := &governorv1alpha1.GitLabFleetPolicy{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, cur))
	cur.Spec.Policy.Inline = inline(t, "version: \"v1\"\nbogus_field: 1\n")
	cur.Spec.Schedule = "*/5 * * * *"
	cur.Generation = 2
	require.NoError(t, c.Update(context.Background(), cur))

	got := reconcileOnce(t, r)
	assert.Equal(t, metav1.ConditionFalse, condition(got, governorv1alpha1.ConditionPolicyValid).Status)
	assert.Equal(t, "PolicyInvalid", condition(got, governorv1alpha1.ConditionReady).Reason)

	cj := &batchv1.CronJob{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, cj))
	assert.Equal(t, "0 */6 * * *", cj.Spec.Schedule, "CronJob is not touched while the policy is invalid")
}

func TestReconcilePolicyFromConfigMap(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.Policy = governorv1alpha1.PolicySource{ConfigMapRef: &governorv1alpha1.ConfigMapKeyRef{Name: "source"}}
	src := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "source", Namespace: ns}, Data: map[string]string{"policy.yaml": validPolicy}}
	r, c := newReconciler(t, p, src)

	got := reconcileOnce(t, r)
	assert.Equal(t, metav1.ConditionTrue, condition(got, governorv1alpha1.ConditionPolicyValid).Status)
	cm := &corev1.ConfigMap{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet-policy"}, cm))
	assert.Equal(t, validPolicy, cm.Data[policyKey])
}

func TestReconcileMissingConfigMap(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.Policy = governorv1alpha1.PolicySource{ConfigMapRef: &governorv1alpha1.ConfigMapKeyRef{Name: "missing"}}
	r, _ := newReconciler(t, p)
	got := reconcileOnce(t, r)
	assert.Equal(t, metav1.ConditionFalse, condition(got, governorv1alpha1.ConditionPolicyValid).Status)
	assert.Contains(t, condition(got, governorv1alpha1.ConditionPolicyValid).Message, "missing")
}

func licenseSecret(token string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "license", Namespace: ns}, Data: map[string][]byte{"DIVMORA_LICENSE_KEY": []byte(token)}}
}

func TestReconcileLicenseValid(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.LicenseRef = &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "license"}}
	r, c := newReconciler(t, p, licenseSecret("tok"))
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	r.VerifyLicense = func(token string) (*license.ValidationStatus, error) {
		assert.Equal(t, "tok", token)
		claims := &license.Claims{ID: "lic-1", Plan: "pro", ExpiresAt: expires, Limits: map[string]int64{"max_projects": 500}}
		claims.Customer.Name = "Acme"
		return &license.ValidationStatus{Valid: true, DaysRemaining: 30, Claims: claims}, nil
	}

	got := reconcileOnce(t, r)
	cond := condition(got, governorv1alpha1.ConditionLicensed)
	assert.Equal(t, metav1.ConditionTrue, cond.Status)
	assert.Equal(t, "Valid", cond.Reason)
	require.NotNil(t, got.Status.License)
	assert.Equal(t, "pro", got.Status.License.Plan)
	assert.Equal(t, "Acme", got.Status.License.Customer)
	assert.Equal(t, 500, got.Status.License.MaxProjects)
	assert.True(t, expires.Equal(got.Status.License.ExpiresAt.Time))

	cj := &batchv1.CronJob{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, cj))
	found := false
	for _, e := range cj.Spec.JobTemplate.Spec.Template.Spec.Containers[0].Env {
		if e.Name == "DIVMORA_LICENSE_KEY" {
			found = true
			assert.Equal(t, "license", e.ValueFrom.SecretKeyRef.Name)
		}
	}
	assert.True(t, found)
}

func TestReconcileLicenseInvalidAndMissing(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.LicenseRef = &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "license"}}

	r, _ := newReconciler(t, p.DeepCopy())
	got := reconcileOnce(t, r)
	assert.Equal(t, "SecretUnavailable", condition(got, governorv1alpha1.ConditionLicensed).Reason)
	assert.Equal(t, metav1.ConditionTrue, condition(got, governorv1alpha1.ConditionReady).Status, "license problems do not stop scheduling; the run enforces the license itself")

	r, _ = newReconciler(t, p.DeepCopy(), licenseSecret("bad"))
	r.VerifyLicense = func(string) (*license.ValidationStatus, error) { return nil, errors.New("signature mismatch") }
	got = reconcileOnce(t, r)
	cond := condition(got, governorv1alpha1.ConditionLicensed)
	assert.Equal(t, "Invalid", cond.Reason)
	assert.Contains(t, cond.Message, "signature mismatch")
}

func TestReconcileAutomountTokenOptOut(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.Job.AutomountServiceAccountToken = new(false)
	r, c := newReconciler(t, p)
	reconcileOnce(t, r)

	cj := &batchv1.CronJob{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "fleet"}, cj))
	assert.False(t, *cj.Spec.JobTemplate.Spec.Template.Spec.AutomountServiceAccountToken)
}

func TestReconcileLicenseRejectedByRun(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.LicenseRef = &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "license"}}
	r, c := newReconciler(t, p, licenseSecret("tok"))
	r.VerifyLicense = func(string) (*license.ValidationStatus, error) {
		return &license.ValidationStatus{Valid: true, DaysRemaining: 30, Claims: &license.Claims{Plan: "pro"}}, nil
	}
	got := reconcileOnce(t, r)
	assert.Equal(t, "Valid", condition(got, governorv1alpha1.ConditionLicensed).Reason)

	// The operator verifies the license, but the run pod resolves a different
	// node fingerprint and rejects it.
	now := time.Now().UTC().Truncate(time.Second)
	runErr := "governance execution failed: " + license.VerificationFailedErrorPrefix +
		`: license: node fingerprint mismatch: local machine "fp:host:abc" (host) does not match license bound to "fp:k8s:def"`
	addFinishedJob(t, c, "fleet-1", now, false,
		summaryJSON(t, jobsummary.Summary{Command: "run", Mode: "apply", Success: false, Error: runErr}))
	got = reconcileOnce(t, r)
	cond := condition(got, governorv1alpha1.ConditionLicensed)
	assert.Equal(t, metav1.ConditionFalse, cond.Status)
	assert.Equal(t, "RunRejected", cond.Reason)
	assert.Contains(t, cond.Message, "fleet-1")
	assert.Contains(t, cond.Message, "node fingerprint mismatch")
	assert.NotContains(t, cond.Message, "governance execution failed")

	// The next successful run clears it.
	addFinishedJob(t, c, "fleet-2", now.Add(time.Hour), true,
		summaryJSON(t, jobsummary.Summary{Command: "run", Mode: "apply", Success: true, Projects: 3}))
	got = reconcileOnce(t, r)
	cond = condition(got, governorv1alpha1.ConditionLicensed)
	assert.Equal(t, metav1.ConditionTrue, cond.Status)
	assert.Equal(t, "Valid", cond.Reason)
}

func TestReconcileNonLicenseRunFailureKeepsLicensed(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.LicenseRef = &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "license"}}
	r, c := newReconciler(t, p, licenseSecret("tok"))
	r.VerifyLicense = func(string) (*license.ValidationStatus, error) {
		return &license.ValidationStatus{Valid: true, DaysRemaining: 30, Claims: &license.Claims{Plan: "pro"}}, nil
	}
	reconcileOnce(t, r)
	addFinishedJob(t, c, "fleet-1", time.Now(), false,
		summaryJSON(t, jobsummary.Summary{Command: "run", Mode: "apply", Success: false, Error: "GET /groups: 401 Unauthorized"}))
	got := reconcileOnce(t, r)
	assert.Equal(t, "Valid", condition(got, governorv1alpha1.ConditionLicensed).Reason)
}

// addFinishedJob adds a finished Job owned by the policy's CronJob and its pod
// carrying a termination message.
func addFinishedJob(t *testing.T, c client.Client, name string, at time.Time, succeeded bool, message string) {
	t.Helper()
	ctx := context.Background()
	cj := &batchv1.CronJob{}
	require.NoError(t, c.Get(ctx, types.NamespacedName{Namespace: ns, Name: "fleet"}, cj))
	condType := batchv1.JobFailed
	if succeeded {
		condType = batchv1.JobComplete
	}
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns,
			Labels: map[string]string{LabelPolicy: "fleet"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "CronJob", Name: cj.Name, UID: cj.UID, Controller: new(true),
			}},
		},
	}
	require.NoError(t, c.Create(ctx, job))
	job.Status = batchv1.JobStatus{
		StartTime:  &metav1.Time{Time: at.Add(-time.Minute)},
		Conditions: []batchv1.JobCondition{{Type: condType, Status: corev1.ConditionTrue, LastTransitionTime: metav1.Time{Time: at}}},
	}
	if succeeded {
		job.Status.CompletionTime = &metav1.Time{Time: at}
	}
	require.NoError(t, c.Status().Update(ctx, job))

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name + "-abcde", Namespace: ns, Labels: map[string]string{batchv1.JobNameLabel: name}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name:  containerName,
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: message, FinishedAt: metav1.Time{Time: at}}},
		}}},
	}
	require.NoError(t, c.Create(ctx, pod))
}

func summaryJSON(t *testing.T, s jobsummary.Summary) string {
	data, err := json.Marshal(s)
	require.NoError(t, err)
	return string(data)
}

func TestReconcileCopiesLatestRunSummary(t *testing.T) {
	p := newPolicy(t, validPolicy)
	r, c := newReconciler(t, p)
	reconcileOnce(t, r)

	now := time.Now().UTC().Truncate(time.Second)
	addFinishedJob(t, c, "fleet-1", now.Add(-6*time.Hour), true,
		summaryJSON(t, jobsummary.Summary{Command: "run", Mode: "apply", Success: true, Projects: 3}))
	addFinishedJob(t, c, "fleet-2", now, false,
		summaryJSON(t, jobsummary.Summary{Command: "run", Mode: "apply", Success: false, Projects: 40, Scanned: 45, Changed: 7, Drift: 7, Failed: 2, Error: "governance execution completed with 2 error(s)"}))

	got := reconcileOnce(t, r)
	require.NotNil(t, got.Status.LastRun)
	assert.Equal(t, "fleet-2", got.Status.LastRun.JobName)
	assert.Equal(t, resultFailed, got.Status.LastRun.Result)
	assert.Equal(t, "apply", got.Status.LastRun.Mode)
	assert.Equal(t, 7, got.Status.LastRun.Changed)
	assert.Equal(t, 2, got.Status.LastRun.Failed)
	assert.Contains(t, got.Status.LastRun.Message, "2 error(s)")
	assert.Equal(t, 40, got.Status.ProjectsGoverned)
	assert.Equal(t, 7, got.Status.DriftCount)

	// 40 projects in an enforcing run is over the Community tier's 25.
	cond := condition(got, governorv1alpha1.ConditionLicensed)
	assert.Equal(t, metav1.ConditionFalse, cond.Status)
	assert.Equal(t, "ProjectLimitExceeded", cond.Reason)
}

func TestReconcileAuditWithViolationsIsSucceeded(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.Mode = governorv1alpha1.ModeAudit
	r, c := newReconciler(t, p)
	reconcileOnce(t, r)

	// The audit exits non-zero on critical findings, so the Job failed, but
	// the summary says the audit itself completed.
	addFinishedJob(t, c, "fleet-1", time.Now(), false,
		summaryJSON(t, jobsummary.Summary{Command: "audit", Mode: "audit", Success: true, Projects: 30, Violations: 4, Drift: 1}))
	got := reconcileOnce(t, r)
	assert.Equal(t, resultSucceeded, got.Status.LastRun.Result)
	assert.Equal(t, 4, got.Status.LastRun.Violations)
	assert.Equal(t, 1, got.Status.DriftCount)
	assert.Equal(t, metav1.ConditionTrue, condition(got, governorv1alpha1.ConditionLicensed).Status, "audits are not production runs")
}

func TestReconcileRunWithoutSummaryKeepsLogTail(t *testing.T) {
	p := newPolicy(t, validPolicy)
	r, c := newReconciler(t, p)
	reconcileOnce(t, r)

	addFinishedJob(t, c, "fleet-1", time.Now(), false, `{"level":"ERROR","msg":"exec format error"}`+"\nimage pull failed")
	got := reconcileOnce(t, r)
	assert.Equal(t, resultFailed, got.Status.LastRun.Result)
	assert.Contains(t, got.Status.LastRun.Message, "image pull failed")
}

func TestCronJobNameIsTruncated(t *testing.T) {
	p := &governorv1alpha1.GitLabFleetPolicy{ObjectMeta: metav1.ObjectMeta{Name: "a-very-long-policy-name-that-goes-on-and-on-and-on-for-ever"}}
	assert.Len(t, cronJobName(p), maxCronJobNameLen)
}

func TestJobToPolicy(t *testing.T) {
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "x", Labels: map[string]string{LabelPolicy: "fleet"}}}
	reqs := jobToPolicy(context.Background(), job)
	require.Len(t, reqs, 1)
	assert.Equal(t, types.NamespacedName{Namespace: ns, Name: "fleet"}, reqs[0].NamespacedName)
	assert.Empty(t, jobToPolicy(context.Background(), &batchv1.Job{}))
}

func TestReconcileRecordsFailureBetweenSuccessfulRuns(t *testing.T) {
	p := newPolicy(t, validPolicy)
	p.Spec.Mode = governorv1alpha1.ModeAudit
	r, c := newReconciler(t, p)
	reconcileOnce(t, r)

	now := time.Now().UTC().Truncate(time.Second)
	ok := summaryJSON(t, jobsummary.Summary{Command: "audit", Mode: "audit", Success: true, Projects: 5})
	addFinishedJob(t, c, "fleet-1", now.Add(-3*time.Hour), true, ok)
	got := reconcileOnce(t, r)
	assert.Equal(t, "fleet-1", got.Status.LastRun.JobName)
	assert.Nil(t, got.Status.LastFailure)
	assert.Zero(t, got.Status.FailedRuns)

	// Two runs finish before the next reconcile: a failure, then a success.
	addFinishedJob(t, c, "fleet-2", now.Add(-2*time.Hour), false,
		summaryJSON(t, jobsummary.Summary{Command: "audit", Mode: "audit", Success: false, Error: "GitLab API unreachable"}))
	addFinishedJob(t, c, "fleet-3", now.Add(-1*time.Hour), true, ok)
	got = reconcileOnce(t, r)
	assert.Equal(t, "fleet-3", got.Status.LastRun.JobName)
	assert.Equal(t, resultSucceeded, got.Status.LastRun.Result)
	require.NotNil(t, got.Status.LastFailure)
	assert.Equal(t, "fleet-2", got.Status.LastFailure.JobName)
	assert.Contains(t, got.Status.LastFailure.Message, "unreachable")
	assert.Equal(t, 1, got.Status.FailedRuns)

	// Reconciling again doesn't count the same failure twice.
	got = reconcileOnce(t, r)
	assert.Equal(t, 1, got.Status.FailedRuns)
}
