// Package operator implements the GitLabFleetPolicy controller. It is
// deliberately thin: it validates the policy, owns one ConfigMap and one
// CronJob per policy, and copies each finished run's JSON summary (the pod
// termination message) into the policy's status. The governor itself runs
// in the CronJob's pods exactly as it does from the CLI.
package operator

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	governorv1alpha1 "github.com/divmora/gitlab-fleet-governor/api/v1alpha1"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/jobsummary"
	"github.com/divmora/gitlab-fleet-governor/internal/license"
	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

const (
	// configMapRefIndex indexes policies by the ConfigMap they read.
	configMapRefIndex = ".spec.policy.configMapRef.name"

	// resyncInterval re-checks license expiry and referenced Secrets, which
	// are not watched.
	resyncInterval = time.Hour

	resultSucceeded = "Succeeded"
	resultFailed    = "Failed"
)

// LicenseVerifier verifies a license token. It is license.ParseAndVerify in
// production and a stub in tests.
type LicenseVerifier func(token string) (*license.ValidationStatus, error)

// Reconciler reconciles GitLabFleetPolicy objects.
type Reconciler struct {
	client.Client
	// APIReader reads Secrets and Pods directly from the API server, so the
	// operator never caches every Secret or Pod in the cluster.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	// JobImage is the default governor image for run pods.
	JobImage string
	// VerifyLicense defaults to license.ParseAndVerify.
	VerifyLicense LicenseVerifier
	// Now defaults to time.Now.
	Now func() time.Time
}

// +kubebuilder:rbac:groups=governor.divmora.com,resources=gitlabfleetpolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=governor.divmora.com,resources=gitlabfleetpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=governor.divmora.com,resources=gitlabfleetpolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=list
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// Reconcile brings one policy's ConfigMap, CronJob and status in line.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	policy := &governorv1alpha1.GitLabFleetPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	before := policy.Status.DeepCopy()
	status := &policy.Status
	gen := policy.Generation

	// 1. Results of finished runs (independent of the spec being valid).
	if err := r.collectLastRun(ctx, policy); err != nil {
		logger.Error(err, "reading last run")
	}

	// 2. Policy document.
	data, policyErr := r.resolvePolicy(ctx, policy)
	if policyErr == nil {
		policyErr = validatePolicy(ctx, data)
	}
	if policyErr != nil {
		setCondition(status, gen, governorv1alpha1.ConditionPolicyValid, metav1.ConditionFalse, "Invalid", policyErr.Error())
	} else {
		setCondition(status, gen, governorv1alpha1.ConditionPolicyValid, metav1.ConditionTrue, "Valid", "Policy passed validation")
	}

	// 3. License.
	r.checkLicense(ctx, policy)

	// 4. Owned objects, only from a valid policy, so a bad edit never
	// replaces the last good policy the CronJob runs.
	var syncErr error
	if policyErr == nil {
		syncErr = r.syncOwned(ctx, policy, data)
	}
	switch {
	case policyErr != nil:
		setCondition(status, gen, governorv1alpha1.ConditionReady, metav1.ConditionFalse, "PolicyInvalid", "Fix the policy; the CronJob keeps the last valid policy")
	case syncErr != nil:
		setCondition(status, gen, governorv1alpha1.ConditionReady, metav1.ConditionFalse, "SyncFailed", syncErr.Error())
	case policy.Spec.Suspend:
		setCondition(status, gen, governorv1alpha1.ConditionReady, metav1.ConditionTrue, "Suspended", "CronJob is in sync and suspended")
	default:
		setCondition(status, gen, governorv1alpha1.ConditionReady, metav1.ConditionTrue, "Scheduled", "CronJob is in sync")
	}
	status.ObservedGeneration = gen

	if !statusEqual(before, status) {
		if err := r.Status().Update(ctx, policy); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, fmt.Errorf("update status: %w", err)
		}
	}
	if syncErr != nil {
		return ctrl.Result{}, syncErr
	}
	return ctrl.Result{RequeueAfter: resyncInterval}, nil
}

// resolvePolicy returns the policy document as YAML.
func (r *Reconciler) resolvePolicy(ctx context.Context, p *governorv1alpha1.GitLabFleetPolicy) ([]byte, error) {
	src := p.Spec.Policy
	switch {
	case src.Inline != nil && src.ConfigMapRef != nil:
		return nil, errors.New("set only one of policy.inline and policy.configMapRef")
	case src.Inline != nil:
		if len(src.Inline.Raw) == 0 {
			return nil, errors.New("policy.inline is empty")
		}
		out, err := yaml.JSONToYAML(src.Inline.Raw)
		if err != nil {
			return nil, fmt.Errorf("policy.inline: %w", err)
		}
		return out, nil
	case src.ConfigMapRef != nil:
		key := src.ConfigMapRef.Key
		if key == "" {
			key = policyKey
		}
		cm := &corev1.ConfigMap{}
		if err := r.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: src.ConfigMapRef.Name}, cm); err != nil {
			return nil, fmt.Errorf("policy.configMapRef: %w", err)
		}
		if v, ok := cm.Data[key]; ok {
			return []byte(v), nil
		}
		if v, ok := cm.BinaryData[key]; ok {
			return v, nil
		}
		return nil, fmt.Errorf("policy.configMapRef: ConfigMap %q has no key %q", src.ConfigMapRef.Name, key)
	default:
		return nil, errors.New("set policy.inline or policy.configMapRef")
	}
}

// validatePolicy runs the governor's own loader and validator offline.
// Environment references (${VAR}) resolve to empty here, as the operator's
// environment must never leak into a policy; the run pod resolves them.
func validatePolicy(ctx context.Context, data []byte) error {
	noEnv := func(string) (string, bool) { return "", false }
	_, _, err := config.LoadInline(ctx, data, "policy", config.LoadOptions{
		LoaderOptions: []config.LoaderOption{config.WithEnvLookup(noEnv)},
	})
	return err
}

// checkLicense verifies spec.licenseRef and sets the Licensed condition.
func (r *Reconciler) checkLicense(ctx context.Context, p *governorv1alpha1.GitLabFleetPolicy) {
	status := &p.Status
	gen := p.Generation
	set := func(s metav1.ConditionStatus, reason, msg string) {
		setCondition(status, gen, governorv1alpha1.ConditionLicensed, s, reason, msg)
	}

	if vInfo := version.Get(); vInfo.IsApacheConvertedNow() {
		status.License = &governorv1alpha1.LicenseStatus{Plan: "apache-2.0"}
		set(metav1.ConditionTrue, "ApacheConverted", "This version is now Apache-2.0 licensed; no license needed")
		return
	}

	// Production limits apply only to runs that change GitLab.
	production := mode(p) == governorv1alpha1.ModeEnforce && !p.Spec.DryRun

	ref := p.Spec.LicenseRef
	if ref == nil {
		status.License = &governorv1alpha1.LicenseStatus{Plan: "community", MaxProjects: license.FreeTierMaxProjects}
		if production && status.ProjectsGoverned > license.FreeTierMaxProjects {
			set(metav1.ConditionFalse, "ProjectLimitExceeded", fmt.Sprintf(
				"Last run governed %d projects; the Community tier allows %d. Set spec.licenseRef.", status.ProjectsGoverned, license.FreeTierMaxProjects))
			return
		}
		set(metav1.ConditionTrue, "CommunityTier", fmt.Sprintf("No license referenced; Community tier (up to %d production projects)", license.FreeTierMaxProjects))
		return
	}

	token, err := r.readSecretKey(ctx, p.Namespace, ref, "DIVMORA_LICENSE_KEY")
	if err != nil {
		status.License = nil
		set(metav1.ConditionFalse, "SecretUnavailable", err.Error())
		return
	}
	verify := r.VerifyLicense
	if verify == nil {
		verify = func(t string) (*license.ValidationStatus, error) { return license.ParseAndVerify(t, nil) }
	}
	res, err := verify(token)
	if err != nil {
		status.License = nil
		set(metav1.ConditionFalse, "Invalid", err.Error())
		return
	}
	ls := &governorv1alpha1.LicenseStatus{Plan: license.GetClaimsPlan(res.Claims), DaysRemaining: res.DaysRemaining}
	if c := res.Claims; c != nil {
		ls.ID, ls.Customer = c.ID, c.Customer.Name
		if !c.ExpiresAt.IsZero() {
			ls.ExpiresAt = &metav1.Time{Time: c.ExpiresAt}
		}
		ls.MaxProjects = license.GetClaimsMaxProjects(c)
	}
	status.License = ls

	switch {
	case !res.Valid:
		set(metav1.ConditionFalse, "Invalid", res.Message)
	case production && ls.MaxProjects > 0 && status.ProjectsGoverned > ls.MaxProjects:
		set(metav1.ConditionFalse, "ProjectLimitExceeded", fmt.Sprintf(
			"Last run governed %d projects; the license allows %d", status.ProjectsGoverned, ls.MaxProjects))
	case lastRunLicenseError(status) != "":
		// The operator and the run pod verify the license separately, and a
		// node-locked license depends on where it is checked. Trust the run:
		// Licensed must not read True while runs reject the license.
		set(metav1.ConditionFalse, "RunRejected", fmt.Sprintf(
			"The license verifies in the operator, but the last run (Job %s) rejected it: %s",
			status.LastRun.JobName, lastRunLicenseError(status)))
	case res.InGracePeriod:
		set(metav1.ConditionTrue, "GracePeriod", res.Message)
	default:
		set(metav1.ConditionTrue, "Valid", fmt.Sprintf("%s license valid, %d days remaining", ls.Plan, res.DaysRemaining))
	}
}

// lastRunLicenseError returns the license error of the last run, starting at
// the license error prefix, or "" if the last run did not fail on the license.
func lastRunLicenseError(status *governorv1alpha1.GitLabFleetPolicyStatus) string {
	run := status.LastRun
	if run == nil || run.Result != resultFailed {
		return ""
	}
	for _, prefix := range []string{license.VerificationFailedErrorPrefix, license.RevokedErrorPrefix} {
		if i := strings.Index(run.Message, prefix); i >= 0 {
			msg := run.Message[i:]
			if j := strings.IndexByte(msg, '\n'); j >= 0 {
				msg = msg[:j]
			}
			return strings.TrimSpace(msg)
		}
	}
	return ""
}

func (r *Reconciler) readSecretKey(ctx context.Context, ns string, ref *corev1.SecretKeySelector, defaultKey string) (string, error) {
	key := ref.Key
	if key == "" {
		key = defaultKey
	}
	secret := &corev1.Secret{}
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, secret); err != nil {
		if apierrors.IsNotFound(err) && ref.Optional != nil && *ref.Optional {
			return "", fmt.Errorf("optional Secret %q not found", ref.Name)
		}
		return "", fmt.Errorf("read Secret %q: %w", ref.Name, err)
	}
	v, ok := secret.Data[key]
	if !ok || len(strings.TrimSpace(string(v))) == 0 {
		return "", fmt.Errorf("secret %q has no key %q", ref.Name, key)
	}
	return string(v), nil
}

// syncOwned creates or updates the policy ConfigMap and the CronJob.
func (r *Reconciler) syncOwned(ctx context.Context, p *governorv1alpha1.GitLabFleetPolicy, data []byte) error {
	labels := policyLabels(p)

	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: configMapName(p), Namespace: p.Namespace}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = mergeLabels(cm.Labels, labels)
		cm.Data = map[string]string{policyKey: string(data)}
		cm.BinaryData = nil
		return controllerutil.SetControllerReference(p, cm, r.Scheme)
	}); err != nil {
		return fmt.Errorf("sync ConfigMap: %w", err)
	}

	image := p.Spec.Job.Image
	if image == "" {
		image = r.JobImage
	}
	spec, err := buildCronJobSpec(p, image)
	if err != nil {
		return err
	}
	cj := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: cronJobName(p), Namespace: p.Namespace}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cj, func() error {
		cj.Labels = mergeLabels(cj.Labels, labels)
		cj.Spec = spec
		return controllerutil.SetControllerReference(p, cj, r.Scheme)
	}); err != nil {
		return fmt.Errorf("sync CronJob: %w", err)
	}
	p.Status.CronJobName = cj.Name
	return nil
}

// collectLastRun copies the newest finished Job's summary into the status.
// Every Job that finished since the last one recorded is counted, so a
// failed run between two successful ones still shows in lastFailure and
// failedRuns.
func (r *Reconciler) collectLastRun(ctx context.Context, p *governorv1alpha1.GitLabFleetPolicy) error {
	jobs := &batchv1.JobList{}
	if err := r.List(ctx, jobs, client.InNamespace(p.Namespace), client.MatchingLabels{LabelPolicy: p.Name}); err != nil {
		return fmt.Errorf("list Jobs: %w", err)
	}
	var finished []*batchv1.Job
	for i := range jobs.Items {
		j := &jobs.Items[i]
		if !finishedJob(j) || ownerCronJobName(j) != cronJobName(p) {
			continue
		}
		finished = append(finished, j)
	}
	if len(finished) == 0 {
		return nil
	}
	// Oldest first, so the newest run ends up in lastRun.
	sort.Slice(finished, func(a, b int) bool {
		ta, _ := jobFinished(finished[a])
		tb, _ := jobFinished(finished[b])
		return ta.Before(tb)
	})

	for _, job := range finished {
		if !newerThanLastRun(job, p.Status.LastRun) {
			continue
		}
		run, summary := r.runStatus(ctx, job)
		if summary != nil {
			p.Status.ProjectsGoverned = summary.Projects
			p.Status.DriftCount = summary.Drift
		}
		if run.Result == resultFailed {
			p.Status.FailedRuns++
			p.Status.LastFailure = run
		}
		p.Status.LastRun = run
	}
	return nil
}

// newerThanLastRun reports whether job finished after the run in last.
func newerThanLastRun(job *batchv1.Job, last *governorv1alpha1.RunStatus) bool {
	if last == nil {
		return true
	}
	if last.JobName == job.Name {
		return false
	}
	if last.CompletionTime == nil {
		return true
	}
	finishedAt, _ := jobFinished(job)
	return finishedAt.After(last.CompletionTime.Time)
}

// runStatus builds the status of one finished Job from its Job summary,
// or from its log or conditions when there is none.
func (r *Reconciler) runStatus(ctx context.Context, job *batchv1.Job) (*governorv1alpha1.RunStatus, *jobsummary.Summary) {
	finishedAt, succeeded := jobFinished(job)
	run := &governorv1alpha1.RunStatus{
		JobName:        job.Name,
		StartTime:      job.Status.StartTime,
		CompletionTime: &metav1.Time{Time: finishedAt},
		Result:         resultFailed,
	}
	if succeeded {
		run.Result = resultSucceeded
	}

	msg, err := r.terminationMessage(ctx, job)
	if err != nil {
		run.Message = err.Error()
	}
	if s, perr := jobsummary.Parse(msg); perr == nil {
		run.Mode = s.Mode
		run.Scanned, run.Changed, run.Failed, run.Violations = s.Scanned, s.Changed, s.Failed, s.Violations
		run.Message = s.Error
		if s.Success {
			run.Result = resultSucceeded
		} else {
			run.Result = resultFailed
		}
		return run, s
	}
	if msg != "" {
		// FallbackToLogsOnError: keep the tail of the log.
		run.Message = tail(msg, 1024)
	} else if run.Message == "" && !succeeded {
		run.Message = jobFailureMessage(job)
	}
	return run, nil
}

// ownerCronJobName returns the name of the Job's controlling CronJob, or "".
func ownerCronJobName(j *batchv1.Job) string {
	if ref := metav1.GetControllerOf(j); ref != nil && ref.Kind == "CronJob" {
		return ref.Name
	}
	return ""
}

func finishedJob(j *batchv1.Job) bool {
	for _, c := range j.Status.Conditions {
		if c.Status == corev1.ConditionTrue && (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) {
			return true
		}
	}
	return false
}

// jobFinished reports when a Job finished and whether it succeeded.
func jobFinished(j *batchv1.Job) (time.Time, bool) {
	for _, c := range j.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case batchv1.JobComplete:
			if j.Status.CompletionTime != nil {
				return j.Status.CompletionTime.Time, true
			}
			return c.LastTransitionTime.Time, true
		case batchv1.JobFailed:
			return c.LastTransitionTime.Time, false
		}
	}
	return time.Time{}, false
}

func jobFailureMessage(j *batchv1.Job) string {
	for _, c := range j.Status.Conditions {
		if c.Type == batchv1.JobFailed && c.Status == corev1.ConditionTrue {
			return strings.TrimSpace(c.Reason + ": " + c.Message)
		}
	}
	return ""
}

// terminationMessage reads the governor container's termination message
// from the Job's newest terminated pod.
func (r *Reconciler) terminationMessage(ctx context.Context, j *batchv1.Job) (string, error) {
	pods := &corev1.PodList{}
	if err := r.APIReader.List(ctx, pods, client.InNamespace(j.Namespace), client.MatchingLabels{batchv1.JobNameLabel: j.Name}); err != nil {
		return "", fmt.Errorf("list pods of Job %s: %w", j.Name, err)
	}
	var (
		best   string
		bestAt time.Time
	)
	for _, pod := range pods.Items {
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.Name != containerName || cs.State.Terminated == nil {
				continue
			}
			if at := cs.State.Terminated.FinishedAt.Time; best == "" || at.After(bestAt) {
				best, bestAt = cs.State.Terminated.Message, at
			}
		}
	}
	return best, nil
}

// SetupWithManager registers the controller and its watches.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &governorv1alpha1.GitLabFleetPolicy{}, configMapRefIndex,
		func(o client.Object) []string {
			p, ok := o.(*governorv1alpha1.GitLabFleetPolicy)
			if !ok || p.Spec.Policy.ConfigMapRef == nil {
				return nil
			}
			return []string{p.Spec.Policy.ConfigMapRef.Name}
		}); err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&governorv1alpha1.GitLabFleetPolicy{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&batchv1.CronJob{}).
		Watches(&batchv1.Job{}, handler.EnqueueRequestsFromMapFunc(jobToPolicy)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.configMapToPolicies)).
		Named("gitlabfleetpolicy").
		Complete(r)
}

func jobToPolicy(_ context.Context, o client.Object) []reconcile.Request {
	name := o.GetLabels()[LabelPolicy]
	if name == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: o.GetNamespace(), Name: name}}}
}

func (r *Reconciler) configMapToPolicies(ctx context.Context, o client.Object) []reconcile.Request {
	list := &governorv1alpha1.GitLabFleetPolicyList{}
	if err := r.List(ctx, list, client.InNamespace(o.GetNamespace()), client.MatchingFields{configMapRefIndex: o.GetName()}); err != nil {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for _, p := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}})
	}
	return reqs
}

func setCondition(s *governorv1alpha1.GitLabFleetPolicyStatus, gen int64, typ string, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&s.Conditions, metav1.Condition{
		Type: typ, Status: status, Reason: reason, Message: head(msg, 1024), ObservedGeneration: gen,
	})
}

func statusEqual(a, b *governorv1alpha1.GitLabFleetPolicyStatus) bool {
	ja, _ := yaml.Marshal(a)
	jb, _ := yaml.Marshal(b)
	return string(ja) == string(jb)
}

func mergeLabels(existing, want map[string]string) map[string]string {
	if existing == nil {
		existing = map[string]string{}
	}
	for k, v := range want {
		existing[k] = v
	}
	return existing
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}

func head(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
