package operator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	governorv1alpha1 "github.com/divmora/gitlab-fleet-governor/api/v1alpha1"
)

// TestEnvtest runs the CRD and controller against a real API server. It is
// skipped unless KUBEBUILDER_ASSETS points at envtest binaries:
//
//	export KUBEBUILDER_ASSETS=$(setup-envtest use -p path 1.35.x)
func TestEnvtest(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "deploy", "crds")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = env.Stop() })

	scheme, err := NewScheme()
	require.NoError(t, err)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	require.NoError(t, err)
	require.NoError(t, (&Reconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, JobImage: "example/governor:test",
	}).SetupWithManager(mgr))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)
	require.NoError(t, c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}))

	// The API server applies defaults and rejects a policy with both sources.
	both := newPolicy(t, validPolicy)
	both.Name = "both"
	both.ResourceVersion, both.UID, both.Generation = "", "", 0
	both.Spec.Policy.ConfigMapRef = &governorv1alpha1.ConfigMapKeyRef{Name: "x"}
	err = c.Create(ctx, both)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exactly one of policy.inline or policy.configMapRef")

	p := newPolicy(t, validPolicy)
	p.ResourceVersion, p.UID, p.Generation = "", "", 0
	p.Spec.Mode = ""
	require.NoError(t, c.Create(ctx, p))
	assert.Equal(t, governorv1alpha1.ModeAudit, p.Spec.Mode, "mode defaults to audit")

	cj := &batchv1.CronJob{}
	require.Eventually(t, func() bool {
		return c.Get(ctx, types.NamespacedName{Namespace: ns, Name: "fleet"}, cj) == nil
	}, 20*time.Second, 200*time.Millisecond)
	assert.Equal(t, "audit", cj.Spec.JobTemplate.Spec.Template.Spec.Containers[0].Args[0])

	require.Eventually(t, func() bool {
		got := &governorv1alpha1.GitLabFleetPolicy{}
		if c.Get(ctx, types.NamespacedName{Namespace: ns, Name: "fleet"}, got) != nil {
			return false
		}
		ready := condition(got, governorv1alpha1.ConditionReady)
		return ready != nil && ready.Status == metav1.ConditionTrue && got.Status.ObservedGeneration == got.Generation
	}, 20*time.Second, 200*time.Millisecond)
}
