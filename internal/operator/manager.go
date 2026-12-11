package operator

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/go-logr/logr"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	governorv1alpha1 "github.com/divmora/gitlab-fleet-governor/api/v1alpha1"
)

// Options configure the operator process.
type Options struct {
	MetricsAddr      string
	ProbeAddr        string
	LeaderElection   bool
	LeaderElectionNS string
	// Namespaces limits the watch; empty watches the whole cluster.
	Namespaces []string
	// JobImage is the default governor image for run pods.
	JobImage string
}

// NewScheme returns a scheme with the core, batch and governor types.
func NewScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, err
	}
	if err := governorv1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}

// Run starts the manager and blocks until ctx is done.
func Run(ctx context.Context, opts Options) error {
	log.SetLogger(logr.FromSlogHandler(slog.Default().Handler()))

	scheme, err := NewScheme()
	if err != nil {
		return err
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}

	// Cache only the Jobs this operator creates.
	managed, err := labels.NewRequirement(LabelPolicy, selection.Exists, nil)
	if err != nil {
		return err
	}
	cacheOpts := cache.Options{
		ByObject: map[client.Object]cache.ByObject{
			&batchv1.Job{}: {Label: labels.NewSelector().Add(*managed)},
		},
	}
	if len(opts.Namespaces) > 0 {
		cacheOpts.DefaultNamespaces = map[string]cache.Config{}
		for _, ns := range opts.Namespaces {
			cacheOpts.DefaultNamespaces[ns] = cache.Config{}
		}
	}

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                  scheme,
		Cache:                   cacheOpts,
		Metrics:                 metricsserver.Options{BindAddress: opts.MetricsAddr},
		HealthProbeBindAddress:  opts.ProbeAddr,
		LeaderElection:          opts.LeaderElection,
		LeaderElectionID:        "gitlab-fleet-governor-operator.governor.divmora.com",
		LeaderElectionNamespace: opts.LeaderElectionNS,
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	if err := (&Reconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Scheme:    mgr.GetScheme(),
		JobImage:  opts.JobImage,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up controller: %w", err)
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}

	slog.Info("Starting GitLabFleetPolicy operator", "namespaces", opts.Namespaces, "job_image", opts.JobImage)
	return mgr.Start(ctx)
}
