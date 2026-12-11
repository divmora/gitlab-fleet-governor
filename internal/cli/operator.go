package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/divmora/gitlab-fleet-governor/internal/operator"
	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

func newOperatorCmd() *cobra.Command {
	opts := operator.Options{}
	var namespaces string

	cmd := &cobra.Command{
		Use:   "operator",
		Short: "Run the Kubernetes operator for GitLabFleetPolicy resources",
		Long: `Operator watches GitLabFleetPolicy resources (governor.divmora.com/v1alpha1).
For each policy it validates the policy document, keeps a ConfigMap and a
CronJob in sync, and copies the result of each finished run (projects in
scope, drift, failures, license) into the resource's status.

Install it with the Helm chart (operator.enabled=true), which also installs
the CRD and RBAC.`,
		Example: `  # Watch the whole cluster (in-cluster or current kubeconfig context)
  gitlab-fleet-governor operator --leader-elect

  # Watch two namespaces only
  gitlab-fleet-governor operator --watch-namespaces=governance,platform`,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, ns := range strings.Split(namespaces, ",") {
				if ns = strings.TrimSpace(ns); ns != "" {
					opts.Namespaces = append(opts.Namespaces, ns)
				}
			}
			if opts.JobImage == "" {
				opts.JobImage = defaultJobImage()
			}
			if err := operator.Run(cmd.Context(), opts); err != nil {
				return fmt.Errorf("operator: %w", err)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&opts.MetricsAddr, "metrics-bind-address", ":8080", "Address for the Prometheus metrics endpoint (0 disables it)")
	f.StringVar(&opts.ProbeAddr, "health-probe-bind-address", ":8081", "Address for the /healthz and /readyz probes")
	f.BoolVar(&opts.LeaderElection, "leader-elect", false, "Enable leader election so only one replica reconciles")
	f.StringVar(&opts.LeaderElectionNS, "leader-election-namespace", "", "Namespace for the leader election lease (default: the pod's namespace)")
	f.StringVar(&namespaces, "watch-namespaces", os.Getenv("WATCH_NAMESPACES"), "Comma-separated namespaces to watch; empty watches all (env: WATCH_NAMESPACES)")
	f.StringVar(&opts.JobImage, "job-image", os.Getenv("GOVERNOR_JOB_IMAGE"), "Default governor image for run pods (env: GOVERNOR_JOB_IMAGE; default: this release's image)")

	return cmd
}

// defaultJobImage is the published image matching this binary's version.
func defaultJobImage() string {
	v := strings.TrimPrefix(version.Get().Version, "v")
	if v == "" || v == "dev" {
		return "ghcr.io/divmora/gitlab-fleet-governor:latest"
	}
	return "ghcr.io/divmora/gitlab-fleet-governor:" + v
}
