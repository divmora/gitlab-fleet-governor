// Command gitlab-fleet-governor-operator runs the Kubernetes operator for
// GitLabFleetPolicy resources (governor.divmora.com/v1alpha1).
//
// It is a separate binary so the CLI and the Lambda bootstrap do not carry
// the Kubernetes client libraries. Both ship in the same container image.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/divmora/gitlab-fleet-governor/internal/logging"
	"github.com/divmora/gitlab-fleet-governor/internal/operator"
	"github.com/divmora/gitlab-fleet-governor/pkg/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("gitlab-fleet-governor-operator", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Usage: gitlab-fleet-governor-operator [flags]

Watches GitLabFleetPolicy resources (governor.divmora.com/v1alpha1). For each
policy it validates the policy document, keeps a ConfigMap and a CronJob in
sync, and copies the result of each finished run (projects in scope, drift,
failures, license) into the resource's status.

Install it with the Helm chart (operator.enabled=true), which also installs
the CRD and RBAC.

Flags:
`)
		fs.PrintDefaults()
	}

	opts := operator.Options{}
	var namespaces, logLevel, logFormat string
	var showVersion bool
	fs.StringVar(&opts.MetricsAddr, "metrics-bind-address", ":8080", "Address for the Prometheus metrics endpoint (0 disables it)")
	fs.StringVar(&opts.ProbeAddr, "health-probe-bind-address", ":8081", "Address for the /healthz and /readyz probes")
	fs.BoolVar(&opts.LeaderElection, "leader-elect", false, "Enable leader election so only one replica reconciles")
	fs.StringVar(&opts.LeaderElectionNS, "leader-election-namespace", "", "Namespace for the leader election lease (default: the pod's namespace)")
	fs.StringVar(&namespaces, "watch-namespaces", os.Getenv("WATCH_NAMESPACES"), "Comma-separated namespaces to watch; empty watches all (env: WATCH_NAMESPACES)")
	fs.StringVar(&opts.JobImage, "job-image", os.Getenv("GOVERNOR_JOB_IMAGE"), "Default governor image for run pods (env: GOVERNOR_JOB_IMAGE; default: this release's image)")
	fs.StringVar(&logLevel, "log-level", "info", "Logging verbosity level (debug, info, warn, error)")
	fs.StringVar(&logFormat, "log-format", "json", "Logging output format (text, json)")
	fs.BoolVar(&showVersion, "version", false, "Print the version and exit")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if showVersion {
		fmt.Println(version.Get().String())
		return nil
	}

	if _, err := logging.ParseLevel(logLevel); err != nil {
		return err
	}
	if _, err := logging.ParseFormat(logFormat); err != nil {
		return err
	}
	logging.InitLogger(logging.Config{Level: logLevel, Format: logFormat, Output: os.Stderr, NoColor: true})

	for _, ns := range strings.Split(namespaces, ",") {
		if ns = strings.TrimSpace(ns); ns != "" {
			opts.Namespaces = append(opts.Namespaces, ns)
		}
	}
	if opts.JobImage == "" {
		opts.JobImage = defaultJobImage()
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return operator.Run(ctx, opts)
}

// defaultJobImage is the published image matching this binary's version.
func defaultJobImage() string {
	v := strings.TrimPrefix(version.Get().Version, "v")
	if v == "" || v == "dev" || strings.Contains(v, "-") {
		return "ghcr.io/divmora/gitlab-fleet-governor:latest"
	}
	return "ghcr.io/divmora/gitlab-fleet-governor:" + v
}
