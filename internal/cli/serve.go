package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/notify"
	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
	"github.com/divmora/gitlab-fleet-governor/internal/webhook"
)

type serveFlags struct {
	Listen            string
	SecretFile        string
	Events            []string
	Debounce          time.Duration
	MaxDelay          time.Duration
	MaxScope          int
	RunTimeout        time.Duration
	RequestsPerSecond float64
	Burst             int
	TLSCertFile       string
	TLSKeyFile        string
	ShutdownTimeout   time.Duration
	Notify            notify.Overrides
}

func newServeCmd() *cobra.Command {
	var flags serveFlags

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Receive GitLab system hooks and webhooks and reconcile affected projects in real time (Enterprise)",
		Long: `Serve starts an HTTP server that receives GitLab system hooks and group or
project webhooks on POST ` + webhook.HookPath + `. Each event (a project created,
transferred or renamed, a member added to a project or group, a group created,
a branch created...) triggers a run of the loaded policy that reconciles only
the affected project or group. Dry-run is honoured, and notifications are sent
as for a normal run.

GitLab must send the shared secret (` + webhook.EnvSecret + ` or --webhook-secret-file)
as the hook's secret token. Events arriving close together are batched into one
run per GitLab instance. The policy is reloaded before every run.

Also serves GET /healthz, /readyz and /metrics (Prometheus).

Requires an Enterprise licence (feature runtime.webhook_receiver).`,
		Example: `  # Listen on :8080 and apply changes for events (secret from the environment)
  export ` + webhook.EnvSecret + `=$(openssl rand -hex 32)
  gitlab-fleet-governor serve -c policy.yaml --dry-run=false

  # Only react to new and transferred projects
  gitlab-fleet-governor serve -c s3://bucket/policy.yaml --events project_create,project_transfer`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeServe(cmd.Context(), cmd, flags)
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.Listen, "listen", ":8080", "Address to listen on")
	f.StringVar(&flags.SecretFile, "webhook-secret-file", "", "File holding the hook secret token (default: "+webhook.EnvSecret+" env var)")
	f.StringSliceVar(&flags.Events, "events", nil, "GitLab events to act on (default: all supported: "+strings.Join(webhook.SupportedEvents(), ", ")+")")
	f.DurationVar(&flags.Debounce, "debounce", 5*time.Second, "Wait this long after the latest event before starting a run, to batch bursts")
	f.DurationVar(&flags.MaxDelay, "max-delay", time.Minute, "Start a run at most this long after the first queued event, even if events keep arriving")
	f.IntVar(&flags.MaxScope, "max-scope", 500, "Reconcile the whole fleet instead when a batch names more distinct projects and groups than this")
	f.DurationVar(&flags.RunTimeout, "run-timeout", 30*time.Minute, "Timeout for each event-driven run")
	f.Float64Var(&flags.RequestsPerSecond, "requests-per-second", 50, "Rate limit for authenticated hook deliveries (0 disables); excess requests get 429")
	f.IntVar(&flags.Burst, "burst", 100, "Burst size for --requests-per-second")
	f.StringVar(&flags.TLSCertFile, "tls-cert-file", "", "Serve HTTPS with this certificate (default: plain HTTP behind an ingress or load balancer)")
	f.StringVar(&flags.TLSKeyFile, "tls-key-file", "", "Private key for --tls-cert-file")
	f.DurationVar(&flags.ShutdownTimeout, "shutdown-timeout", 30*time.Second, "How long to wait for open requests on shutdown")
	addNotifyFlags(cmd, &flags.Notify)
	return cmd
}

func executeServe(ctx context.Context, cmd *cobra.Command, flags serveFlags) error {
	if strings.TrimSpace(globalFlags.ConfigPath) == "-" {
		return errors.New("serve reloads the policy before every run and cannot read it from stdin; pass a file or s3:// URI")
	}
	if (flags.TLSCertFile == "") != (flags.TLSKeyFile == "") {
		return errors.New("--tls-cert-file and --tls-key-file must be set together")
	}
	events, err := webhook.ParseEventFilter(flags.Events)
	if err != nil {
		return err
	}
	secret, err := resolveWebhookSecret(flags.SecretFile)
	if err != nil {
		return err
	}

	// Load the policy and check the licence before listening, so a
	// misconfigured receiver fails at start rather than on the first event.
	cfg, sourceDesc, err := loadRunConfig(ctx, cmd)
	if err != nil {
		return err
	}
	if err := webhook.CheckLicense(cfg); err != nil {
		return fmt.Errorf("webhook receiver not licensed: %w", err)
	}
	if err := resolvePolicySecrets(ctx, cfg, config.ExtraSecret{Name: webhook.EnvSecret, Value: &secret}); err != nil {
		return err
	}
	dryRun, _ := runMode(cfg)
	var current atomic.Pointer[config.PolicyConfig]
	current.Store(cfg)

	run := func(ctx context.Context, instance string, scope *config.TargetScope) error {
		cfg, _, err := loadRunConfig(ctx, cmd)
		if err != nil {
			return err
		}
		current.Store(cfg)
		if err := webhook.CheckLicense(cfg); err != nil {
			return fmt.Errorf("webhook receiver not licensed: %w", err)
		}
		if err := webhook.ApplyScope(cfg, instance, scope); err != nil {
			return err
		}
		return runScoped(ctx, cfg, scope, flags.Notify)
	}

	metrics := webhook.NewMetrics()
	runCtx, stopRuns := context.WithCancel(ctx)
	defer stopRuns()
	dispatcher := webhook.NewDispatcher(runCtx, run, webhook.DispatcherOptions{
		Debounce:   flags.Debounce,
		MaxDelay:   flags.MaxDelay,
		MaxScope:   flags.MaxScope,
		RunTimeout: flags.RunTimeout,
	}, metrics)

	handler := webhook.NewHandler(webhook.ServerOptions{
		Secret:            secret,
		Events:            events,
		RequestsPerSecond: flags.RequestsPerSecond,
		Burst:             flags.Burst,
		Policy:            current.Load,
		Dispatcher:        dispatcher,
		Metrics:           metrics,
	})

	srv := &http.Server{
		Addr:              flags.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("Webhook receiver listening",
			"address", flags.Listen,
			"path", webhook.HookPath,
			"policy", sourceDesc,
			"dry_run", dryRun,
			"tls", flags.TLSCertFile != "",
		)
		var err error
		if flags.TLSCertFile != "" {
			err = srv.ListenAndServeTLS(flags.TLSCertFile, flags.TLSKeyFile)
		} else {
			err = srv.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		stopRuns()
		dispatcher.Wait()
		return err
	case <-ctx.Done():
	}

	slog.Info("Shutting down webhook receiver")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), flags.ShutdownTimeout)
	defer cancel()
	shutdownErr := srv.Shutdown(shutdownCtx)
	stopRuns()
	dispatcher.Wait()
	if err, ok := <-errCh; ok && err != nil {
		return err
	}
	return shutdownErr
}

// runScoped runs the governance engine for an event batch, logs the outcome
// and sends notifications as `run` does.
func runScoped(ctx context.Context, cfg *config.PolicyConfig, scope *config.TargetScope, o notify.Overrides) error {
	dryRun, concurrency := runMode(cfg)
	result, execErr := executeFleet(ctx, cfg, dryRun, concurrency)

	summary := notify.FromExecution(result, execErr)
	summary.Scope = "webhook"
	if scope != nil && scope.Reason != "" {
		summary.Scope = "webhook: " + scope.Reason
	}
	if result != nil && result.Metrics != nil {
		attrs := []any{
			"dry_run", result.DryRun,
			"projects", result.Metrics.TargetedProjects,
			"groups", result.Metrics.TargetedGroups,
			"changed", result.Metrics.TotalChanged,
			"failed", result.Metrics.TotalFailed,
		}
		for _, ch := range result.ProjectChanges {
			slog.Info("Project reconciled", "instance", ch.Instance, "project", ch.ProjectPath, "operations", strings.Join(ch.Operations, ","), "dry_run", result.DryRun)
		}
		slog.Info("Event-driven run summary", attrs...)
	}
	sendNotifications(ctx, cfg, o, summary, notify.Gate{
		LicenseKey:  cfg.Settings.License.Key,
		LicenseFile: cfg.Settings.License.File,
		CRL:         cfg.Settings.License.CRL,
		CRLFile:     cfg.Settings.License.CRLFile,
		CRLURL:      cfg.Settings.License.CRLURL,
	})

	if execErr != nil {
		return fmt.Errorf("governance execution failed: %w", execErr)
	}
	if result != nil && result.HasErrors() {
		return fmt.Errorf("governance execution completed with %d error(s)", len(result.Errors)+result.Metrics.TotalFailed)
	}
	return nil
}

// resolveWebhookSecret reads the hook secret from --webhook-secret-file or
// the environment. It is required: an open endpoint would let anyone start
// runs.
func resolveWebhookSecret(file string) (string, error) {
	var secret string
	if file != "" {
		b, err := os.ReadFile(file) // #nosec G304 -- operator-supplied path
		if err != nil {
			return "", fmt.Errorf("failed to read --webhook-secret-file: %w", err)
		}
		secret = strings.TrimSpace(string(b))
	} else {
		secret = strings.TrimSpace(os.Getenv(webhook.EnvSecret))
	}
	if secret == "" {
		return "", fmt.Errorf("a hook secret is required: set %s or --webhook-secret-file, and use the same value as the GitLab hook's secret token", webhook.EnvSecret)
	}
	if len(secret) < 16 && !secrets.IsReference(secret) {
		slog.Warn("Webhook secret is shorter than 16 characters; use a long random value (e.g. openssl rand -hex 32)")
	}
	return secret, nil
}
