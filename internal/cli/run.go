package cli

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/spf13/cobra"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/engine"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/notify"
	"github.com/divmora/gitlab-fleet-governor/internal/report"
)

type runFlags struct {
	IncludeDiffs bool
	Timeout      time.Duration
	Notify       notify.Overrides
	SummaryFile  string
}

func newRunCmd() *cobra.Command {
	var flags runFlags

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Execute fleet governance policies across target groups and projects",
		Long: `Run discovers target groups and projects according to selector rules, evaluates
governance policies (push rules, protected branches, merge request approvals,
project settings, pipeline retention, CI/CD variables, runners, compliance,
webhooks, and members), plans or applies changes, and renders a summary report.`,
		Example: `  # Dry-run policy execution with table report (default)
  gitlab-fleet-governor run -c config.yaml

  # Live apply policy changes with 20 parallel workers
  gitlab-fleet-governor run -c config.yaml --dry-run=false --concurrency=20

  # Run policies from S3 and export Markdown report to a file
  gitlab-fleet-governor run -c s3://my-bucket/policies.yaml --report-format markdown -o report.md

  # Pipe config from stdin with JSON report output
  cat policy.json | gitlab-fleet-governor run -c - --report-format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if flags.Timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, flags.Timeout)
				defer cancel()
			}

			return executeRun(ctx, cmd, flags)
		},
	}

	cmd.Flags().BoolVar(&flags.IncludeDiffs, "include-diffs", true, "Include granular field-level diffs in summary report")
	addNotifyFlags(cmd, &flags.Notify)
	cmd.Flags().DurationVar(&flags.Timeout, "timeout", 0, "Global execution timeout duration (e.g. 15m, 1h; default: no timeout)")
	addSummaryFileFlag(cmd, &flags.SummaryFile)

	return cmd
}

func executeRun(ctx context.Context, cmd *cobra.Command, flags runFlags) (retErr error) {
	var (
		summary  *notify.Summary
		projects int
	)
	defer func() {
		changed := 0
		if summary != nil {
			changed = summary.Changed
		}
		writeJobSummary(flags.SummaryFile, "run", summary, projects, changed, retErr)
	}()

	// 1. Ingest, substitute env vars, unmarshal and validate configuration,
	// then apply CLI flag overrides.
	cfg, sourceDesc, err := loadRunConfig(ctx, cmd)
	if err != nil {
		return err
	}
	dryRun, concurrency := runMode(cfg)

	slog.Info("Configuration loaded successfully",
		"source", sourceDesc,
		"dry_run", dryRun,
		"concurrency", concurrency,
	)

	// 3-5. Discover and reconcile each GitLab instance (one for a
	// settings.gitlab policy) with its own client, rate limits and retries.
	slog.Info("Executing fleet governance reconciliation",
		"dry_run", dryRun,
		"concurrency", concurrency,
		"instances", max(len(cfg.Instances), 1),
	)

	result, execErr := executeFleet(ctx, cfg, dryRun, concurrency)

	// 6. Convert execution result to canonical report DTO
	reportData := report.FromExecutionResult(result)

	// 7. Render Report to target writer
	outWriter, cleanup, outErr := getOutputWriter(cmd, globalFlags.OutputFile)
	if outErr != nil {
		return outErr
	}
	defer cleanup()

	reportFmt, err := report.ParseFormat(globalFlags.ReportFormat)
	if err != nil {
		reportFmt = report.FormatTable
	}

	reporter, err := report.NewReporter(reportFmt, outWriter,
		report.WithColor(!globalFlags.NoColor),
		report.WithDiffs(flags.IncludeDiffs),
	)
	if err != nil {
		return fmt.Errorf("failed to initialize reporter: %w", err)
	}

	if renderErr := reporter.Render(reportData); renderErr != nil {
		slog.Error("Failed to render execution report", "error", renderErr)
	}

	if result != nil && result.Metrics != nil {
		projects = result.Metrics.TargetedProjects
	}
	summary = notify.FromExecution(result, execErr)
	summary.Scope = notifyScope(cfg)
	summary.ReportPath = globalFlags.OutputFile
	sendNotifications(ctx, cfg, flags.Notify, summary, notify.Gate{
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

// loadRunConfig loads the policy named by --config and applies the global
// flag overrides (dry-run, concurrency, report format, licence).
func loadRunConfig(ctx context.Context, cmd *cobra.Command) (*config.PolicyConfig, string, error) {
	cfg, sourceDesc, err := config.Load(ctx, globalFlags.ConfigPath, config.LoadOptions{
		LoaderOptions: []config.LoaderOption{config.WithStdin(cmd.InOrStdin())},
	})
	if err != nil {
		return nil, sourceDesc, fmt.Errorf("failed to load configuration: %w", err)
	}

	changed := func(name string) bool {
		return cmd.Flags().Changed(name) || cmd.InheritedFlags().Changed(name)
	}
	if changed("dry-run") {
		cfg.Settings.DryRun = &globalFlags.DryRun
	}
	if changed("concurrency") {
		cfg.Settings.Concurrency = globalFlags.Concurrency
	}
	if changed("report-format") {
		cfg.Settings.ReportFormat = globalFlags.ReportFormat
	}

	applyLicenseFlags(cfg)
	if err := resolvePolicySecrets(ctx, cfg); err != nil {
		return nil, sourceDesc, err
	}
	return cfg, sourceDesc, nil
}

// runMode returns the effective dry-run flag and concurrency of cfg.
func runMode(cfg *config.PolicyConfig) (dryRun bool, concurrency int) {
	dryRun = true
	if cfg.Settings.DryRun != nil {
		dryRun = *cfg.Settings.DryRun
	}
	concurrency = cfg.Settings.Concurrency
	if concurrency <= 0 {
		concurrency = 10
	}
	return dryRun, concurrency
}

// executeFleet discovers and reconciles each GitLab instance in cfg.
func executeFleet(ctx context.Context, cfg *config.PolicyConfig, dryRun bool, concurrency int) (*engine.ExecutionResult, error) {
	return engine.ExecuteInstances(ctx, cfg, func(ctx context.Context, instCfg *config.PolicyConfig) (*engine.ExecutionResult, error) {
		client, err := gitlab.NewClientForRun(instCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize GitLab client: %w", err)
		}
		eng, err := engine.NewGovernanceEngine(client, instCfg,
			engine.WithConcurrency(concurrency),
			engine.WithDryRun(dryRun),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize governance engine: %w", err)
		}
		return eng.Execute(ctx, instCfg)
	})
}

// applyLicenseFlags copies the global --license-* flags over the policy's
// settings.license.
func applyLicenseFlags(cfg *config.PolicyConfig) {
	if globalFlags.LicenseKey != "" {
		cfg.Settings.License.Key = globalFlags.LicenseKey
	}
	if globalFlags.LicenseFile != "" {
		cfg.Settings.License.File = globalFlags.LicenseFile
	}
	if globalFlags.LicenseCRL != "" {
		cfg.Settings.License.CRL = globalFlags.LicenseCRL
	}
	if globalFlags.LicenseCRLFile != "" {
		cfg.Settings.License.CRLFile = globalFlags.LicenseCRLFile
	}
	if globalFlags.LicenseCRLURL != "" {
		cfg.Settings.License.CRLURL = globalFlags.LicenseCRLURL
	}
}
