package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/divmora/gitlab-fleet-governor/internal/audit"
	auditreport "github.com/divmora/gitlab-fleet-governor/internal/audit/report"
	auditsmtp "github.com/divmora/gitlab-fleet-governor/internal/audit/smtp"
	"github.com/divmora/gitlab-fleet-governor/internal/config"
	"github.com/divmora/gitlab-fleet-governor/internal/gitlab"
	"github.com/divmora/gitlab-fleet-governor/internal/notify"
)

type auditFlags struct {
	Modules     string
	Format      string
	OutputFile  string
	Timeout     time.Duration
	Concurrency int

	// Service Account & Bot Classification flags
	ServiceAccounts string
	BotPatterns     string

	// SMTP flags
	SMTPHost       string
	SMTPPort       int
	SMTPUsername   string
	SMTPPassword   string
	SMTPFrom       string
	SMTPTo         string
	SMTPCc         string
	SMTPBcc        string
	SMTPSubject    string
	SMTPGreeting   string
	SMTPStartTLS   bool
	SMTPDirectTLS  bool
	SMTPSkipVerify bool
	SMTPSendAttach bool
	Notify         notify.Overrides
	SummaryFile    string

	// FailOnAuditError makes the command exit non-zero when a module
	// failed on any project or group, so the report is incomplete (#160).
	FailOnAuditError bool

	// Report layout and environment filters (#167). They add to
	// settings.audit in the policy.
	XLSXMergeProjectCells      bool
	ExcludeStoppedEnvironments bool
	ExcludeEnvironments        string

	// xlsxOpts is resolved from the flags and settings.audit.xlsx.
	xlsxOpts auditreport.XLSXOptions
}

func newAuditCmd() *cobra.Command {
	var flags auditFlags

	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Execute fleet-wide compliance & security audits with multi-sheet Excel and email distribution",
		Long: `Audit runs read-only, non-mutating compliance inspections across target groups
and projects. It evaluates user access expiration hygiene, protected branch
configurations, protected environment deployment constraints, and CI/CD pipeline
retention policies & unpruned stale pipeline accumulation, rendering
executive multi-sheet Excel (.xlsx) workbooks, JSON, CSV, Markdown, HTML,
SARIF 2.1.0 (for GitHub and GitLab code scanning) or terminal tables, with
automated SMTP email distribution.`,
		Example: `  # Audit fleet and display terminal report
  gitlab-fleet-governor audit -c config.yaml

  # Generate formatted Excel (.xlsx) report with 20 parallel workers
  gitlab-fleet-governor audit -c config.yaml -o audit-report.xlsx --concurrency=20

  # Audit specific modules with JSON export
  gitlab-fleet-governor audit -c config.yaml --modules=user_access,protected_branches,pipeline_retention --format=json -o audit.json

  # SARIF 2.1.0 for GitHub or GitLab code scanning (needs audit.export.sarif)
  gitlab-fleet-governor audit -c config.yaml -o audit.sarif

  # Audit fleet and automatically email multi-sheet Excel report via SMTP
  gitlab-fleet-governor audit -c config.yaml -o audit-report.xlsx \
    --smtp-host=smtp.mailgun.org --smtp-port=587 \
    --smtp-username=postmaster@example.com --smtp-password=secret \
    --smtp-from=security@example.com --smtp-to=compliance-team@example.com`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if flags.Timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, flags.Timeout)
				defer cancel()
			}

			return executeAudit(ctx, cmd, flags)
		},
	}

	cmd.Flags().StringVar(&flags.Modules, "modules", strings.Join(audit.AllModuleNames(), ","), "Comma-separated audit modules to execute: "+strings.Join(audit.AllModuleNames(), ", "))
	addNotifyFlags(cmd, &flags.Notify)
	cmd.Flags().StringVar(&flags.Format, "format", "", "Audit report presentation format (xlsx, json, csv, markdown, html, sarif, table); default from settings.audit.format or the output file extension")
	cmd.Flags().StringVarP(&flags.OutputFile, "output-file", "o", "", "Destination file path for the audit report (e.g. audit.xlsx, report.json)")
	cmd.Flags().IntVar(&flags.Concurrency, "concurrency", 10, "Number of concurrent worker goroutines for fleet audits")
	cmd.Flags().DurationVar(&flags.Timeout, "timeout", 0, "Global execution timeout duration (e.g. 15m, 1h; default: no timeout)")
	cmd.Flags().StringVar(&flags.ServiceAccounts, "service-accounts", os.Getenv("FLEET_SERVICE_ACCOUNTS"), "Comma-separated service account usernames, user IDs, or emails (emails match only with an admin token) (env: FLEET_SERVICE_ACCOUNTS)")
	cmd.Flags().StringVar(&flags.BotPatterns, "bot-patterns", os.Getenv("FLEET_BOT_PATTERNS"), "Comma-separated wildcard or substring patterns for bot/service accounts (env: FLEET_BOT_PATTERNS)")

	// SMTP Distribution Flags
	cmd.Flags().StringVar(&flags.SMTPHost, "smtp-host", os.Getenv("SMTP_HOST"), "SMTP relay host address (env: SMTP_HOST)")
	cmd.Flags().IntVar(&flags.SMTPPort, "smtp-port", envInt("SMTP_PORT", 587), "SMTP relay port, 587 or 465 for direct TLS (env: SMTP_PORT)")
	cmd.Flags().StringVar(&flags.SMTPUsername, "smtp-username", os.Getenv("SMTP_USERNAME"), "SMTP username (env: SMTP_USERNAME)")
	cmd.Flags().StringVar(&flags.SMTPPassword, "smtp-password", os.Getenv("SMTP_PASSWORD"), "SMTP password (env: SMTP_PASSWORD)")
	cmd.Flags().StringVar(&flags.SMTPFrom, "smtp-from", os.Getenv("SMTP_FROM"), "Email sender 'From' address (env: SMTP_FROM)")
	cmd.Flags().StringVar(&flags.SMTPTo, "smtp-to", os.Getenv("SMTP_TO"), "Comma-separated email recipients (env: SMTP_TO)")
	cmd.Flags().StringVar(&flags.SMTPCc, "smtp-cc", os.Getenv("SMTP_CC"), "Comma-separated CC email recipients (env: SMTP_CC)")
	cmd.Flags().StringVar(&flags.SMTPBcc, "smtp-bcc", os.Getenv("SMTP_BCC"), "Comma-separated BCC email recipients (env: SMTP_BCC)")
	cmd.Flags().StringVar(&flags.SMTPSubject, "smtp-subject", "GitLab Fleet Compliance & Security Audit Report", "Subject line for email dispatch")
	cmd.Flags().BoolVar(&flags.SMTPStartTLS, "smtp-starttls", true, "Enable STARTTLS on port 587 or 25")
	cmd.Flags().BoolVar(&flags.SMTPDirectTLS, "smtp-direct-tls", false, "Use direct SSL/TLS (implicit TLS on port 465)")
	cmd.Flags().BoolVar(&flags.SMTPSkipVerify, "smtp-skip-tls-verify", false, "Skip TLS certificate verification (insecure/dev only)")
	cmd.Flags().BoolVar(&flags.SMTPSendAttach, "smtp-send-attachment", true, "Attach Excel (.xlsx) report to the dispatched email")
	addSummaryFileFlag(cmd, &flags.SummaryFile)
	cmd.Flags().BoolVar(&flags.XLSXMergeProjectCells, "xlsx-merge-project-cells", false,
		"Merge the project cells across each project's rows in the xlsx report (breaks sorting and filtering; default: every row carries its project)")
	cmd.Flags().BoolVar(&flags.ExcludeStoppedEnvironments, "exclude-stopped-environments", false,
		"Leave stopped environments out of the protected_environments audit")
	cmd.Flags().StringVar(&flags.ExcludeEnvironments, "exclude-environments", "",
		"Comma-separated environment name patterns to leave out of the protected_environments audit ('*' matches any characters, e.g. 'review/*')")
	cmd.Flags().BoolVar(&flags.FailOnAuditError, "fail-on-audit-error", envBool("GOVERNOR_FAIL_ON_AUDIT_ERROR"),
		"Exit non-zero when a check failed on any project or group (timeout, 5xx, 403), so the report is incomplete (env: GOVERNOR_FAIL_ON_AUDIT_ERROR)")
	cmd.Flags().StringVar(&flags.SMTPGreeting, "smtp-greeting", os.Getenv("SMTP_GREETING"), "Greeting line prepended to the email body (env: SMTP_GREETING); defaults to 'Hello Team,' when empty")

	return cmd
}

func executeAudit(ctx context.Context, cmd *cobra.Command, flags auditFlags) (retErr error) {
	var (
		auditSummary *notify.Summary
		projects     int
		drift        int
	)
	defer func() {
		writeJobSummary(flags.SummaryFile, "audit", auditSummary, projects, drift, retErr)
	}()

	// 1. Load configuration
	cfg, sourceDesc, err := config.Load(ctx, globalFlags.ConfigPath, config.LoadOptions{
		LoaderOptions: []config.LoaderOption{config.WithStdin(cmd.InOrStdin())},
	})
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	applyLicenseFlags(cfg)
	if err := resolvePolicySecrets(ctx, cfg,
		config.ExtraSecret{Name: "--smtp-username", Value: &flags.SMTPUsername},
		config.ExtraSecret{Name: "--smtp-password", Value: &flags.SMTPPassword},
	); err != nil {
		return err
	}

	concurrency := flags.Concurrency
	if cmd.Flags().Changed("concurrency") {
		concurrency = flags.Concurrency
	} else if globalFlags.Concurrency > 0 {
		concurrency = globalFlags.Concurrency
	} else if cfg.Settings.Concurrency > 0 {
		concurrency = cfg.Settings.Concurrency
	}
	if concurrency <= 0 {
		concurrency = 10
	}

	applyAuditReportFlags(cfg, &flags)

	slog.Info("Configuration loaded for audit",
		"source", sourceDesc,
		"concurrency", concurrency,
	)

	// 2. Resolve the GitLab instances to audit (one for a settings.gitlab policy)
	runs, err := cfg.InstanceRuns()
	if err != nil {
		return err
	}

	// 3. Parse active audit modules
	var modules []string
	if flags.Modules != "" {
		for _, m := range strings.Split(flags.Modules, ",") {
			trimmed := strings.TrimSpace(m)
			if trimmed != "" {
				modules = append(modules, trimmed)
			}
		}
	}
	if len(modules) == 0 {
		modules = audit.AllModuleNames()
	}

	// 4. Resolve service accounts and bot patterns (from config, CLI flags, or env)
	var serviceAccounts []string
	serviceAccounts = append(serviceAccounts, cfg.Settings.ServiceAccounts...)
	if flags.ServiceAccounts != "" {
		for _, sa := range strings.Split(flags.ServiceAccounts, ",") {
			trimmed := strings.TrimSpace(sa)
			if trimmed != "" {
				serviceAccounts = append(serviceAccounts, trimmed)
			}
		}
	}

	var botPatterns []string
	botPatterns = append(botPatterns, cfg.Settings.BotPatterns...)
	if flags.BotPatterns != "" {
		for _, bp := range strings.Split(flags.BotPatterns, ",") {
			trimmed := strings.TrimSpace(bp)
			if trimmed != "" {
				botPatterns = append(botPatterns, trimmed)
			}
		}
	}

	licenseKey := globalFlags.LicenseKey
	if licenseKey == "" {
		licenseKey = cfg.Settings.License.Key
	}
	licenseFile := globalFlags.LicenseFile
	if licenseFile == "" {
		licenseFile = cfg.Settings.License.File
	}
	licenseCRL := globalFlags.LicenseCRL
	if licenseCRL == "" {
		licenseCRL = cfg.Settings.License.CRL
	}
	licenseCRLFile := globalFlags.LicenseCRLFile
	if licenseCRLFile == "" {
		licenseCRLFile = cfg.Settings.License.CRLFile
	}
	licenseCRLURL := globalFlags.LicenseCRLURL
	if licenseCRLURL == "" {
		licenseCRLURL = cfg.Settings.License.CRLURL
	}

	// audit only reads from GitLab, so a "dry-run" audit is a full audit:
	// it is always licensed as production use (#118). --dry-run and
	// settings.dry_run don't change what an audit may do.

	// 5. Determine Export Format and Destination
	outputFile := flags.OutputFile
	if outputFile == "" {
		outputFile = globalFlags.OutputFile
	}
	if outputFile == "" {
		outputFile = cfg.Settings.Audit.OutputFile
	}

	format := flags.Format
	if format == "" {
		format = cfg.Settings.Audit.Format
	}
	exportFormat := auditreport.FormatTable
	if format != "" {
		parsed, err := auditreport.ParseExportFormat(format)
		if err != nil {
			return err
		}
		exportFormat = parsed
	} else if outputFile != "" {
		exportFormat = auditreport.FormatForFile(outputFile)
	}

	if exportFormat == auditreport.FormatXLSX && outputFile == "" {
		outputFile = "gitlab-fleet-audit.xlsx"
	}

	var requiredAuditFeatures []string
	if exportFormat == auditreport.FormatXLSX {
		requiredAuditFeatures = append(requiredAuditFeatures, "audit.export.xlsx")
	}
	if exportFormat == auditreport.FormatSARIF {
		requiredAuditFeatures = append(requiredAuditFeatures, "audit.export.sarif")
	}
	if flags.SMTPHost != "" || flags.SMTPTo != "" || flags.SMTPCc != "" || flags.SMTPBcc != "" {
		requiredAuditFeatures = append(requiredAuditFeatures, "audit.smtp")
	}

	// 6-7. Audit each instance with its own client, then merge the reports.
	newAuditor := func(instCfg *config.PolicyConfig, priorProjects int) (*audit.Auditor, error) {
		client, err := gitlab.NewClientForRun(instCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize GitLab client: %w", err)
		}
		return audit.NewAuditor(client,
			audit.WithAuditorConcurrency(concurrency),
			audit.WithAuditorTargets(instCfg.Targets),
			audit.WithAuditorPolicy(instCfg),
			audit.WithAuditorModules(modules),
			audit.WithAuditorServiceAccounts(serviceAccounts, botPatterns),
			audit.WithAuditorLicense(licenseKey, licenseFile, false),
			audit.WithAuditorCRL(licenseCRL, licenseCRLFile),
			audit.WithAuditorCRLURL(licenseCRLURL),
			audit.WithAuditorRequiredFeatures(requiredAuditFeatures...),
			audit.WithAuditorInstance(instCfg.Run.Instance, instCfg.Run.InstanceCount, priorProjects),
		)
	}

	var reportData *audit.AuditReport
	var instanceErr error
	if !cfg.IsMultiInstance() {
		auditor, err := newAuditor(cfg, 0)
		if err != nil {
			return fmt.Errorf("failed to initialize auditor: %w", err)
		}
		reportData, err = auditor.Execute(ctx)
		if err != nil {
			return fmt.Errorf("audit execution failed: %w", err)
		}
	} else {
		// A partial failure still writes the report; the error is returned
		// once the report has been written and sent.
		reportData, instanceErr = auditInstances(ctx, runs, newAuditor)
		if reportData == nil {
			return instanceErr
		}
	}

	// 7. Write Report Output
	var xlsxBytes []byte
	if outputFile != "" {
		cleanOutput := filepath.Clean(outputFile)
		if strings.ContainsRune(cleanOutput, 0) {
			return errors.New("invalid output report file path: contains null byte")
		}
		f, err := os.OpenFile(cleanOutput, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return fmt.Errorf("failed to create output report file '%s': %w", cleanOutput, err)
		}
		defer func() { _ = f.Close() }()

		if exportFormat == auditreport.FormatXLSX {
			var buf bytes.Buffer
			mw := io.MultiWriter(f, &buf)
			if err := auditreport.ExportAuditReport(reportData, exportFormat, mw, flags.xlsxOpts); err != nil {
				return fmt.Errorf("failed to generate xlsx report: %w", err)
			}
			xlsxBytes = buf.Bytes()
		} else {
			if err := auditreport.ExportAuditReport(reportData, exportFormat, f); err != nil {
				return fmt.Errorf("failed to export report: %w", err)
			}
		}

		slog.Info("Audit report successfully written", "format", exportFormat, "path", outputFile)
		fmt.Fprintf(cmd.ErrOrStderr(), "Audit report successfully written to %s (format: %s)\n", outputFile, exportFormat)
	} else {
		// Output to stdout
		if err := auditreport.ExportAuditReport(reportData, exportFormat, cmd.OutOrStdout()); err != nil {
			return fmt.Errorf("failed to render report: %w", err)
		}
	}

	// Also print concise table summary to stderr if written to a non-table file
	if outputFile != "" && exportFormat != auditreport.FormatTable {
		_ = auditreport.ExportAuditReport(reportData, auditreport.FormatTable, cmd.ErrOrStderr())
	}

	// 8. SMTP Distribution (if configured). A failure is returned only after
	// the notifications are sent, so they can report it (#225).
	var emailErr error
	if flags.SMTPHost != "" || flags.SMTPTo != "" || flags.SMTPCc != "" || flags.SMTPBcc != "" {
		if err := dispatchAuditEmail(ctx, flags, reportData, xlsxBytes, outputFile); err != nil {
			slog.Error("Failed to dispatch audit report email", "error", err)
			emailErr = fmt.Errorf("smtp dispatch failed: %w", err)
		} else {
			slog.Info("Audit report email successfully dispatched", "to", flags.SMTPTo, "cc", flags.SMTPCc, "bcc", flags.SMTPBcc, "host", flags.SMTPHost)
			msgRecipients := flags.SMTPTo
			if flags.SMTPCc != "" {
				if msgRecipients != "" {
					msgRecipients += fmt.Sprintf(" (cc: %s)", flags.SMTPCc)
				} else {
					msgRecipients = fmt.Sprintf("(cc: %s)", flags.SMTPCc)
				}
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Audit report successfully emailed to %s via %s\n", msgRecipients, flags.SMTPHost)
		}
	}

	projects = reportData.Summary.TotalProjectsScanned
	drift = len(reportData.PolicyDriftFindings)
	auditSummary = notify.FromAudit(reportData, outputFile)
	auditSummary.Scope = notifyScope(cfg)
	notifyCtx := ctx
	if emailErr != nil {
		auditSummary.AddEmailFailure(emailErr)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// --timeout ran out on the email. Each notification has its own
			// short timeout, so it can still go out.
			notifyCtx = context.WithoutCancel(ctx)
		}
	}
	sendNotifications(notifyCtx, cfg, flags.Notify, auditSummary, notify.Gate{
		LicenseKey:  licenseKey,
		LicenseFile: licenseFile,
		CRL:         licenseCRL,
		CRLFile:     licenseCRLFile,
		CRLURL:      licenseCRLURL,
	})

	if err := errors.Join(instanceErr, emailErr); err != nil {
		return err
	}

	if reportData.IsIncomplete() {
		fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: audit is incomplete: %d check(s) failed on %d project(s) and %d group(s); their findings are missing from the report (see audit errors)\n",
			reportData.Summary.AuditErrorCount, reportData.Summary.IncompleteProjectsCount, reportData.Summary.IncompleteGroupsCount)
		if flags.FailOnAuditError {
			return auditIncompleteError{
				checks:   reportData.Summary.AuditErrorCount,
				projects: reportData.Summary.IncompleteProjectsCount,
				groups:   reportData.Summary.IncompleteGroupsCount,
			}
		}
	}

	if reportData.Summary.CriticalSeverityCount > 0 || reportData.Summary.HighSeverityCount > 0 {
		return auditViolationsError{count: reportData.Summary.CriticalSeverityCount + reportData.Summary.HighSeverityCount}
	}

	return nil
}

func dispatchAuditEmail(
	ctx context.Context,
	flags auditFlags,
	reportData *audit.AuditReport,
	xlsxBytes []byte,
	outputFile string,
) error {
	var toRecipients []string
	for _, r := range strings.Split(flags.SMTPTo, ",") {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" {
			toRecipients = append(toRecipients, trimmed)
		}
	}

	var ccRecipients []string
	for _, r := range strings.Split(flags.SMTPCc, ",") {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" {
			ccRecipients = append(ccRecipients, trimmed)
		}
	}

	var bccRecipients []string
	for _, r := range strings.Split(flags.SMTPBcc, ",") {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" {
			bccRecipients = append(bccRecipients, trimmed)
		}
	}

	if len(toRecipients) == 0 && len(ccRecipients) == 0 && len(bccRecipients) == 0 {
		return fmt.Errorf("no email recipients configured (--smtp-to, --smtp-cc, or --smtp-bcc)")
	}

	// If xlsxBytes not generated yet (e.g. format was json), generate in-memory for attachment
	if flags.SMTPSendAttach && len(xlsxBytes) == 0 {
		var buf bytes.Buffer
		if err := auditreport.GenerateXLSX(reportData, &buf, flags.xlsxOpts); err == nil {
			xlsxBytes = buf.Bytes()
		}
	}

	attachFilename := "gitlab-fleet-audit.xlsx"
	if outputFile != "" && strings.HasSuffix(strings.ToLower(outputFile), ".xlsx") {
		attachFilename = filepath.Base(outputFile)
	}

	emailMsg := auditsmtp.BuildAuditEmail(reportData, xlsxBytes, attachFilename, flags.SMTPGreeting)
	emailMsg.From = flags.SMTPFrom
	emailMsg.To = toRecipients
	emailMsg.Cc = ccRecipients
	emailMsg.Bcc = bccRecipients
	emailMsg.Subject = flags.SMTPSubject

	smtpCfg := auditsmtp.Config{
		Host:          flags.SMTPHost,
		Port:          flags.SMTPPort,
		Username:      flags.SMTPUsername,
		Password:      flags.SMTPPassword,
		From:          flags.SMTPFrom,
		To:            toRecipients,
		Cc:            ccRecipients,
		Bcc:           bccRecipients,
		Subject:       flags.SMTPSubject,
		StartTLS:      flags.SMTPStartTLS,
		DirectTLS:     flags.SMTPDirectTLS,
		SkipTLSVerify: flags.SMTPSkipVerify,
		SendAttach:    flags.SMTPSendAttach,
	}

	dispatcher := auditsmtp.NewDispatcher(smtpCfg)
	return dispatcher.Send(ctx, emailMsg)
}

// envBool reports whether the environment variable key is set to a true
// value ("1", "true", "yes"; case-insensitive).
// applyAuditReportFlags adds the report layout and environment filter flags
// to settings.audit, and resolves the xlsx options.
func applyAuditReportFlags(cfg *config.PolicyConfig, flags *auditFlags) {
	a := &cfg.Settings.Audit
	if flags.XLSXMergeProjectCells {
		a.XLSX.MergeProjectCells = true
	}
	if flags.ExcludeStoppedEnvironments {
		a.ProtectedEnvironments.ExcludeStopped = true
	}
	for _, p := range strings.Split(flags.ExcludeEnvironments, ",") {
		if p = strings.TrimSpace(p); p != "" {
			a.ProtectedEnvironments.ExcludePatterns = append(a.ProtectedEnvironments.ExcludePatterns, p)
		}
	}
	flags.xlsxOpts = auditreport.XLSXOptions{MergeProjectCells: a.XLSX.MergeProjectCells}
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

// envInt returns the integer value of the environment variable key, or def
// when it is unset, empty or not a valid integer.
func envInt(key string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil {
		return def
	}
	return v
}
