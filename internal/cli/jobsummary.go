package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/divmora/gitlab-fleet-governor/internal/jobsummary"
	"github.com/divmora/gitlab-fleet-governor/internal/notify"
)

// auditViolationsError is returned when an audit finished but found
// critical or high findings. The exit code stays non-zero for CI, while the
// job summary still records the audit as completed.
type auditViolationsError struct{ count int }

func (e auditViolationsError) Error() string {
	return fmt.Sprintf("audit completed with %d critical/high security violations (see report)", e.count)
}

// auditIncompleteError is returned with --fail-on-audit-error when some
// checks failed, so the report is missing their findings (#160).
type auditIncompleteError struct{ checks, projects, groups int }

func (e auditIncompleteError) Error() string {
	return fmt.Sprintf("audit incomplete: %d check(s) failed on %d project(s) and %d group(s) (see audit errors in the report)", e.checks, e.projects, e.groups)
}

func addSummaryFileFlag(cmd *cobra.Command, target *string) {
	cmd.Flags().StringVar(target, "summary-file", os.Getenv("GOVERNOR_SUMMARY_FILE"),
		"Write a compact JSON result summary to this path, e.g. /dev/termination-log for the Kubernetes operator (env: GOVERNOR_SUMMARY_FILE)")
}

// writeJobSummary records the outcome for the operator. Failures are logged,
// never returned, so they cannot change the command's exit status.
func writeJobSummary(path, command string, n *notify.Summary, projects, drift int, cmdErr error) {
	if path == "" {
		return
	}
	var violations auditViolationsError
	summaryErr := cmdErr
	if errors.As(cmdErr, &violations) {
		summaryErr = nil
	}
	s := jobsummary.FromNotify(n, projects, drift, summaryErr)
	if s.Command == "" {
		s.Command = command
	}
	if s.Mode == "" && command == "audit" {
		s.Mode = "audit"
	}
	if err := jobsummary.Write(path, s); err != nil {
		slog.Warn("Failed to write job summary", "path", path, "error", err)
	}
}
