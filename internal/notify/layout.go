package notify

import (
	"fmt"
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// Every chat channel (Slack, Teams, Google Chat) renders the same layout
// in the same order, so a summary reads the same wherever it is posted:
//
//	🟠 <headline>
//	Severity: WARNING            (or Result: CHANGES APPLIED / NO ISSUES)
//	Critical 0 · Warning 1 · Scanned 8 · [Changed n | Violations n ·] Mode plan
//	Findings
//	WARNING source · target: message      (up to MaxItems, issues first, then CHANGED)
//	…and N more
//	Command run | Mode plan | Instances: … | Report: … | Version x.y.z | 2026-12-11 05:30 UTC
//
// Only the markup differs per channel.

// maxMessageRunes caps each finding's message in every channel.
const maxMessageRunes = 200

type fact struct {
	Title string
	Value string
}

// title is the headline prefixed with the severity icon.
func title(s *Summary) string {
	return severityIcon(s.Severity) + " " + s.Headline()
}

// subtitle names the overall severity, or the outcome when there are no
// issues.
func subtitle(s *Summary) string {
	switch s.Severity {
	case config.NotifyChanged:
		return "Result: CHANGES APPLIED"
	case config.NotifyInfo, "":
		return "Result: NO ISSUES"
	default:
		return "Severity: " + strings.ToUpper(s.Severity)
	}
}

// stats are the counts shown under the title.
func stats(s *Summary) []fact {
	out := []fact{
		{"Critical", fmt.Sprint(s.Counts[config.NotifyCritical])},
		{"Warning", fmt.Sprint(s.Counts[config.NotifyWarning])},
		{"Scanned", fmt.Sprint(s.Scanned)},
	}
	switch {
	case s.Command == "audit":
		out = append(out, fact{"Violations", fmt.Sprint(s.Violations)})
	case s.Mode == "apply":
		out = append(out, fact{"Changed", fmt.Sprint(s.Changed)})
	}
	return append(out, fact{"Mode", s.Mode})
}

// moreLine is shown when findings were left out, or "" when none were.
func moreLine(s *Summary) string {
	if more := s.TotalItems - len(s.Items); more > 0 {
		return fmt.Sprintf("…and %d more", more)
	}
	return ""
}

// footer is the run context: command, mode, instances, report, version
// and time.
func footer(s *Summary) string {
	parts := []string{"Command " + s.Command, "Mode " + s.Mode}
	if len(s.Instances) > 0 {
		parts = append(parts, "Instances: "+strings.Join(s.Instances, ", "))
	}
	if s.ReportPath != "" {
		parts = append(parts, "Report: "+s.ReportPath)
	}
	if s.Version != "" {
		parts = append(parts, "Version "+s.Version)
	}
	if !s.GeneratedAt.IsZero() {
		parts = append(parts, s.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return strings.Join(parts, " | ")
}

// findingParts returns a finding's severity label and the rest of its line,
// "source · target: message", before channel escaping.
func findingParts(it Item) (string, string, string, string) {
	return strings.ToUpper(it.Severity), it.Source, it.Target, truncateText(it.Message, maxMessageRunes)
}

func severityIcon(severity string) string {
	switch severity {
	case config.NotifyCritical:
		return "🔴"
	case config.NotifyWarning:
		return "🟠"
	case config.NotifyChanged:
		return "✅"
	default:
		return "🟢"
	}
}

func colour(severity string) string {
	switch severity {
	case config.NotifyCritical:
		return "#D93025"
	case config.NotifyWarning:
		return "#F2A600"
	default:
		return "#2E7D32"
	}
}
