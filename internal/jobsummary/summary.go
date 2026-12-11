// Package jobsummary defines the compact JSON result a governor run writes
// for the Kubernetes operator. In a pod the file is the container's
// termination message (/dev/termination-log), which the kubelet caps at
// 4096 bytes, so the summary carries counts only.
package jobsummary

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/divmora/gitlab-fleet-governor/internal/notify"
)

// MaxBytes is the kubelet's termination message limit.
const MaxBytes = 4096

// maxErrorRunes leaves room for the counts within MaxBytes.
const maxErrorRunes = 1500

// Summary is the result of one run or audit.
type Summary struct {
	Command     string    `json:"command"` // run or audit
	Mode        string    `json:"mode"`    // plan, apply or audit
	Success     bool      `json:"success"` // false when the command returned an error
	Severity    string    `json:"severity,omitempty"`
	Projects    int       `json:"projects"`   // projects in scope
	Scanned     int       `json:"scanned"`    // groups and projects inspected
	Changed     int       `json:"changed"`    // targets with drift (plan) or changed (apply)
	Drift       int       `json:"drift"`      // drift findings (plan/apply: = changed; audit: policy_drift findings)
	Failed      int       `json:"failed"`     // targets whose operations failed
	Violations  int       `json:"violations"` // audit findings
	Error       string    `json:"error,omitempty"`
	CompletedAt time.Time `json:"completedAt"`
}

// FromNotify builds a Summary from the notification summary the commands
// already produce, the projects-in-scope count, and the command's error.
func FromNotify(n *notify.Summary, projects, drift int, cmdErr error) *Summary {
	s := &Summary{Projects: projects, Drift: drift, CompletedAt: time.Now().UTC(), Success: cmdErr == nil}
	if n != nil {
		s.Command, s.Mode, s.Severity = n.Command, n.Mode, n.Severity
		s.Scanned, s.Changed, s.Failed, s.Violations = n.Scanned, n.Changed, n.Failed, n.Violations
	}
	if cmdErr != nil {
		s.Error = truncate(cmdErr.Error(), maxErrorRunes)
	}
	return s
}

// Write stores s as JSON at path. An empty path is a no-op.
func Write(path string, s *Summary) error {
	if path == "" || s == nil {
		return nil
	}
	data, err := Marshal(s)
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	if strings.ContainsRune(clean, 0) {
		return errors.New("invalid summary file path: contains null byte")
	}
	if err := os.WriteFile(clean, data, 0o600); err != nil {
		return fmt.Errorf("write job summary: %w", err)
	}
	return nil
}

// Marshal encodes s, shortening the error until it fits in MaxBytes.
func Marshal(s *Summary) ([]byte, error) {
	cp := *s
	for {
		data, err := json.Marshal(&cp)
		if err != nil {
			return nil, err
		}
		if len(data) <= MaxBytes || cp.Error == "" {
			return data, nil
		}
		r := []rune(cp.Error)
		cp.Error = truncate(cp.Error, len(r)/2)
	}
}

// Parse decodes a termination message. It returns an error when msg is not
// a summary (for example a log tail written by FallbackToLogsOnError).
func Parse(msg string) (*Summary, error) {
	msg = strings.TrimSpace(msg)
	if !strings.HasPrefix(msg, "{") {
		return nil, errors.New("not a job summary")
	}
	var s Summary
	if err := json.Unmarshal([]byte(msg), &s); err != nil {
		return nil, fmt.Errorf("decode job summary: %w", err)
	}
	if s.Command == "" {
		return nil, errors.New("not a job summary")
	}
	return &s, nil
}

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	if n < 1 {
		return ""
	}
	return string(r[:n-1]) + "…"
}
