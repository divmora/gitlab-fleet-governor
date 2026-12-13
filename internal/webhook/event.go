// Package webhook receives GitLab system hooks and group/project webhooks and
// turns them into reconciliation runs scoped to the groups and projects each
// event touched. It is used by the `serve` command and by the Lambda API
// Gateway handler.
package webhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/divmora/gitlab-fleet-governor/internal/config"
)

// Header names GitLab sends with every hook delivery.
const (
	HeaderEvent          = "X-Gitlab-Event"
	HeaderToken          = "X-Gitlab-Token"
	HeaderInstance       = "X-Gitlab-Instance"
	HeaderEventUUID      = "X-Gitlab-Event-UUID"
	HeaderIdempotencyKey = "Idempotency-Key"
)

// EnvSecret holds the shared secret GitLab sends as X-Gitlab-Token.
const EnvSecret = "GLFG_WEBHOOK_SECRET"

// ErrIgnored is returned for well-formed events that never need a
// reconciliation (deletions, merge requests, pushes to existing branches...).
var ErrIgnored = errors.New("event does not affect governed settings")

type eventKind int

const (
	kindProject eventKind = iota + 1
	kindGroup
)

// supportedEvents maps GitLab event names (event_name, or object_kind for
// push) to what they scope. System hooks, group webhooks (project, subgroup
// and member events) and project webhooks (push) share these names.
var supportedEvents = map[string]eventKind{
	"project_create":         kindProject,
	"project_rename":         kindProject,
	"project_transfer":       kindProject,
	"project_update":         kindProject,
	"user_add_to_team":       kindProject,
	"user_remove_from_team":  kindProject,
	"user_update_for_team":   kindProject,
	"push":                   kindProject, // branch creation only
	"group_create":           kindGroup,
	"group_rename":           kindGroup,
	"subgroup_create":        kindGroup,
	"user_add_to_group":      kindGroup,
	"user_remove_from_group": kindGroup,
	"user_update_for_group":  kindGroup,
}

// SupportedEvents returns the event names the receiver acts on, sorted.
func SupportedEvents() []string {
	names := make([]string, 0, len(supportedEvents))
	for n := range supportedEvents {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ParseEventFilter validates a list of event names. An empty list allows
// every supported event and returns nil.
func ParseEventFilter(names []string) (map[string]bool, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := make(map[string]bool, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if _, ok := supportedEvents[n]; !ok {
			return nil, fmt.Errorf("unsupported webhook event %q (supported: %s)", n, strings.Join(SupportedEvents(), ", "))
		}
		out[n] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// Event is a parsed GitLab hook delivery.
type Event struct {
	// Name is the GitLab event name, e.g. "project_create" or "push".
	Name string
	// HookType is the X-Gitlab-Event header, e.g. "System Hook".
	HookType string
	// DeliveryID identifies the delivery for de-duplication: the
	// Idempotency-Key header (kept by GitLab across retries), else
	// X-Gitlab-Event-UUID. Empty when GitLab sent neither.
	DeliveryID string
	// Instance is the X-Gitlab-Instance header (the sending GitLab's URL).
	Instance string
	// Scope lists the projects and groups to reconcile.
	Scope config.TargetScope
}

type hookPayload struct {
	ObjectKind               string `json:"object_kind"`
	EventName                string `json:"event_name"`
	ProjectID                int64  `json:"project_id"`
	PathWithNamespace        string `json:"path_with_namespace"`
	ProjectPathWithNamespace string `json:"project_path_with_namespace"`
	GroupID                  int64  `json:"group_id"`
	FullPath                 string `json:"full_path"`
	GroupPath                string `json:"group_path"`
	Before                   string `json:"before"`
	Ref                      string `json:"ref"`
	Project                  *struct {
		ID                int64  `json:"id"`
		PathWithNamespace string `json:"path_with_namespace"`
	} `json:"project"`
}

// ParseEvent parses a hook delivery. It returns ErrIgnored (wrapped) for
// events that need no reconciliation, and another error for malformed ones.
// The token is not checked here; see TokenMatches.
func ParseEvent(h http.Header, body []byte) (*Event, error) {
	hookType := strings.TrimSpace(h.Get(HeaderEvent))
	if hookType == "" {
		return nil, fmt.Errorf("missing %s header", HeaderEvent)
	}
	var p hookPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("invalid GitLab event body: %w", err)
	}

	name := strings.ToLower(strings.TrimSpace(p.EventName))
	if name == "" {
		name = strings.ToLower(strings.TrimSpace(p.ObjectKind))
	}
	if name == "" {
		return nil, errors.New("GitLab event body has neither event_name nor object_kind")
	}

	ev := &Event{
		Name:       name,
		HookType:   hookType,
		DeliveryID: firstNonEmpty(h.Get(HeaderIdempotencyKey), h.Get(HeaderEventUUID)),
		Instance:   strings.TrimSpace(h.Get(HeaderInstance)),
	}

	kind, ok := supportedEvents[name]
	if !ok {
		return ev, fmt.Errorf("%w: %s", ErrIgnored, name)
	}

	switch kind {
	case kindProject:
		if name == "push" && !isBranchCreation(p) {
			return ev, fmt.Errorf("%w: push to an existing branch", ErrIgnored)
		}
		id := p.ProjectID
		path := firstNonEmpty(p.PathWithNamespace, p.ProjectPathWithNamespace)
		if p.Project != nil {
			if id == 0 {
				id = p.Project.ID
			}
			if path == "" {
				path = p.Project.PathWithNamespace
			}
		}
		if id <= 0 && path == "" {
			return ev, fmt.Errorf("%s event without project_id", name)
		}
		if id > 0 {
			ev.Scope.ProjectIDs = []int64{id}
		}
		if path != "" {
			ev.Scope.ProjectPaths = []string{path}
		}
		ev.Scope.Reason = strings.TrimSpace(name + " " + path)
	case kindGroup:
		path := firstNonEmpty(p.FullPath, p.GroupPath)
		if p.GroupID <= 0 && path == "" {
			return ev, fmt.Errorf("%s event without group_id", name)
		}
		if p.GroupID > 0 {
			ev.Scope.GroupIDs = []int64{p.GroupID}
		}
		if path != "" {
			ev.Scope.GroupPaths = []string{path}
		}
		ev.Scope.Reason = strings.TrimSpace(name + " " + path)
	}
	return ev, nil
}

// isBranchCreation reports whether a push created a branch: GitLab sends an
// all-zero "before" SHA for the first push to a ref.
func isBranchCreation(p hookPayload) bool {
	if !strings.HasPrefix(p.Ref, "refs/heads/") {
		return false
	}
	before := strings.TrimSpace(p.Before)
	return before != "" && strings.Trim(before, "0") == ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// scopeSet accumulates scopes from several events without duplicates.
type scopeSet struct {
	projectIDs   map[int64]bool
	projectPaths map[string]bool
	groupIDs     map[int64]bool
	groupPaths   map[string]bool
	reasons      []string
	events       int
}

func newScopeSet() *scopeSet {
	return &scopeSet{
		projectIDs:   map[int64]bool{},
		projectPaths: map[string]bool{},
		groupIDs:     map[int64]bool{},
		groupPaths:   map[string]bool{},
	}
}

const maxReasons = 5

func (s *scopeSet) add(sc *config.TargetScope) {
	for _, id := range sc.ProjectIDs {
		s.projectIDs[id] = true
	}
	for _, p := range sc.ProjectPaths {
		s.projectPaths[strings.ToLower(p)] = true
	}
	for _, id := range sc.GroupIDs {
		s.groupIDs[id] = true
	}
	for _, p := range sc.GroupPaths {
		s.groupPaths[strings.ToLower(p)] = true
	}
	s.events++
	if sc.Reason != "" && len(s.reasons) < maxReasons && !slices.Contains(s.reasons, sc.Reason) {
		s.reasons = append(s.reasons, sc.Reason)
	}
}

func (s *scopeSet) size() int {
	return len(s.projectIDs) + len(s.projectPaths) + len(s.groupIDs) + len(s.groupPaths)
}

func (s *scopeSet) scope() *config.TargetScope {
	out := &config.TargetScope{}
	for id := range s.projectIDs {
		out.ProjectIDs = append(out.ProjectIDs, id)
	}
	for p := range s.projectPaths {
		out.ProjectPaths = append(out.ProjectPaths, p)
	}
	for id := range s.groupIDs {
		out.GroupIDs = append(out.GroupIDs, id)
	}
	for p := range s.groupPaths {
		out.GroupPaths = append(out.GroupPaths, p)
	}
	slices.Sort(out.ProjectIDs)
	slices.Sort(out.ProjectPaths)
	slices.Sort(out.GroupIDs)
	slices.Sort(out.GroupPaths)
	out.Reason = strings.Join(s.reasons, ", ")
	if s.events > len(s.reasons) {
		out.Reason = fmt.Sprintf("%s (+%d more events)", out.Reason, s.events-len(s.reasons))
	}
	return out
}
