package config

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Values of LabelGroupPolicy.ProjectLabels.
const (
	ProjectLabelsReport  = "report"
	ProjectLabelsPromote = "promote"
	ProjectLabelsPrune   = "prune"
)

// LabelsConfig keeps a standard set of group labels in every matched group
// and reports or cleans up labels that drift from it.
type LabelsConfig struct {
	// Groups lists label policies. A group or project is governed by the
	// first entry that matches its nearest matched ancestor group (or the
	// group itself).
	Groups []LabelGroupPolicy `yaml:"groups,omitempty" json:"groups,omitempty"`
}

// LabelGroupPolicy is one labels policy for the groups it matches.
type LabelGroupPolicy struct {
	// Match lists group full paths or path.Match patterns ("apps/*"). The
	// standard labels are created in each matched group; its subgroups and
	// projects inherit them.
	Match []string `yaml:"match" json:"match"`

	// Ensure lists the labels created or updated at group level. Colour
	// and description drift is fixed; labels are never renamed.
	Ensure []LabelConfig `yaml:"ensure,omitempty" json:"ensure,omitempty"`

	// ManagedScopes lists label scopes (the part before the last "::") in
	// which only the labels listed in Ensure may exist.
	ManagedScopes []string `yaml:"managed_scopes,omitempty" json:"managed_scopes,omitempty"`

	// ProjectLabels says what to do with project labels that shadow a
	// managed group label or sit in a managed scope: "report" (default),
	// "promote" (GitLab's promote-to-group label, where the name matches a
	// managed label of the project's own group) or "prune" (delete when no
	// issue or merge request uses the label).
	ProjectLabels string `yaml:"project_labels,omitempty" json:"project_labels,omitempty"`

	// PruneUnmanaged deletes group labels in a managed scope that are not
	// listed in Ensure, and subgroup copies of managed labels, when no
	// issue or merge request uses them. Default false (report only).
	PruneUnmanaged *bool `yaml:"prune_unmanaged,omitempty" json:"prune_unmanaged,omitempty"`
}

// LabelConfig is one standard group label.
type LabelConfig struct {
	// Name is the label title, for example "type::bug".
	Name string `yaml:"name" json:"name"`

	// Color is the label colour as a hex code ("#CC0000" or "#C00").
	Color string `yaml:"color" json:"color"`

	// Description says when to use the label. Omit it to leave the live
	// description alone; an empty string clears it.
	Description *string `yaml:"description,omitempty" json:"description,omitempty"`
}

// ProjectLabelsMode returns the effective project_labels mode.
func (p *LabelGroupPolicy) ProjectLabelsMode() string {
	if p == nil || p.ProjectLabels == "" {
		return ProjectLabelsReport
	}
	return strings.ToLower(p.ProjectLabels)
}

// MatchesGroup reports whether a group full path matches one of the
// policy's patterns. Matching ignores case, as GitLab paths do.
func (p *LabelGroupPolicy) MatchesGroup(fullPath string) bool {
	if p == nil {
		return false
	}
	fullPath = strings.ToLower(strings.Trim(fullPath, "/"))
	for _, m := range p.Match {
		m = strings.ToLower(strings.Trim(strings.TrimSpace(m), "/"))
		if m == fullPath {
			return true
		}
		if ok, err := path.Match(m, fullPath); err == nil && ok {
			return true
		}
	}
	return false
}

// GoverningLabelPolicy returns the policy for a group full path and the
// matched group it comes from: the nearest of the path itself and its
// ancestors that an entry matches, taking the first matching entry.
func (l *LabelsConfig) GoverningLabelPolicy(fullPath string) (*LabelGroupPolicy, string) {
	if l == nil {
		return nil, ""
	}
	p := strings.Trim(fullPath, "/")
	for p != "" && p != "." {
		for i := range l.Groups {
			if l.Groups[i].MatchesGroup(p) {
				return &l.Groups[i], p
			}
		}
		idx := strings.LastIndex(p, "/")
		if idx < 0 {
			break
		}
		p = p[:idx]
	}
	return nil, ""
}

// LabelScope returns a scoped label's scope (the part before the last
// "::"), or "" for an unscoped label.
func LabelScope(name string) string {
	idx := strings.LastIndex(name, "::")
	if idx <= 0 {
		return ""
	}
	return name[:idx]
}

// NormalizeLabelColor lower-cases a hex colour and expands "#abc" to
// "#aabbcc", so colours compare the way GitLab stores them.
func NormalizeLabelColor(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	if len(c) == 4 && c[0] == '#' {
		return "#" + string([]byte{c[1], c[1], c[2], c[2], c[3], c[3]})
	}
	return c
}

var labelColorRegex = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

func validateLabels(l *LabelsConfig, prefix string, errs *ValidationErrors) {
	if l == nil {
		return
	}
	add := func(field, msg string, value any) {
		*errs = append(*errs, ValidationError{Field: prefix + "." + field, Message: msg, Value: value})
	}
	if len(l.Groups) == 0 {
		add("groups", "must list at least one labels policy", nil)
	}
	for gi, g := range l.Groups {
		gp := fmt.Sprintf("groups[%d]", gi)
		if len(g.Match) == 0 {
			add(gp+".match", "must list at least one group path or pattern", nil)
		}
		for mi, m := range g.Match {
			m = strings.Trim(strings.TrimSpace(m), "/")
			if m == "" {
				add(fmt.Sprintf("%s.match[%d]", gp, mi), "must not be empty", g.Match[mi])
				continue
			}
			if _, err := path.Match(m, ""); err != nil {
				add(fmt.Sprintf("%s.match[%d]", gp, mi), "is not a valid pattern", g.Match[mi])
			}
		}
		switch strings.ToLower(g.ProjectLabels) {
		case "", ProjectLabelsReport, ProjectLabelsPromote, ProjectLabelsPrune:
		default:
			add(gp+".project_labels", "must be report, promote or prune", g.ProjectLabels)
		}
		seen := map[string]bool{}
		for li, lbl := range g.Ensure {
			lp := fmt.Sprintf("%s.ensure[%d]", gp, li)
			name := strings.TrimSpace(lbl.Name)
			if name == "" {
				add(lp+".name", "is required", nil)
			} else if name != lbl.Name {
				add(lp+".name", "must not start or end with spaces", lbl.Name)
			}
			if seen[strings.ToLower(name)] {
				add(lp+".name", "is listed more than once", lbl.Name)
			}
			seen[strings.ToLower(name)] = true
			if !labelColorRegex.MatchString(strings.TrimSpace(lbl.Color)) {
				add(lp+".color", "must be a hex colour such as #CC0000", lbl.Color)
			}
		}
		for si, s := range g.ManagedScopes {
			s = strings.TrimSpace(s)
			if s == "" || strings.HasSuffix(s, "::") || strings.HasPrefix(s, "::") {
				add(fmt.Sprintf("%s.managed_scopes[%d]", gp, si), "must be a scope name such as type (without ::)", g.ManagedScopes[si])
			}
		}
	}
}
