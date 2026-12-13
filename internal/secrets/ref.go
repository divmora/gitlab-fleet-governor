// Package secrets resolves secret references such as
// aws-secrets://prod/gitlab#token in policy fields, and keeps the resolved
// values out of logs, diffs and reports.
//
// A reference is the whole value of a field: "<scheme>://<path>[?query][#json-key]".
// Text that merely contains a reference is left as it is.
package secrets

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Known secret reference schemes. A field whose whole value starts with one
// of these is a secret reference, whether or not this build has a backend
// for it, so a typo or a missing backend fails loudly instead of sending the
// reference text to GitLab as a literal value.
const (
	SchemeAWSSecretsManager = "aws-secrets"
	SchemeAWSSSM            = "aws-ssm"
	SchemeVault             = "vault"
)

// KnownSchemes lists every secret reference scheme, sorted.
var KnownSchemes = []string{SchemeAWSSecretsManager, SchemeAWSSSM, SchemeVault}

// Ref is a parsed secret reference.
type Ref struct {
	// Raw is the reference exactly as written (trimmed).
	Raw string
	// Scheme is the backend scheme, e.g. "aws-secrets".
	Scheme string
	// Path is everything between "://" and the query or fragment, e.g. an
	// ARN, a secret name or a parameter name. It is not URL-decoded except
	// for %-escapes, so ARNs with colons work as written.
	Path string
	// Query holds backend options such as version-stage.
	Query url.Values
	// JSONKey, when set, selects one top-level key of a JSON object secret.
	JSONKey string
}

// Source identifies the fetched secret, without the JSON key, so that
// several keys of one secret are fetched once.
func (r Ref) Source() string {
	s := r.Scheme + "://" + r.Path
	if len(r.Query) > 0 {
		s += "?" + r.Query.Encode()
	}
	return s
}

// String returns the reference as written.
func (r Ref) String() string { return r.Raw }

// IsReference reports whether v, trimmed, is a secret reference: it starts
// with "<known-scheme>://". It does not check the rest of the syntax.
func IsReference(v string) bool {
	scheme, _, ok := strings.Cut(strings.TrimSpace(v), "://")
	return ok && slices.Contains(KnownSchemes, strings.ToLower(scheme))
}

// Parse parses a secret reference. It returns an error when v is not a
// reference or is malformed. The error never contains the value of a
// secret, only the reference text, which is not secret.
func Parse(v string) (Ref, error) {
	raw := strings.TrimSpace(v)
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || !slices.Contains(KnownSchemes, strings.ToLower(scheme)) {
		return Ref{}, fmt.Errorf("not a secret reference (want %s://...)", strings.Join(KnownSchemes, "://, ")+"://")
	}
	ref := Ref{Raw: raw, Scheme: strings.ToLower(scheme)}

	if i := strings.IndexByte(rest, '#'); i >= 0 {
		key, err := url.PathUnescape(rest[i+1:])
		if err != nil {
			return Ref{}, fmt.Errorf("secret reference %q: invalid JSON key: %w", raw, err)
		}
		if key == "" {
			return Ref{}, fmt.Errorf("secret reference %q: empty JSON key after '#'", raw)
		}
		ref.JSONKey = key
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		q, err := url.ParseQuery(rest[i+1:])
		if err != nil {
			return Ref{}, fmt.Errorf("secret reference %q: invalid query: %w", raw, err)
		}
		ref.Query = q
		rest = rest[:i]
	}
	path, err := url.PathUnescape(rest)
	if err != nil {
		return Ref{}, fmt.Errorf("secret reference %q: invalid path: %w", raw, err)
	}
	if strings.TrimSpace(path) == "" {
		return Ref{}, fmt.Errorf("secret reference %q: missing secret name", raw)
	}
	if strings.ContainsAny(path, " \t\r\n") {
		return Ref{}, fmt.Errorf("secret reference %q: whitespace in secret name", raw)
	}
	ref.Path = path
	return ref, nil
}
