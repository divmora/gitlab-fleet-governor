package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
)

// Backend fetches the raw value of a secret. It receives the parsed
// reference and returns the secret's text (for a JSON secret, the whole
// document: the resolver extracts Ref.JSONKey). Errors must not contain the
// secret value.
type Backend interface {
	Fetch(ctx context.Context, ref Ref) (string, error)
}

// BackendFunc adapts a function to Backend.
type BackendFunc func(ctx context.Context, ref Ref) (string, error)

// Fetch calls f.
func (f BackendFunc) Fetch(ctx context.Context, ref Ref) (string, error) { return f(ctx, ref) }

// Factory creates a Backend from the policy's backend settings. The resolver
// calls it at most once, and only when a reference with its scheme is
// resolved, so no client or credential lookup happens for schemes the policy
// does not use.
type Factory func(ctx context.Context, settings Settings) (Backend, error)

var (
	defaultMu        sync.RWMutex
	defaultFactories = map[string]Factory{}
	refCheckers      = map[string]func(Ref) error{}
)

// RegisterRefChecker registers an offline check for references of one
// scheme, such as allowed query options. Backend packages call it from init.
func RegisterRefChecker(scheme string, check func(Ref) error) {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	refCheckers[scheme] = check
}

// Check runs the registered offline check for ref's scheme, if any.
func Check(ref Ref) error {
	defaultMu.RLock()
	check := refCheckers[ref.Scheme]
	defaultMu.RUnlock()
	if check == nil {
		return nil
	}
	if err := check(ref); err != nil {
		return fmt.Errorf("secret reference %q: %w", ref.Raw, err)
	}
	return nil
}

// RegisterBackend makes a backend available to resolvers created with
// NewResolver(nil). Backend packages call it from init.
func RegisterBackend(scheme string, f Factory) {
	if !slices.Contains(KnownSchemes, scheme) {
		panic("secrets: RegisterBackend for unknown scheme " + scheme)
	}
	defaultMu.Lock()
	defer defaultMu.Unlock()
	defaultFactories[scheme] = f
}

// HasBackend reports whether a default backend is registered for scheme.
func HasBackend(scheme string) bool {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	_, ok := defaultFactories[scheme]
	return ok
}

// Resolver resolves secret references with a per-run cache: each secret is
// fetched at most once, however many fields or JSON keys refer to it.
// A Resolver is safe for concurrent use.
type Resolver struct {
	factories map[string]Factory
	settings  Settings

	mu       sync.Mutex
	backends map[string]Backend
	cache    map[string]string
}

// NewResolver returns a resolver using the given backends. With nil it uses
// the backends registered with RegisterBackend.
func NewResolver(factories map[string]Factory) *Resolver {
	if factories == nil {
		defaultMu.RLock()
		factories = make(map[string]Factory, len(defaultFactories))
		for k, v := range defaultFactories {
			factories[k] = v
		}
		defaultMu.RUnlock()
	}
	return &Resolver{factories: factories, backends: map[string]Backend{}, cache: map[string]string{}}
}

// WithSettings sets the backend settings passed to the factories and
// returns r. Call it before the first Resolve.
func (r *Resolver) WithSettings(s Settings) *Resolver {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.settings = s
	return r
}

// Supports reports whether the resolver has a backend for scheme.
func (r *Resolver) Supports(scheme string) bool {
	_, ok := r.factories[scheme]
	return ok
}

// ErrNoBackend is returned for a known scheme that this build cannot resolve.
var ErrNoBackend = errors.New("no backend for this secret scheme in this build")

// Resolve fetches the value a reference points to and registers it for
// masking. The returned error names the reference, never the value.
func (r *Resolver) Resolve(ctx context.Context, raw string) (string, error) {
	ref, err := Parse(raw)
	if err != nil {
		return "", err
	}
	if err := Check(ref); err != nil {
		return "", err
	}
	doc, err := r.fetch(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("secret reference %q: %w", ref.Raw, err)
	}
	val := doc
	if ref.JSONKey != "" {
		val, err = jsonKey(doc, ref.JSONKey)
		if err != nil {
			return "", fmt.Errorf("secret reference %q: %w", ref.Raw, err)
		}
	}
	if val == "" {
		return "", fmt.Errorf("secret reference %q: resolved to an empty value", ref.Raw)
	}
	Register(val)
	return val, nil
}

func (r *Resolver) fetch(ctx context.Context, ref Ref) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := ref.Source()
	if v, ok := r.cache[key]; ok {
		return v, nil
	}
	b, ok := r.backends[ref.Scheme]
	if !ok {
		f, has := r.factories[ref.Scheme]
		if !has {
			return "", fmt.Errorf("%w (%s://)", ErrNoBackend, ref.Scheme)
		}
		var err error
		b, err = f(ctx, r.settings)
		if err != nil {
			return "", fmt.Errorf("initialise %s backend: %w", ref.Scheme, err)
		}
		r.backends[ref.Scheme] = b
	}
	v, err := b.Fetch(ctx, ref)
	if err != nil {
		return "", err
	}
	// Register the whole document too: a JSON secret holds other keys
	// that may be just as sensitive if they end up in an error message.
	Register(v)
	r.cache[key] = v
	return v, nil
}

// jsonKey returns one top-level key of a JSON object as text. Strings are
// returned as is, numbers and booleans in their JSON form.
func jsonKey(doc, key string) (string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &obj); err != nil {
		return "", errors.New("secret is not a JSON object, so '#" + key + "' cannot be selected")
	}
	rawVal, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("JSON key %q not found in secret", key)
	}
	var s string
	if err := json.Unmarshal(rawVal, &s); err == nil {
		return s, nil
	}
	var n json.Number
	if err := json.Unmarshal(rawVal, &n); err == nil {
		return n.String(), nil
	}
	var b bool
	if err := json.Unmarshal(rawVal, &b); err == nil {
		return strconv.FormatBool(b), nil
	}
	return "", fmt.Errorf("JSON key %q is not a string, number or boolean", key)
}
