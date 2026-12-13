package secrets

import (
	"sort"
	"strings"
	"sync"
)

// MinMaskLength is the shortest resolved value that Mask replaces inside
// longer text. Shorter values would turn ordinary words and numbers into
// masks; they are still replaced when they are a whole value (IsSecret).
const MinMaskLength = 6

// Masked replaces a resolved secret value in output.
const Masked = "******"

var registry = &maskSet{values: map[string]struct{}{}}

type maskSet struct {
	mu     sync.RWMutex
	values map[string]struct{}
	sorted []string // longest first, len >= MinMaskLength
}

// Register adds a resolved secret value to the process-wide mask set used
// by Mask, IsSecret, the logger, diffs and reports.
func Register(v string) {
	if v == "" {
		return
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, ok := registry.values[v]; ok {
		return
	}
	registry.values[v] = struct{}{}
	// Also mask the trimmed form, which is what most fields end up using.
	if t := strings.TrimSpace(v); t != v && t != "" {
		registry.values[t] = struct{}{}
	}
	registry.sorted = registry.sorted[:0]
	for s := range registry.values {
		if len(s) >= MinMaskLength {
			registry.sorted = append(registry.sorted, s)
		}
	}
	sort.Slice(registry.sorted, func(i, j int) bool { return len(registry.sorted[i]) > len(registry.sorted[j]) })
}

// Active reports whether any secret value has been registered.
func Active() bool {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	return len(registry.values) > 0
}

// IsSecret reports whether v is exactly a resolved secret value.
func IsSecret(v string) bool {
	if v == "" {
		return false
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	_, ok := registry.values[v]
	return ok
}

// Mask returns s with every resolved secret value replaced by Masked.
func Mask(s string) string {
	if s == "" {
		return s
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	if len(registry.values) == 0 {
		return s
	}
	if _, ok := registry.values[s]; ok {
		return Masked
	}
	for _, v := range registry.sorted {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, Masked)
		}
	}
	return s
}

// MaskAny masks a string value, or a value whose text form contains a
// secret, and returns other values unchanged.
func MaskAny(v any) any {
	switch t := v.(type) {
	case string:
		return Mask(t)
	case *string:
		if t == nil {
			return v
		}
		if m := Mask(*t); m != *t {
			return &m
		}
	}
	return v
}

// Reset clears the mask set. It is meant for tests.
func Reset() {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	registry.values = map[string]struct{}{}
	registry.sorted = nil
}
