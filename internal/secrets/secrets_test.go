package secrets

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIsReference(t *testing.T) {
	for v, want := range map[string]bool{
		"aws-secrets://prod/gitlab":   true,
		" AWS-SSM://param ":           true,
		"vault://kv/app#token":        true,
		"https://hooks.slack.com/x":   false,
		"s3://bucket/key":             false,
		"text aws-secrets://x":        false,
		"":                            false,
		"aws-secrets:/missing-slash":  false,
		"${GITLAB_TOKEN}":             false,
		"glpat-aws-secrets://ignored": false,
	} {
		if got := IsReference(v); got != want {
			t.Errorf("IsReference(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestParse(t *testing.T) {
	ref, err := Parse("aws-secrets://arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/gitlab-AbCdEf?version-stage=AWSPREVIOUS#token")
	if err != nil {
		t.Fatal(err)
	}
	if ref.Scheme != "aws-secrets" || ref.Path != "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/gitlab-AbCdEf" {
		t.Fatalf("unexpected ref %+v", ref)
	}
	if ref.JSONKey != "token" || ref.Query.Get("version-stage") != "AWSPREVIOUS" {
		t.Fatalf("unexpected key/query %+v", ref)
	}
	if got := ref.Source(); strings.Contains(got, "#") {
		t.Fatalf("Source must drop the JSON key: %s", got)
	}

	ref, err = Parse("aws-ssm:///prod/gitlab/token")
	if err != nil || ref.Path != "/prod/gitlab/token" || ref.JSONKey != "" {
		t.Fatalf("ssm path: %+v %v", ref, err)
	}

	for _, bad := range []string{"aws-secrets://", "aws-secrets://#key", "aws-secrets://name#", "aws-secrets://a b", "https://x", "vault://kv/x?%zz"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}

func fakeResolver(t *testing.T, data map[string]string, calls *int32) *Resolver {
	t.Helper()
	return NewResolver(map[string]Factory{
		SchemeAWSSecretsManager: func(context.Context, Settings) (Backend, error) {
			return BackendFunc(func(_ context.Context, ref Ref) (string, error) {
				atomic.AddInt32(calls, 1)
				v, ok := data[ref.Path]
				if !ok {
					return "", errors.New("not found")
				}
				return v, nil
			}), nil
		},
	})
}

func TestResolverCachesAndExtractsJSONKeys(t *testing.T) {
	t.Cleanup(Reset)
	var calls int32
	r := fakeResolver(t, map[string]string{
		"prod/gitlab": `{"token":"glpat-0123456789abcdef","port":587,"tls":true,"nested":{"a":1}}`,
		"plain":       "s3cr3t-plain-value",
	}, &calls)
	ctx := context.Background()

	got, err := r.Resolve(ctx, "aws-secrets://prod/gitlab#token")
	if err != nil || got != "glpat-0123456789abcdef" {
		t.Fatalf("token: %q %v", got, err)
	}
	if got, _ := r.Resolve(ctx, "aws-secrets://prod/gitlab#port"); got != "587" {
		t.Fatalf("number key: %q", got)
	}
	if got, _ := r.Resolve(ctx, "aws-secrets://prod/gitlab#tls"); got != "true" {
		t.Fatalf("bool key: %q", got)
	}
	if calls != 1 {
		t.Fatalf("secret fetched %d times, want 1", calls)
	}
	if _, err := r.Resolve(ctx, "aws-secrets://prod/gitlab#nested"); err == nil {
		t.Fatal("object key should fail")
	}
	_, err = r.Resolve(ctx, "aws-secrets://prod/gitlab#missing")
	if err == nil || !strings.Contains(err.Error(), `"missing" not found`) {
		t.Fatalf("missing key error: %v", err)
	}
	if strings.Contains(err.Error(), "glpat-") {
		t.Fatalf("error leaks the secret: %v", err)
	}
	if _, err := r.Resolve(ctx, "aws-secrets://plain#key"); err == nil {
		t.Fatal("JSON key on a non-JSON secret should fail")
	}
	if got, _ := r.Resolve(ctx, "aws-secrets://plain"); got != "s3cr3t-plain-value" {
		t.Fatalf("plain: %q", got)
	}
	if _, err := r.Resolve(ctx, "vault://kv/app#x"); !errors.Is(err, ErrNoBackend) {
		t.Fatalf("want ErrNoBackend, got %v", err)
	}
}

func TestResolverLazyBackend(t *testing.T) {
	created := false
	r := NewResolver(map[string]Factory{
		SchemeAWSSSM: func(context.Context, Settings) (Backend, error) {
			created = true
			return nil, errors.New("no credentials")
		},
	})
	if created {
		t.Fatal("factory must not run before a reference is resolved")
	}
	if _, err := r.Resolve(context.Background(), "aws-ssm://p"); err == nil || !created {
		t.Fatalf("factory error should surface: %v", err)
	}
}

func TestMask(t *testing.T) {
	t.Cleanup(Reset)
	if Active() || Mask("abc") != "abc" {
		t.Fatal("empty mask set should be a no-op")
	}
	Register("glpat-0123456789abcdef")
	Register("short") // below MinMaskLength: only masked as a whole value
	if !Active() || !IsSecret("glpat-0123456789abcdef") || !IsSecret("short") {
		t.Fatal("registered values should be secrets")
	}
	if got := Mask("401 for token glpat-0123456789abcdef!"); got != "401 for token ******!" {
		t.Fatalf("Mask = %q", got)
	}
	if got := Mask("short"); got != Masked {
		t.Fatalf("whole short value should be masked, got %q", got)
	}
	if got := Mask("a short word"); got != "a short word" {
		t.Fatalf("short values must not be masked inside text, got %q", got)
	}
	if got := MaskAny(42); got != 42 {
		t.Fatalf("MaskAny(int) = %v", got)
	}
	s := "x glpat-0123456789abcdef"
	if got := MaskAny(&s).(*string); *got != "x ******" || s != "x glpat-0123456789abcdef" {
		t.Fatalf("MaskAny(*string) = %q (original %q)", *got, s)
	}
}
