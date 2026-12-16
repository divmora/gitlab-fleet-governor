package awssecrets

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"

	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

type fakeSM struct {
	calls  []*secretsmanager.GetSecretValueInput
	values map[string]string
	err    error
}

func (f *fakeSM) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return nil, f.err
	}
	v, ok := f.values[aws.ToString(in.SecretId)]
	if !ok {
		return nil, &smithy.GenericAPIError{Code: "ResourceNotFoundException", Message: "Secrets Manager can't find the specified secret."}
	}
	if v == "<binary>" {
		return &secretsmanager.GetSecretValueOutput{SecretBinary: []byte{1, 2}}, nil
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String(v)}, nil
}

type fakeSSM struct {
	calls  []*ssm.GetParameterInput
	values map[string]string
	err    error
}

func (f *fakeSSM) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return nil, f.err
	}
	v, ok := f.values[aws.ToString(in.Name)]
	if !ok {
		return nil, &smithy.GenericAPIError{Code: "ParameterNotFound"}
	}
	return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: aws.String(v)}}, nil
}

type fakeClients struct {
	sm      map[string]*fakeSM
	ssm     map[string]*fakeSSM
	regions []string
}

func (c *fakeClients) SecretsManager(_ context.Context, region string) (SecretsManagerAPI, error) {
	c.regions = append(c.regions, "sm:"+region)
	if cl, ok := c.sm[region]; ok {
		return cl, nil
	}
	return nil, errNoRegion
}

func (c *fakeClients) SSM(_ context.Context, region string) (SSMAPI, error) {
	c.regions = append(c.regions, "ssm:"+region)
	if cl, ok := c.ssm[region]; ok {
		return cl, nil
	}
	return nil, errNoRegion
}

func mustRef(t *testing.T, s string) secrets.Ref {
	t.Helper()
	r, err := secrets.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := secrets.Check(r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSecretsManagerFetch(t *testing.T) {
	const arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/gitlab-AbCdEf"
	def := &fakeSM{values: map[string]string{"prod/gitlab": `{"token":"glpat-x"}`, "bin": "<binary>"}}
	eu := &fakeSM{values: map[string]string{arn: "eu-value"}}
	c := &fakeClients{sm: map[string]*fakeSM{"": def, "eu-west-1": eu}}
	b := NewSecretsManager(c)
	ctx := context.Background()

	v, err := b.Fetch(ctx, mustRef(t, "aws-secrets://prod/gitlab#token"))
	if err != nil || v != `{"token":"glpat-x"}` {
		t.Fatalf("by name: %q %v", v, err)
	}
	if v, err := b.Fetch(ctx, mustRef(t, "aws-secrets://"+arn+"?version-stage=AWSPREVIOUS")); err != nil || v != "eu-value" {
		t.Fatalf("by ARN: %q %v", v, err)
	}
	if got := aws.ToString(eu.calls[0].VersionStage); got != "AWSPREVIOUS" {
		t.Fatalf("version stage not passed: %q", got)
	}
	if c.regions[1] != "sm:eu-west-1" {
		t.Fatalf("ARN region not used: %v", c.regions)
	}
	if _, err := b.Fetch(ctx, mustRef(t, "aws-secrets://prod/gitlab?version-id=abc")); err != nil || aws.ToString(def.calls[1].VersionId) != "abc" {
		t.Fatalf("version id: %v", err)
	}

	_, err = b.Fetch(ctx, mustRef(t, "aws-secrets://missing"))
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("not found: %v", err)
	}
	if _, err := b.Fetch(ctx, mustRef(t, "aws-secrets://bin")); err == nil || !strings.Contains(err.Error(), "binary") {
		t.Fatalf("binary: %v", err)
	}

	def.err = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "User: arn:aws:sts::1:assumed-role/x is not authorized"}
	if _, err := b.Fetch(ctx, mustRef(t, "aws-secrets://prod/gitlab")); err == nil || !strings.Contains(err.Error(), "secretsmanager:GetSecretValue") {
		t.Fatalf("access denied: %v", err)
	}
	def.err = &smithy.GenericAPIError{Code: "DecryptionFailure", Message: "KMS"}
	if _, err := b.Fetch(ctx, mustRef(t, "aws-secrets://prod/gitlab")); err == nil || !strings.Contains(err.Error(), "kms:Decrypt") {
		t.Fatalf("kms: %v", err)
	}
	def.err = errors.New("network down")
	if _, err := b.Fetch(ctx, mustRef(t, "aws-secrets://prod/gitlab")); err == nil || !strings.Contains(err.Error(), "network down") {
		t.Fatalf("plain error: %v", err)
	}
}

func TestParameterStoreFetch(t *testing.T) {
	const arn = "arn:aws:ssm:us-east-2:123456789012:parameter/shared/token"
	def := &fakeSSM{values: map[string]string{"/glfg/token": "ssm-token", "/glfg/token:3": "v3", "/glfg/token:prod": "labelled"}}
	use2 := &fakeSSM{values: map[string]string{arn: "shared"}}
	b := NewParameterStore(&fakeClients{ssm: map[string]*fakeSSM{"": def, "us-east-2": use2}})
	ctx := context.Background()

	for ref, want := range map[string]string{
		"aws-ssm:///glfg/token":            "ssm-token",
		"aws-ssm:///glfg/token?version=3":  "v3",
		"aws-ssm:///glfg/token?label=prod": "labelled",
		"aws-ssm://" + arn:                 "shared",
	} {
		got, err := b.Fetch(ctx, mustRef(t, ref))
		if err != nil || got != want {
			t.Fatalf("%s: %q %v", ref, got, err)
		}
	}
	if !aws.ToBool(def.calls[0].WithDecryption) {
		t.Fatal("SecureString parameters must be decrypted")
	}
	if _, err := b.Fetch(ctx, mustRef(t, "aws-ssm:///nope")); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("not found: %v", err)
	}
	def.err = &smithy.GenericAPIError{Code: "AccessDeniedException"}
	if _, err := b.Fetch(ctx, mustRef(t, "aws-ssm:///glfg/token")); err == nil || !strings.Contains(err.Error(), "ssm:GetParameter") {
		t.Fatalf("access denied: %v", err)
	}
}

func TestRefChecks(t *testing.T) {
	for _, bad := range []string{
		"aws-secrets://x?version=1",
		"aws-secrets://x?version-stage=A&version-id=B",
		"aws-secrets://x?version-stage=",
		"aws-ssm:///p?version=0",
		"aws-ssm:///p?version=abc",
		"aws-ssm:///p?label=a&version=2",
		"aws-ssm:///p:3",
	} {
		r, err := secrets.Parse(bad)
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		if err := secrets.Check(r); err == nil {
			t.Errorf("Check(%q) should fail", bad)
		}
	}
	if !secrets.HasBackend(secrets.SchemeAWSSecretsManager) || !secrets.HasBackend(secrets.SchemeAWSSSM) {
		t.Fatal("init should register both backends")
	}
}

func TestResolverWithAWSBackend(t *testing.T) {
	t.Cleanup(secrets.Reset)
	sm := &fakeSM{values: map[string]string{"prod/gitlab": `{"token":"glpat-0123456789","other":"x"}`}}
	clients := &fakeClients{sm: map[string]*fakeSM{"": sm}}
	r := secrets.NewResolver(map[string]secrets.Factory{
		secrets.SchemeAWSSecretsManager: func(context.Context, secrets.Settings) (secrets.Backend, error) {
			return NewSecretsManager(clients), nil
		},
	})
	for range 3 {
		v, err := r.Resolve(context.Background(), "aws-secrets://prod/gitlab#token")
		if err != nil || v != "glpat-0123456789" {
			t.Fatalf("%q %v", v, err)
		}
	}
	if len(sm.calls) != 1 {
		t.Fatalf("GetSecretValue called %d times, want 1", len(sm.calls))
	}
	if _, err := r.Resolve(context.Background(), "aws-secrets://prod/gitlab#nope"); err == nil || strings.Contains(err.Error(), "glpat") {
		t.Fatalf("missing key error must not echo the secret: %v", err)
	}
}

func TestArnRegion(t *testing.T) {
	if got := arnRegion("arn:aws-us-gov:secretsmanager:us-gov-west-1:1:secret:x", "secretsmanager"); got != "us-gov-west-1" {
		t.Fatal(got)
	}
	if arnRegion("prod/gitlab", "secretsmanager") != "" || arnRegion("arn:aws:ssm:eu-west-1:1:parameter/x", "secretsmanager") != "" {
		t.Fatal("non-matching ARNs must give no region")
	}
}

func TestDefaultClientsNoRegion(t *testing.T) {
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
	t.Setenv("AWS_PROFILE", "")
	c := DefaultClients()
	if _, err := c.SecretsManager(context.Background(), ""); !errors.Is(err, errNoRegion) {
		t.Fatalf("want errNoRegion, got %v", err)
	}
	if cl, err := c.SSM(context.Background(), "eu-west-1"); err != nil || cl == nil {
		t.Fatalf("explicit region should work offline: %v", err)
	}
}
