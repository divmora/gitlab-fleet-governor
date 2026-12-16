// Package awssecrets resolves aws-secrets:// (AWS Secrets Manager) and
// aws-ssm:// (SSM Parameter Store) secret references with the default AWS
// credential chain: environment, shared config, IRSA web identity, ECS task
// role or EC2 instance profile.
//
// Importing the package registers both backends with the secrets package.
//
//	aws-secrets://<name-or-arn>[?version-stage=<stage>|?version-id=<id>][#json-key]
//	aws-ssm://<name-or-arn>[?version=<n>|?label=<label>][#json-key]
//
// When the reference is an ARN, the request goes to the ARN's region;
// otherwise to AWS_REGION / the shared config's default region.
package awssecrets

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"

	"github.com/divmora/gitlab-fleet-governor/internal/secrets"
)

func init() {
	secrets.RegisterBackend(secrets.SchemeAWSSecretsManager, func(context.Context, secrets.Settings) (secrets.Backend, error) {
		return NewSecretsManager(DefaultClients()), nil
	})
	secrets.RegisterBackend(secrets.SchemeAWSSSM, func(context.Context, secrets.Settings) (secrets.Backend, error) {
		return NewParameterStore(DefaultClients()), nil
	})
	secrets.RegisterRefChecker(secrets.SchemeAWSSecretsManager, checkSecretsManagerRef)
	secrets.RegisterRefChecker(secrets.SchemeAWSSSM, checkParameterStoreRef)
}

// SecretsManagerAPI is the part of the Secrets Manager client used here.
type SecretsManagerAPI interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// SSMAPI is the part of the SSM client used here.
type SSMAPI interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// Clients creates AWS clients for a region ("" means the default region).
type Clients interface {
	SecretsManager(ctx context.Context, region string) (SecretsManagerAPI, error)
	SSM(ctx context.Context, region string) (SSMAPI, error)
}

// DefaultClients returns Clients backed by the default AWS configuration,
// loaded once on first use. Clients are cached per region.
func DefaultClients() Clients { return &sdkClients{} }

type sdkClients struct {
	once    sync.Once
	cfg     aws.Config
	cfgErr  error
	mu      sync.Mutex
	sm      map[string]SecretsManagerAPI
	ssmByRg map[string]SSMAPI
}

func (c *sdkClients) config(ctx context.Context) (aws.Config, error) {
	c.once.Do(func() {
		c.cfg, c.cfgErr = awsconfig.LoadDefaultConfig(ctx)
		if c.cfgErr != nil {
			c.cfgErr = fmt.Errorf("load AWS configuration: %w", c.cfgErr)
		}
	})
	return c.cfg, c.cfgErr
}

func (c *sdkClients) SecretsManager(ctx context.Context, region string) (SecretsManagerAPI, error) {
	cfg, err := c.config(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sm == nil {
		c.sm = map[string]SecretsManagerAPI{}
	}
	if cl, ok := c.sm[region]; ok {
		return cl, nil
	}
	if region == "" && cfg.Region == "" {
		return nil, errNoRegion
	}
	cl := secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) {
		if region != "" {
			o.Region = region
		}
	})
	c.sm[region] = cl
	return cl, nil
}

func (c *sdkClients) SSM(ctx context.Context, region string) (SSMAPI, error) {
	cfg, err := c.config(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ssmByRg == nil {
		c.ssmByRg = map[string]SSMAPI{}
	}
	if cl, ok := c.ssmByRg[region]; ok {
		return cl, nil
	}
	if region == "" && cfg.Region == "" {
		return nil, errNoRegion
	}
	cl := ssm.NewFromConfig(cfg, func(o *ssm.Options) {
		if region != "" {
			o.Region = region
		}
	})
	c.ssmByRg[region] = cl
	return cl, nil
}

var errNoRegion = errors.New("no AWS region: set AWS_REGION, or use the secret's full ARN")

// arnRegion returns the region of an ARN for the given service, or "" when
// s is not such an ARN.
func arnRegion(s, service string) string {
	// arn:<partition>:<service>:<region>:<account>:<resource>
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != service {
		return ""
	}
	return parts[3]
}

func onlyOneOf(ref secrets.Ref, allowed ...string) error {
	var set []string
	for k := range ref.Query {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("unknown option %q (allowed: %s)", k, strings.Join(allowed, ", "))
		}
		if len(ref.Query[k]) != 1 || strings.TrimSpace(ref.Query.Get(k)) == "" {
			return fmt.Errorf("option %q needs exactly one non-empty value", k)
		}
		set = append(set, k)
	}
	if len(set) > 1 {
		return fmt.Errorf("use only one of %s", strings.Join(allowed, ", "))
	}
	return nil
}

func checkSecretsManagerRef(ref secrets.Ref) error {
	return onlyOneOf(ref, "version-stage", "version-id")
}

func checkParameterStoreRef(ref secrets.Ref) error {
	if err := onlyOneOf(ref, "version", "label"); err != nil {
		return err
	}
	if v := ref.Query.Get("version"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err != nil || n == 0 {
			return fmt.Errorf("version must be a positive number, got %q", v)
		}
	}
	if strings.Contains(ref.Path, ":") && arnRegion(ref.Path, "ssm") == "" {
		return errors.New("use ?version= or ?label= rather than a ':' selector in the parameter name")
	}
	return nil
}

// SecretsManager resolves aws-secrets:// references.
type SecretsManager struct{ clients Clients }

// NewSecretsManager returns a Secrets Manager backend.
func NewSecretsManager(c Clients) *SecretsManager { return &SecretsManager{clients: c} }

// Fetch implements secrets.Backend.
func (b *SecretsManager) Fetch(ctx context.Context, ref secrets.Ref) (string, error) {
	if err := checkSecretsManagerRef(ref); err != nil {
		return "", err
	}
	cl, err := b.clients.SecretsManager(ctx, arnRegion(ref.Path, "secretsmanager"))
	if err != nil {
		return "", err
	}
	in := &secretsmanager.GetSecretValueInput{SecretId: aws.String(ref.Path)}
	if v := ref.Query.Get("version-stage"); v != "" {
		in.VersionStage = aws.String(v)
	}
	if v := ref.Query.Get("version-id"); v != "" {
		in.VersionId = aws.String(v)
	}
	out, err := cl.GetSecretValue(ctx, in)
	if err != nil {
		return "", describe(err, "secretsmanager:GetSecretValue")
	}
	if out.SecretString == nil {
		return "", errors.New("secret has no string value (binary secrets are not supported)")
	}
	return *out.SecretString, nil
}

// ParameterStore resolves aws-ssm:// references. SecureString parameters
// are decrypted.
type ParameterStore struct{ clients Clients }

// NewParameterStore returns an SSM Parameter Store backend.
func NewParameterStore(c Clients) *ParameterStore { return &ParameterStore{clients: c} }

// Fetch implements secrets.Backend.
func (b *ParameterStore) Fetch(ctx context.Context, ref secrets.Ref) (string, error) {
	if err := checkParameterStoreRef(ref); err != nil {
		return "", err
	}
	cl, err := b.clients.SSM(ctx, arnRegion(ref.Path, "ssm"))
	if err != nil {
		return "", err
	}
	name := ref.Path
	if v := ref.Query.Get("version"); v != "" {
		name += ":" + v
	} else if v := ref.Query.Get("label"); v != "" {
		name += ":" + v
	}
	out, err := cl.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(name), WithDecryption: aws.Bool(true)})
	if err != nil {
		return "", describe(err, "ssm:GetParameter")
	}
	if out.Parameter == nil || out.Parameter.Value == nil {
		return "", errors.New("parameter has no value")
	}
	return *out.Parameter.Value, nil
}

// describe turns an AWS error into a short message that says what to fix.
// AWS errors name the resource and the caller, never the secret's value.
func describe(err error, action string) error {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.ErrorCode() {
	case "ResourceNotFoundException", "ParameterNotFound", "ParameterVersionNotFound":
		return fmt.Errorf("not found (%s)", apiErr.ErrorCode())
	case "AccessDeniedException", "AccessDenied", "UnrecognizedClientException":
		return fmt.Errorf("access denied: the AWS identity needs %s on this secret: %s", action, apiErr.ErrorMessage())
	case "DecryptionFailure", "KMSAccessDeniedException", "InvalidKeyId", "KMSDisabledException", "KMSInvalidStateException":
		return fmt.Errorf("cannot decrypt: the AWS identity needs kms:Decrypt on the secret's KMS key (%s): %s", apiErr.ErrorCode(), apiErr.ErrorMessage())
	}
	return fmt.Errorf("%s failed: %w", action, err)
}
