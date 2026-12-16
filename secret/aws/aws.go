// Package aws implements secret.Secrets backed by AWS Secrets Manager.
//
// A secret reference maps directly to a Secrets Manager secret name. Both the
// plaintext value and its metadata are preserved by storing a JSON envelope in
// the secret's SecretString field, so Read/Write/Delete round-trip the full
// secret.Secret the way the env and postgres providers do.
package aws

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/galaxy-io/modules/secret"
)

var _ secret.Secrets = (*Provider)(nil)

// API is the subset of the Secrets Manager client the provider uses. It is
// satisfied by *secretsmanager.Client and is exported so callers can inject a
// fake in tests.
type API interface {
	GetSecretValue(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
	CreateSecret(ctx context.Context, params *secretsmanager.CreateSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error)
	PutSecretValue(ctx context.Context, params *secretsmanager.PutSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.PutSecretValueOutput, error)
	DeleteSecret(ctx context.Context, params *secretsmanager.DeleteSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error)
}

// Provider stores secrets in AWS Secrets Manager.
type Provider struct {
	client API
	scope  secret.Scope
	prefix string
}

// Option configures a Provider.
type Option func(*Provider)

// WithPrefix replaces the scope's root segment at the root of every
// Secrets Manager name. A slash always separates the prefix from the rest of
// the name, so a trailing one is trimmed.
func WithPrefix(prefix string) Option { return func(p *Provider) { p.prefix = prefix } }

// New constructs a provider from an explicit Secrets Manager API. Use this to
// inject a preconfigured client (custom region, credentials, or a test fake).
// scope names the refs the app mints for tenants.
func New(client API, scope secret.Scope, opts ...Option) (*Provider, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	p := &Provider{client: client, scope: scope}
	for _, opt := range opts {
		opt(p)
	}
	p.prefix = strings.TrimRight(p.prefix, "/")
	return p, nil
}

// NewFromConfig loads the default AWS config chain (env, shared config,
// IAM role) and returns a Secrets Manager–backed provider. Fails fast when
// no region is configured.
func NewFromConfig(ctx context.Context, scope secret.Scope, opts ...Option) (*Provider, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("secret/aws: load config: %w", err)
	}
	if cfg.Region == "" {
		return nil, errors.New("secret/aws: no region configured (set AWS_REGION)")
	}
	return New(secretsmanager.NewFromConfig(cfg), scope, opts...)
}

// Name returns the provider identifier.
func (p *Provider) Name() string { return "aws-secrets-manager" }

// envelope is the JSON stored as the secret's SecretString so both value and
// metadata survive a round trip.
type envelope struct {
	Value []byte            `json:"value"`
	Meta  map[string]string `json:"meta,omitempty"`
	// Tenant owns a secret saved under a scoped ref. Read refuses the
	// secret for any ref outside that tenant's namespace.
	Tenant string `json:"tenant,omitempty"`
}

// owner is the tenant Read expects a saved secret's ref to be scoped to:
// the one the provider recorded or, on a secret saved before it recorded
// one, the "tenant" metadata filament's server stored. Empty for a secret
// with no owner, such as an operator's env-style one.
func (e envelope) owner() string { return cmp.Or(e.Tenant, e.Meta["tenant"]) }

// name maps a ref to its Secrets Manager name. Scoped refs swap their root
// segment for the prefix; any other ref is nested
// under the prefix when one is set and used verbatim otherwise.
func (p *Provider) name(ref string) string {
	rest, scoped := strings.CutPrefix(ref, p.scope.Prefix)
	switch {
	case scoped:
		return cmp.Or(p.prefix, p.scope.Root()) + "/" + rest
	case p.prefix != "":
		return p.prefix + "/" + ref
	}
	return ref
}

// Read fetches and decodes the current secret at ref.
func (p *Provider) Read(ctx context.Context, ref string) (secret.Secret, error) {
	name := p.name(ref)
	input := &secretsmanager.GetSecretValueInput{SecretId: aws.String(name)}
	out, err := p.client.GetSecretValue(ctx, input)
	if err != nil {
		// Scheduled-for-deletion secrets surface as InvalidRequestException.
		var notFound *smtypes.ResourceNotFoundException
		var invalid *smtypes.InvalidRequestException
		if errors.As(err, &notFound) || errors.As(err, &invalid) {
			return secret.Secret{}, fmt.Errorf("secret/aws: read %q: %w", ref, secret.ErrNotFound)
		}
		return secret.Secret{}, fmt.Errorf("secret/aws: read %q: %w", ref, err)
	}
	var raw []byte
	switch {
	case out.SecretString != nil:
		raw = []byte(*out.SecretString)
	case out.SecretBinary != nil:
		raw = out.SecretBinary
	default:
		return secret.Secret{}, fmt.Errorf("secret/aws: read %q: empty secret", ref)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return secret.Secret{}, fmt.Errorf("secret/aws: read %q: decode: %w", ref, err)
	}
	// Unknown keys are ignored, so foreign secrets decode to a nil Value.
	if env.Value == nil {
		return secret.Secret{}, fmt.Errorf("secret/aws: read %q: not a managed envelope", ref)
	}
	// name maps other refs onto the same Secrets Manager secret (an unscoped
	// ref under a prefix, or an ARN), so a tenant's secret is only returned
	// for a ref in that tenant's namespace.
	if want := env.owner(); want != "" {
		if owner, scoped, err := p.scope.Owner(ref); err != nil || !scoped || owner != want {
			return secret.Secret{}, fmt.Errorf("secret/aws: read %q: %w", ref, ErrRefMismatch)
		}
	}
	return secret.Secret{Value: env.Value, Meta: env.Meta}, nil
}

// Write creates the secret if absent, otherwise stores a new version.
func (p *Provider) Write(ctx context.Context, ref string, s secret.Secret) error {
	return p.write(ctx, ref, s, true)
}

// RotateSecret appends a version under the existing name, never creating a secret.
func (p *Provider) RotateSecret(ctx context.Context, ref string, s secret.Secret) error {
	if s.Tenant == "" {
		return errors.New("secret/aws: tenant is required")
	}
	if err := p.scope.Check(ref, s.Tenant); err != nil {
		return err
	}
	return p.write(ctx, ref, s, false)
}

func (p *Provider) write(ctx context.Context, ref string, s secret.Secret, create bool) error {
	name := p.name(ref)
	env := envelope{Value: s.Value, Meta: s.Meta}
	if owner, scoped, err := p.scope.Owner(ref); err != nil {
		return err
	} else if scoped {
		env.Tenant = owner
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("secret/aws: encode: %w", err)
	}
	token := fmt.Sprintf("%x", rand.Text())
	put := func() error {
		_, err := p.client.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{SecretId: aws.String(name), SecretString: aws.String(string(raw)), ClientRequestToken: aws.String(token)})
		if err != nil {
			return err
		}
		return nil
	}
	err = put()
	if err == nil {
		return nil
	}
	var notFound *smtypes.ResourceNotFoundException
	if errors.As(err, &notFound) && !create {
		return fmt.Errorf("secret/aws: rotate %q: %w", ref, secret.ErrNotFound)
	}
	if !errors.As(err, &notFound) {
		return fmt.Errorf("secret/aws: write %q: %w", ref, err)
	}
	_, err = p.client.CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: aws.String(name), SecretString: aws.String(string(raw)), ClientRequestToken: aws.String(token)})
	if err != nil {
		var exists *smtypes.ResourceExistsException
		if errors.As(err, &exists) {
			return put()
		}
		return fmt.Errorf("secret/aws: create %q: %w", ref, err)
	}
	return nil
}

// ErrRefMismatch is returned by Read when a ref reaches a tenant's secret
// that was saved under a different ref.
var ErrRefMismatch = errors.New("secret/aws: ref does not match the saved secret")

// ErrUnmanaged is returned by Delete for a secret the provider cannot prove
// it manages.
var ErrUnmanaged = errors.New("secret/aws: refusing to delete an unmanaged secret")

// Delete schedules the secret at ref for deletion using Secrets Manager's
// default recovery window; deleting a missing ref is a no-op. Only scoped
// refs are deleted; any other ref returns ErrUnmanaged, since under a prefix
// it could name a tenant's secret.
func (p *Provider) Delete(ctx context.Context, ref string) error {
	if !strings.HasPrefix(ref, p.scope.Prefix) {
		return fmt.Errorf("delete %q: %w", ref, ErrUnmanaged)
	}
	_, err := p.client.DeleteSecret(ctx, &secretsmanager.DeleteSecretInput{
		SecretId: aws.String(p.name(ref)),
	})
	if err != nil {
		var notFound *smtypes.ResourceNotFoundException
		if errors.As(err, &notFound) {
			return nil
		}
		return fmt.Errorf("secret/aws: delete %q: %w", ref, err)
	}
	return nil
}
