package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	gooidc "github.com/coreos/go-oidc/v3/oidc"

	"github.com/galaxy-io/modules/identity"
)

// AssertionHeader carries the gateway's signed assertion of the caller, a
// JWT with sub, tenant and, for a service, service.
const AssertionHeader = "X-Forwarded-Assertion"

const (
	// keyTimeout bounds each request for an issuer's keys.
	keyTimeout = 10 * time.Second
	// maxAssertionLifetime bounds how long one assertion may be replayed.
	maxAssertionLifetime = 5 * time.Minute
)

// signingAlgorithms are the algorithms a token may be signed with, all
// asymmetric.
var signingAlgorithms = []string{
	gooidc.RS256, gooidc.RS384, gooidc.RS512,
	gooidc.ES256, gooidc.ES384, gooidc.ES512,
	gooidc.PS256, gooidc.PS384, gooidc.PS512,
	gooidc.EdDSA,
}

// Options configure a Signed authenticator.
type Options struct {
	// Tenant pins the deployment to one gateway tenant and refuses any other.
	// Empty serves whatever tenant an assertion names.
	Tenant string
	// Issuer is the gateway's issuer, which signs AssertionHeader. Required.
	Issuer string
	// IssuerKeys is the URL of the gateway's JWKS. Required.
	IssuerKeys string
	// Audience is the audience every token must carry. Required.
	Audience string
	// ServiceIssuer issues bearer tokens to services that call the app
	// directly, such as a cluster's service account issuer. Optional, and
	// it needs ServiceIssuerKeys, Tenant and Services.
	ServiceIssuer string
	// ServiceIssuerKeys is the URL of the service issuer's JWKS.
	ServiceIssuerKeys string
	// Services are the ServiceIssuer subjects allowed to call, such as
	// system:serviceaccount:<namespace>:<name>. Any workload can ask the
	// issuer for a token, so only these are trusted.
	Services []string
}

// Signed reads callers off assertions the gateway signs, so a request that
// skips the gateway cannot pass as anyone.
type Signed struct {
	tenant   string
	gateway  *gooidc.IDTokenVerifier
	services *gooidc.IDTokenVerifier // nil when no service issuer is set
	allowed  []string
}

var _ identity.Authenticator = (*Signed)(nil)

// NewSigned returns the authenticator. It fetches no keys: each issuer's
// are fetched on first use and again as the issuer rotates them, so the app
// starts while an issuer is down. ctx carries the client that fetches them.
func NewSigned(ctx context.Context, o Options) (*Signed, error) {
	switch {
	case o.Issuer == "" || o.IssuerKeys == "":
		return nil, errors.New("identity/proxy: an issuer and its keys are required")
	case o.Audience == "":
		return nil, errors.New("identity/proxy: an audience is required")
	case o.ServiceIssuer != "" && (o.ServiceIssuerKeys == "" || o.Tenant == "" || len(o.Services) == 0):
		return nil, errors.New("identity/proxy: a service issuer needs its keys, a tenant and services")
	case o.ServiceIssuer == o.Issuer:
		return nil, errors.New("identity/proxy: the issuer and the service issuer must differ")
	}
	// Each verifier keeps this client to refresh its keys, after the request
	// that started the refresh is gone.
	ctx = gooidc.ClientContext(ctx, &http.Client{Timeout: keyTimeout})
	s := &Signed{
		tenant:  o.Tenant,
		allowed: slices.Clone(o.Services),
		gateway: verifier(ctx, o.Issuer, o.IssuerKeys, o.Audience),
	}
	if o.ServiceIssuer != "" {
		s.services = verifier(ctx, o.ServiceIssuer, o.ServiceIssuerKeys, o.Audience)
	}
	return s, nil
}

func verifier(ctx context.Context, issuer, keys, audience string) *gooidc.IDTokenVerifier {
	provider := (&gooidc.ProviderConfig{IssuerURL: issuer, JWKSURL: keys}).NewProvider(ctx)
	return provider.Verifier(&gooidc.Config{ClientID: audience, SupportedSigningAlgs: signingAlgorithms})
}

// Authenticate resolves the caller from the gateway's assertion or, failing
// that, a listed service's bearer token. Unsigned identity headers are
// ignored. A missing or invalid token is Unauthenticated; a tenant other than
// the pinned one is PermissionDenied.
func (s *Signed) Authenticate(ctx context.Context, header http.Header) (identity.Caller, error) {
	if raw := header.Get(AssertionHeader); raw != "" {
		return s.assertion(ctx, raw)
	}
	scheme, raw, _ := strings.Cut(header.Get("Authorization"), " ")
	if s.services != nil && strings.EqualFold(scheme, "Bearer") && raw != "" {
		return s.service(ctx, raw)
	}
	return identity.Caller{}, unauthenticated(errors.New("no assertion"))
}

func (s *Signed) assertion(ctx context.Context, raw string) (identity.Caller, error) {
	token, err := s.gateway.Verify(ctx, raw)
	if err != nil {
		return identity.Caller{}, unauthenticated(err)
	}
	var claims struct {
		Tenant  string `json:"tenant"`
		Service string `json:"service"`
	}
	if err := token.Claims(&claims); err != nil {
		return identity.Caller{}, unauthenticated(err)
	}
	switch {
	case token.IssuedAt.IsZero() || token.Expiry.Sub(token.IssuedAt) > maxAssertionLifetime:
		return identity.Caller{}, unauthenticated(fmt.Errorf("assertion must have iat and live at most %s", maxAssertionLifetime))
	case claims.Tenant == "":
		return identity.Caller{}, unauthenticated(errors.New("assertion has no tenant"))
	case s.tenant != "" && claims.Tenant != s.tenant:
		return identity.Caller{}, connect.NewError(connect.CodePermissionDenied, errors.New("tenant is not served here"))
	case claims.Service != "":
		return identity.Caller{TenantExternalID: claims.Tenant, Service: claims.Service}, nil
	case token.Subject == "":
		return identity.Caller{}, unauthenticated(errors.New("assertion has no subject"))
	}
	return identity.Caller{UserID: token.Subject, TenantExternalID: claims.Tenant}, nil
}

func (s *Signed) service(ctx context.Context, raw string) (identity.Caller, error) {
	token, err := s.services.Verify(ctx, raw)
	if err != nil {
		return identity.Caller{}, unauthenticated(err)
	}
	if !slices.Contains(s.allowed, token.Subject) {
		return identity.Caller{}, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("service %q is not allowed", token.Subject))
	}
	return identity.Caller{TenantExternalID: s.tenant, Service: token.Subject}, nil
}

func unauthenticated(err error) error {
	return connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("identity/proxy: %w", err))
}
