// Package proxy trusts the identity an authenticating gateway in front of an
// app vouches for in a signed assertion, so a request that skips the gateway
// cannot pass as anyone. Services that call the app directly can present a
// workload token instead. Sign-in, members and service accounts live
// upstream, so this is an Authenticator and not a Provider.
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

// AssertionHeader is where the gateway puts its assertion unless Options.Header
// names another, such as Cf-Access-Jwt-Assertion or X-Goog-Iap-Jwt-Assertion.
const AssertionHeader = "X-Forwarded-Assertion"

const (
	// keyTimeout bounds each request for an issuer's keys.
	keyTimeout = 10 * time.Second
	// defaultMaxLifetime bounds how long one assertion may be replayed.
	defaultMaxLifetime = 5 * time.Minute
)

// signingAlgorithms are the algorithms a token may be signed with, all
// asymmetric.
var signingAlgorithms = []string{
	gooidc.RS256, gooidc.RS384, gooidc.RS512,
	gooidc.ES256, gooidc.ES384, gooidc.ES512,
	gooidc.PS256, gooidc.PS384, gooidc.PS512,
	gooidc.EdDSA,
}

// Issuer names a token issuer and the URL of its JWKS.
type Issuer struct {
	URL  string
	Keys string
}

// Options configure an Authenticator.
type Options struct {
	// Gateway signs the assertions. Required.
	Gateway Issuer
	// Audience is the audience every token must carry. Required.
	Audience string
	// Header carries the assertion; empty means AssertionHeader.
	Header string
	// Tenant pins the deployment to one tenant and refuses any other. An
	// assertion without a tenant claim gets it. Empty serves whatever tenant
	// an assertion names.
	Tenant string
	// Procedures requires each assertion's rpc claim to name the procedure
	// being called, so one assertion cannot be replayed against another.
	Procedures bool
	// MaxLifetime bounds the span from an assertion's iat to its exp; zero
	// means five minutes. A gateway minting session-long tokens needs more,
	// and a negative value accepts any lifetime without requiring iat.
	MaxLifetime time.Duration
	// Services lets workloads call the app directly with a bearer token.
	// Optional; it needs Tenant.
	Services *Services
}

// Services trusts bearer tokens a workload issuer, such as a cluster's
// service account issuer, mints for listed subjects.
type Services struct {
	Issuer Issuer
	// Allowed are the subjects that may call, such as
	// system:serviceaccount:<namespace>:<name>. Any workload can ask the
	// issuer for a token, so only these are trusted. Required.
	Allowed []string
}

// Authenticator reads callers off gateway assertions and listed workloads'
// tokens.
type Authenticator struct {
	header      string
	tenant      string
	procedures  bool
	maxLifetime time.Duration // negative for no bound
	gateway     *gooidc.IDTokenVerifier
	services    *gooidc.IDTokenVerifier // nil without Services
	allowed     []string
}

var _ identity.Authenticator = (*Authenticator)(nil)

// New returns an Authenticator. It fetches no keys: each issuer's are fetched
// on first use and again as the issuer rotates them, so the app starts while
// an issuer is down. ctx carries the client that fetches them.
func New(ctx context.Context, o Options) (*Authenticator, error) {
	switch {
	case o.Gateway.URL == "" || o.Gateway.Keys == "":
		return nil, errors.New("identity/proxy: a gateway issuer and its keys are required")
	case o.Audience == "":
		return nil, errors.New("identity/proxy: an audience is required")
	case o.Services != nil && (o.Services.Issuer.URL == "" || o.Services.Issuer.Keys == "" || len(o.Services.Allowed) == 0):
		return nil, errors.New("identity/proxy: services need an issuer, its keys and allowed subjects")
	case o.Services != nil && o.Tenant == "":
		return nil, errors.New("identity/proxy: services need a pinned tenant")
	case o.Services != nil && o.Services.Issuer.URL == o.Gateway.URL:
		return nil, errors.New("identity/proxy: the gateway and the services issuer must differ")
	}
	// Each verifier keeps this client to refresh its keys, after the request
	// that started the refresh is gone.
	ctx = gooidc.ClientContext(ctx, &http.Client{Timeout: keyTimeout})
	a := &Authenticator{
		header:      o.Header,
		tenant:      o.Tenant,
		procedures:  o.Procedures,
		maxLifetime: o.MaxLifetime,
		gateway:     verifier(ctx, o.Gateway, o.Audience),
	}
	if a.header == "" {
		a.header = AssertionHeader
	}
	if a.maxLifetime == 0 {
		a.maxLifetime = defaultMaxLifetime
	}
	if o.Services != nil {
		a.services = verifier(ctx, o.Services.Issuer, o.Audience)
		a.allowed = slices.Clone(o.Services.Allowed)
	}
	return a, nil
}

func verifier(ctx context.Context, issuer Issuer, audience string) *gooidc.IDTokenVerifier {
	provider := (&gooidc.ProviderConfig{IssuerURL: issuer.URL, JWKSURL: issuer.Keys}).NewProvider(ctx)
	return provider.Verifier(&gooidc.Config{ClientID: audience, SupportedSigningAlgs: signingAlgorithms})
}

type procedureKey struct{}

// WithProcedure names the procedure a request calls, for routes Connect does
// not serve. Connect handlers need not set it.
func WithProcedure(ctx context.Context, procedure string) context.Context {
	return context.WithValue(ctx, procedureKey{}, procedure)
}

func procedureOf(ctx context.Context) string {
	if p, ok := ctx.Value(procedureKey{}).(string); ok {
		return p
	}
	if info, ok := connect.CallInfoForHandlerContext(ctx); ok {
		return info.Spec().Procedure
	}
	return ""
}

// Authenticate resolves the caller from the gateway's assertion or, failing
// that, a listed workload's bearer token. A missing or invalid token is
// Unauthenticated; a tenant other than the pinned one, or an unlisted
// workload, is PermissionDenied.
func (a *Authenticator) Authenticate(ctx context.Context, header http.Header) (identity.Caller, error) {
	if raw := header.Get(a.header); raw != "" {
		return a.assertion(ctx, raw)
	}
	scheme, raw, _ := strings.Cut(header.Get("Authorization"), " ")
	if a.services != nil && strings.EqualFold(scheme, "Bearer") && raw != "" {
		return a.service(ctx, raw)
	}
	return identity.Caller{}, unauthenticated(errors.New("no assertion"))
}

func (a *Authenticator) assertion(ctx context.Context, raw string) (identity.Caller, error) {
	token, err := a.gateway.Verify(ctx, raw)
	if err != nil {
		return identity.Caller{}, unauthenticated(err)
	}
	var claims struct {
		Tenant    string `json:"tenant"`
		Service   string `json:"service"`
		Procedure string `json:"rpc"`
	}
	if err := token.Claims(&claims); err != nil {
		return identity.Caller{}, unauthenticated(err)
	}
	if claims.Tenant == "" {
		claims.Tenant = a.tenant
	}
	switch {
	case a.maxLifetime > 0 && (token.IssuedAt.IsZero() || token.Expiry.Sub(token.IssuedAt) > a.maxLifetime):
		return identity.Caller{}, unauthenticated(fmt.Errorf("assertion must have iat and live at most %s", a.maxLifetime))
	case a.procedures && (claims.Procedure == "" || claims.Procedure != procedureOf(ctx)):
		return identity.Caller{}, unauthenticated(errors.New("assertion is for another procedure"))
	case claims.Tenant == "":
		return identity.Caller{}, unauthenticated(errors.New("assertion has no tenant"))
	case a.tenant != "" && claims.Tenant != a.tenant:
		return identity.Caller{}, connect.NewError(connect.CodePermissionDenied, errors.New("tenant is not served here"))
	case claims.Service != "":
		return identity.Caller{TenantExternalID: claims.Tenant, Service: claims.Service}, nil
	case token.Subject == "":
		return identity.Caller{}, unauthenticated(errors.New("assertion has no subject"))
	}
	return identity.Caller{UserID: token.Subject, TenantExternalID: claims.Tenant}, nil
}

func (a *Authenticator) service(ctx context.Context, raw string) (identity.Caller, error) {
	token, err := a.services.Verify(ctx, raw)
	if err != nil {
		return identity.Caller{}, unauthenticated(err)
	}
	if !slices.Contains(a.allowed, token.Subject) {
		return identity.Caller{}, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("service %q is not allowed", token.Subject))
	}
	return identity.Caller{TenantExternalID: a.tenant, Service: token.Subject}, nil
}

func unauthenticated(err error) error {
	return connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("identity/proxy: %w", err))
}
