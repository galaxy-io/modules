package identity

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"connectrpc.com/connect"

	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
	"github.com/galaxy-io/modules/identity/auth/v1/authv1connect"
)

// publicProcedures are the AuthService calls a client makes before it has
// credentials, so the interceptor lets them through unauthenticated.
var publicProcedures = map[string]bool{
	authv1connect.AuthServiceGetAuthConfigProcedure: true,
	authv1connect.AuthServiceLoginProcedure:         true,
	authv1connect.AuthServiceGetTokenProcedure:      true,
	authv1connect.AuthServiceLogoutProcedure:        true,
	authv1connect.AuthServiceRegisterProcedure:      true,
	authv1connect.AuthServiceAcceptInviteProcedure:  true,
}

// Directory maps a provider's ids onto the app's own rows. The app owns the
// schema; the interceptor calls it the first time it sees a tenant or user
// and caches the answer for the life of the process.
type Directory interface {
	// ResolveTenant returns the app's id for the provider's tenant
	// externalID, creating its row on first sight. name is the provider's
	// display name for it, when it has one.
	ResolveTenant(ctx context.Context, externalID, name string) (string, error)
	// EnsureUser returns the app's id for the provider's userID within
	// tenant, creating its row on first sight.
	EnsureUser(ctx context.Context, tenant, userID string) (string, error)
}

// Interceptor authenticates every RPC except the public AuthService ones,
// resolves the caller's tenant and user through a Directory, and puts the
// caller on the context. With no Authenticator every request runs in the
// default tenant. It wraps plain HTTP handlers with Handler.
type Interceptor struct {
	auth          Authenticator
	dir           Directory
	defaultTenant string
	errors        *connect.ErrorWriter

	tenants sync.Map // provider tenant id -> app tenant id
	users   sync.Map // userKey -> app user id
}

type userKey struct{ tenant, userID string }

var _ connect.Interceptor = (*Interceptor)(nil)

// NewInterceptor returns an Interceptor. auth may be nil, which turns
// authentication off and places every request in defaultTenant; dir is then
// never called.
func NewInterceptor(auth Authenticator, dir Directory, defaultTenant string) *Interceptor {
	return &Interceptor{auth: auth, dir: dir, defaultTenant: defaultTenant, errors: connect.NewErrorWriter()}
}

// WrapUnary authenticates a unary call before next runs it.
func (i *Interceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		ctx, err := i.authenticate(ctx, req.Spec().Procedure, req.Header())
		if err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

// WrapStreamingHandler authenticates a stream before next serves it.
func (i *Interceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		ctx, err := i.authenticate(ctx, conn.Spec().Procedure, conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

// WrapStreamingClient leaves client streams alone: a server makes none.
func (i *Interceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// Handler authenticates requests to next as it does calls to procedure,
// answering failures the way a Connect handler would.
func (i *Interceptor) Handler(procedure string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := i.authenticate(r.Context(), procedure, r.Header)
		if err != nil {
			_ = i.errors.Write(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (i *Interceptor) authenticate(ctx context.Context, procedure string, header http.Header) (context.Context, error) {
	if i.auth == nil {
		return WithTenant(ctx, i.defaultTenant), nil
	}
	if publicProcedures[procedure] {
		return ctx, nil
	}
	caller, err := i.auth.Authenticate(ctx, header)
	if err != nil {
		// A provider that says why, such as an outage, keeps its code;
		// anything else is a rejected credential.
		if _, ok := errors.AsType[*connect.Error](err); ok {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}
	if caller.TenantExternalID == "" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("token carries no tenant"))
	}
	tenant, ok := i.tenants.Load(caller.TenantExternalID)
	if !ok {
		resolved, err := i.dir.ResolveTenant(ctx, caller.TenantExternalID, caller.TenantName)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		tenant, _ = i.tenants.LoadOrStore(caller.TenantExternalID, resolved)
	}
	caller.Tenant = tenant.(string)
	// A service acts on its own behalf and has no user row.
	if caller.Service != "" {
		return WithCaller(ctx, caller), nil
	}
	key := userKey{caller.Tenant, caller.UserID}
	id, ok := i.users.Load(key)
	if !ok {
		minted, err := i.dir.EnsureUser(ctx, caller.Tenant, caller.UserID)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		id, _ = i.users.LoadOrStore(key, minted)
	}
	caller.ID = id.(string)
	return WithCaller(ctx, caller), nil
}

// RequireTenant returns the tenant the Interceptor placed on ctx. Its
// absence is an authentication failure: authenticated requests carry their
// caller's tenant and, with authentication off, every request carries the
// default tenant.
func RequireTenant(ctx context.Context) (string, error) {
	tenant, ok := TenantFrom(ctx)
	if !ok {
		return "", connect.NewError(connect.CodeUnauthenticated, errors.New("request tenant is unavailable"))
	}
	return tenant, nil
}

// AuthHandler serves AuthService for a: the provider itself when it has a
// login of its own, and otherwise a config with no issuer, so the UI renders
// without a session since people sign in upstream or not at all. Every
// other RPC is then unimplemented. a may be nil.
func AuthHandler(a Authenticator) authv1connect.AuthServiceHandler {
	if p, ok := a.(Provider); ok {
		return p
	}
	return noLogin{}
}

type noLogin struct {
	authv1connect.UnimplementedAuthServiceHandler
}

func (noLogin) GetAuthConfig(context.Context, *connect.Request[authv1.GetAuthConfigRequest]) (*connect.Response[authv1.GetAuthConfigResponse], error) {
	return connect.NewResponse(&authv1.GetAuthConfigResponse{}), nil
}
