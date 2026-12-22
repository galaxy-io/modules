package latchkey

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect"

	latchkeyv1 "github.com/galaxy-io/latchkey/api/latchkey/v1"

	"github.com/galaxy-io/modules/identity"
	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
)

// TenantService provisions a tenant in Latchkey with its first Admin.
// latchkeyv1connect.TenantServiceClient, such as latchkey.Service.Tenants,
// satisfies it.
type TenantService interface {
	EnsureTenant(context.Context, *connect.Request[latchkeyv1.EnsureTenantRequest]) (*connect.Response[latchkeyv1.EnsureTenantResponse], error)
}

// Roles leave roles to Latchkey, for remote mode. The Latchkey interceptor
// has already checked every request, so nothing is checked again here, and
// the identity provider grants only identity.MemberKey.
type Roles struct {
	// Tenants is called as the app's own service, which owns its domain.
	Tenants TenantService
}

var _ identity.Roles = Roles{}

// RequireAdmin allows everyone the interceptor let through.
func (Roles) RequireAdmin(identity.Caller) error { return nil }

// CanManage is true for everyone, as RequireAdmin allows everyone: Latchkey
// decides who may manage, and refuses the call of someone who may not. The
// UI shows its controls and reports that refusal. False would hide them
// from the tenant's Admins too.
func (Roles) CanManage(identity.Caller) bool { return true }

// Grant is identity.MemberKey, whatever role was asked for.
func (Roles) Grant(authv1.Role) (string, error) { return identity.MemberKey, nil }

// SetRole refuses, since Latchkey holds the roles.
func (Roles) SetRole(authv1.Role) (string, error) {
	return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("roles are managed in Latchkey"))
}

// TenantCreated makes admin the tenant's first Admin in Latchkey.
func (r Roles) TenantCreated(ctx context.Context, admin identity.Caller) error {
	return ensureTenant(ctx, r.Tenants, admin)
}

// Shadow keeps the identity provider's roles, which the app still enforces
// in shadow mode, and provisions each new tenant in Latchkey too, so shadow
// decides as remote would.
type Shadow struct {
	identity.ProviderRoles
	Tenants TenantService
}

var _ identity.Roles = Shadow{}

// TenantCreated provisions the tenant in Latchkey. Shadow mode enforces
// nothing, so a failure is logged and does not stop a sign-up or a boot.
func (s Shadow) TenantCreated(ctx context.Context, admin identity.Caller) error {
	if err := ensureTenant(ctx, s.Tenants, admin); err != nil {
		slog.WarnContext(ctx, "latchkey tenant not provisioned in shadow mode", "tenant", admin.TenantExternalID, "error", err)
	}
	return nil
}

// tenantTimeout bounds TenantCreated's attempts, which boot and sign-up
// wait on.
const tenantTimeout = 10 * time.Second

// ensureTenant makes admin the tenant's first Admin in Latchkey, retrying
// until it succeeds or tenantTimeout passes. A tenant Latchkey already has
// keeps its Admins, so a retry after a response that was lost is a no-op.
func ensureTenant(ctx context.Context, tenants TenantService, admin identity.Caller) error {
	ctx, cancel := context.WithTimeout(ctx, tenantTimeout)
	defer cancel()
	req := &latchkeyv1.EnsureTenantRequest{Tenant: admin.TenantExternalID, FirstAdmin: Subject(admin)}
	for wait := 100 * time.Millisecond; ; wait *= 2 {
		_, err := tenants.EnsureTenant(ctx, connect.NewRequest(req))
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}
