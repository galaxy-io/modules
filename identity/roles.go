package identity

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
)

// Roles says where a tenant's roles live, for the providers that manage
// members and service accounts. ProviderRoles, the default, keeps them in
// the identity provider's grants. An app that holds roles elsewhere, such
// as in an authorization service, supplies its own and has the provider
// grant only MemberKey.
type Roles interface {
	// RequireAdmin returns PermissionDenied unless c may manage the
	// tenant's members and service accounts.
	RequireAdmin(c Caller) error
	// CanManage is what ListMembers and ListServiceAccounts report as
	// can_manage for c.
	CanManage(c Caller) bool
	// Grant is the key a new member or service account is granted for role.
	// InvalidArgument when the role is needed and missing.
	Grant(role authv1.Role) (string, error)
	// SetRole is the key SetMemberRole grants for role. InvalidArgument when
	// the role is missing, FailedPrecondition when roles are not set here.
	SetRole(role authv1.Role) (string, error)
	// TenantCreated is called once admin, a person or service account who
	// was just granted Grant(ROLE_ADMIN), exists in a tenant, and on every
	// boot for a bootstrap tenant. It must be safe to repeat.
	TenantCreated(ctx context.Context, admin Caller) error
}

// ProviderRoles are the identity provider's Admin, Creator and Viewer
// grants, enforced by the provider itself.
type ProviderRoles struct{}

var _ Roles = ProviderRoles{}

// RequireAdmin allows a caller granted Admin.
func (ProviderRoles) RequireAdmin(c Caller) error {
	if !c.IsAdmin() {
		return connect.NewError(connect.CodePermissionDenied, errors.New("only admins can manage the team"))
	}
	return nil
}

// CanManage reports whether c is an Admin.
func (ProviderRoles) CanManage(c Caller) bool { return c.IsAdmin() }

// Grant is role's key.
func (ProviderRoles) Grant(role authv1.Role) (string, error) {
	key := RoleKey(role)
	if key == "" {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("role is required"))
	}
	return key, nil
}

// SetRole is role's key, as for Grant.
func (r ProviderRoles) SetRole(role authv1.Role) (string, error) { return r.Grant(role) }

// TenantCreated does nothing: the admin's grant is the whole of it.
func (ProviderRoles) TenantCreated(context.Context, Caller) error { return nil }
