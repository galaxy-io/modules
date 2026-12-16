package identity

import (
	"slices"
	"testing"

	"connectrpc.com/connect"

	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
)

func TestGranted(t *testing.T) {
	for name, tc := range map[string]struct {
		keys   []string
		roles  []authv1.Role
		signIn bool
	}{
		"nothing":        {},
		"a stranger key": {keys: []string{"owner"}},
		"a role":         {keys: []string{"viewer"}, roles: []authv1.Role{authv1.Role_ROLE_VIEWER}, signIn: true},
		"member alone":   {keys: []string{MemberKey}, signIn: true},
		"member and a role": {
			keys: []string{MemberKey, "admin"}, roles: []authv1.Role{authv1.Role_ROLE_ADMIN}, signIn: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			roles, signIn := Granted(tc.keys)
			if !slices.Equal(roles, tc.roles) || signIn != tc.signIn {
				t.Errorf("Granted(%v) = %v, %v, want %v, %v", tc.keys, roles, signIn, tc.roles, tc.signIn)
			}
		})
	}
}

func TestGrantKeys(t *testing.T) {
	if keys := GrantKeys(); !slices.Equal(keys, append(RoleKeys(), MemberKey)) {
		t.Errorf("GrantKeys() = %v", keys)
	}
}

func TestProviderRoles(t *testing.T) {
	var r ProviderRoles
	admin := Caller{Roles: []authv1.Role{authv1.Role_ROLE_ADMIN}}
	viewer := Caller{Roles: []authv1.Role{authv1.Role_ROLE_VIEWER}}
	if r.RequireAdmin(admin) != nil || !r.CanManage(admin) {
		t.Error("an Admin may not manage the team")
	}
	if connect.CodeOf(r.RequireAdmin(viewer)) != connect.CodePermissionDenied || r.CanManage(viewer) {
		t.Error("a Viewer may manage the team")
	}
	if key, err := r.Grant(authv1.Role_ROLE_CREATOR); key != "creator" || err != nil {
		t.Errorf("Grant(Creator) = %q, %v", key, err)
	}
	if _, err := r.Grant(authv1.Role_ROLE_UNSPECIFIED); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("Grant with no role: %v, want InvalidArgument", err)
	}
	if key, err := r.SetRole(authv1.Role_ROLE_VIEWER); key != "viewer" || err != nil {
		t.Errorf("SetRole(Viewer) = %q, %v", key, err)
	}
	if err := r.TenantCreated(t.Context(), admin); err != nil {
		t.Errorf("TenantCreated: %v", err)
	}
}
