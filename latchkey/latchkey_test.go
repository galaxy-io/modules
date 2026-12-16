package latchkey

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/galaxy-io/latchkey"
	latchkeyv1 "github.com/galaxy-io/latchkey/api/latchkey/v1"

	"github.com/galaxy-io/modules/identity"
	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
)

func TestSubject(t *testing.T) {
	user, service := latchkeyv1.SubjectType_SUBJECT_TYPE_USER, latchkeyv1.SubjectType_SUBJECT_TYPE_SERVICE
	for name, tc := range map[string]struct {
		caller identity.Caller
		typ    latchkeyv1.SubjectType
		id     string
	}{
		"person":          {identity.Caller{UserID: "u1"}, user, "u1"},
		"service account": {identity.Caller{UserID: "m1", Machine: true}, service, "m1"},
		"trusted service": {identity.Caller{UserID: "ignored", Service: "gateway"}, service, "gateway"},
	} {
		if s := Subject(tc.caller); s.GetType() != tc.typ || s.GetId() != tc.id {
			t.Errorf("%s: Subject = %v", name, s)
		}
	}
}

func TestCaller(t *testing.T) {
	if _, _, ok := Caller(t.Context()); ok {
		t.Error("a request with no caller has one")
	}
	ctx := identity.WithCaller(t.Context(), identity.Caller{UserID: "u1"})
	if _, _, ok := Caller(ctx); ok {
		t.Error("a caller with no provider tenant has one")
	}
	ctx = identity.WithCaller(t.Context(), identity.Caller{UserID: "u1", TenantExternalID: "org", Tenant: "t1"})
	tenant, subject, ok := Caller(ctx)
	if !ok || tenant != "org" || subject.GetId() != "u1" {
		t.Errorf("Caller = %q, %v, %v, want the provider's tenant org and u1", tenant, subject, ok)
	}
}

func TestRegistrationVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.4.2":       "1.4.2",
		"v1.4.2":      "v1.4.2",
		"v1.4.2-rc.1": "v1.4.2-rc.1",
		"v1.4":        "0.0.0",
		"1.4.2+build": "0.0.0",
		"dev":         "0.0.0",
		"":            "0.0.0",
	} {
		if got := RegistrationVersion(in); got != want {
			t.Errorf("RegistrationVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

type tenants struct {
	got   []*latchkeyv1.EnsureTenantRequest
	fails int // calls that fail before one succeeds, -1 for every call
}

func (f *tenants) EnsureTenant(_ context.Context, req *connect.Request[latchkeyv1.EnsureTenantRequest]) (*connect.Response[latchkeyv1.EnsureTenantResponse], error) {
	f.got = append(f.got, req.Msg)
	if f.fails != 0 {
		f.fails--
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	}
	return connect.NewResponse(&latchkeyv1.EnsureTenantResponse{}), nil
}

// With Latchkey the identity provider only lets people in: every grant is
// member, nothing is checked here, roles are not set here and a new
// tenant's first admin becomes its Admin in Latchkey.
func TestRoles(t *testing.T) {
	f := &tenants{}
	r := Roles{Tenants: f}
	viewer := identity.Caller{Roles: []authv1.Role{authv1.Role_ROLE_VIEWER}}
	if r.RequireAdmin(viewer) != nil {
		t.Error("RequireAdmin checked what the interceptor already did")
	}
	if r.CanManage(identity.Caller{Roles: []authv1.Role{authv1.Role_ROLE_ADMIN}}) {
		t.Error("CanManage = true, but the UI asks CallCheckService")
	}
	for _, role := range []authv1.Role{authv1.Role_ROLE_UNSPECIFIED, authv1.Role_ROLE_ADMIN, authv1.Role_ROLE_VIEWER} {
		if key, err := r.Grant(role); key != identity.MemberKey || err != nil {
			t.Errorf("Grant(%v) = %q, %v, want member", role, key, err)
		}
	}
	if _, err := r.SetRole(authv1.Role_ROLE_ADMIN); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("SetRole: %v, want FailedPrecondition", err)
	}

	if err := r.TenantCreated(t.Context(), identity.Caller{TenantExternalID: "acme", UserID: "u1"}); err != nil {
		t.Fatal(err)
	}
	if err := r.TenantCreated(t.Context(), identity.Caller{TenantExternalID: "acme", UserID: "m1", Machine: true}); err != nil {
		t.Fatal(err)
	}
	want := []string{"acme user u1", "acme service m1"}
	if len(f.got) != len(want) {
		t.Fatalf("%d EnsureTenant calls, want %d", len(f.got), len(want))
	}
	for i, req := range f.got {
		got := req.GetTenant() + " " + map[latchkeyv1.SubjectType]string{
			latchkeyv1.SubjectType_SUBJECT_TYPE_USER:    "user",
			latchkeyv1.SubjectType_SUBJECT_TYPE_SERVICE: "service",
		}[req.GetFirstAdmin().GetType()] + " " + req.GetFirstAdmin().GetId()
		if got != want[i] {
			t.Errorf("EnsureTenant %d = %s, want %v", i, got, want)
		}
	}
}

// A failed EnsureTenant is retried with the same first admin, so a response
// lost after Latchkey committed ends as a no-op, until the deadline.
func TestRolesRetryTenantCreated(t *testing.T) {
	f := &tenants{fails: 2}
	r := Roles{Tenants: f}
	if err := r.TenantCreated(t.Context(), identity.Caller{TenantExternalID: "acme", UserID: "u1"}); err != nil {
		t.Fatalf("TenantCreated after two failures: %v", err)
	}
	if len(f.got) != 3 || f.got[0].GetFirstAdmin().GetId() != "u1" || f.got[2].GetFirstAdmin().GetId() != "u1" {
		t.Errorf("attempts = %v, want three for u1", f.got)
	}

	r = Roles{Tenants: &tenants{fails: -1}}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := r.TenantCreated(ctx, identity.Caller{TenantExternalID: "acme", UserID: "u1"}); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("TenantCreated against a Latchkey that stays down: %v, want the last failure", err)
	}
}

// In shadow mode the provider keeps the roles and Latchkey gets the tenant,
// so shadow decides as remote would.
func TestShadow(t *testing.T) {
	f := &tenants{}
	s := Shadow{Tenants: f}
	if key, err := s.Grant(authv1.Role_ROLE_ADMIN); key != "admin" || err != nil {
		t.Errorf("Grant(Admin) = %q, %v, want the provider's admin key", key, err)
	}
	if connect.CodeOf(s.RequireAdmin(identity.Caller{})) != connect.CodePermissionDenied {
		t.Error("shadow let a non-admin manage the team")
	}
	if err := s.TenantCreated(t.Context(), identity.Caller{TenantExternalID: "acme", UserID: "u1"}); err != nil || len(f.got) != 1 || f.got[0].GetTenant() != "acme" {
		t.Errorf("TenantCreated = %v, %d EnsureTenant calls, want acme provisioned", err, len(f.got))
	}
	// Shadow enforces nothing, so a Latchkey that stays down fails no boot.
	down := Shadow{Tenants: &tenants{fails: -1}}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := down.TenantCreated(ctx, identity.Caller{TenantExternalID: "acme", UserID: "u1"}); err != nil {
		t.Errorf("TenantCreated with Latchkey down = %v, want nil", err)
	}
}

// registration is a Registration for one annotated service, as an app's
// would be.
func registration(t *testing.T) *latchkey.Registration {
	t.Helper()
	svc := &descriptorpb.ServiceDescriptorProto{Name: proto.String("Things"), Options: &descriptorpb.ServiceOptions{}}
	proto.SetExtension(svc.Options, latchkeyv1.E_Kind, []*latchkeyv1.Kind{{
		Name: "app.thing", Actions: []latchkeyv1.Action{latchkeyv1.Action_ACTION_READ}, ResourceScoped: true,
	}})
	opts := &descriptorpb.MethodOptions{}
	proto.SetExtension(opts, latchkeyv1.E_Requires, []*latchkeyv1.Requirement{{Action: latchkeyv1.Action_ACTION_READ}})
	svc.Method = []*descriptorpb.MethodDescriptorProto{{
		Name: proto.String("Get"), InputType: proto.String(".latchkey.v1.CheckRequest"),
		OutputType: proto.String(".latchkey.v1.CheckResponse"), Options: opts,
	}}
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: proto.String("app/v1/things.proto"), Package: proto.String("app.v1"), Syntax: proto.String("proto3"),
		Dependency: []string{"latchkey/v1/authorization.proto"},
		Service:    []*descriptorpb.ServiceDescriptorProto{svc},
	}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := latchkey.NewRegistration("app", "1.0.0", []protoreflect.ServiceDescriptor{fd.Services().Get(0)})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestFromEnv(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := registration(t)
	for name, tc := range map[string]struct {
		env      map[string]string
		identity bool
		mode     latchkey.Mode
		roles    string // provider, shadow or latchkey
		err      string // part of the error, when it fails
	}{
		"no identity provider": {env: map[string]string{}, mode: latchkey.ModeOff, roles: "provider"},
		"off":                  {env: map[string]string{"LATCHKEY_MODE": "off"}, identity: true, mode: latchkey.ModeOff, roles: "provider"},
		// Latchkey's rule: a missing mode never turns enforcement off.
		"unset with an identity provider": {env: map[string]string{}, identity: true, err: "LATCHKEY_MODE"},
		"embedded":                        {env: map[string]string{"LATCHKEY_MODE": "embedded"}, identity: true, err: "embedded"},
		"remote with no token": {
			env: map[string]string{"LATCHKEY_MODE": "remote", "LATCHKEY_ADDR": "http://latchkey"}, identity: true, err: "LATCHKEY_TOKEN_FILE",
		},
		"shadow keeps the provider's roles and provisions tenants": {
			env:      map[string]string{"LATCHKEY_MODE": "shadow", "LATCHKEY_ADDR": "http://latchkey", "LATCHKEY_TOKEN_FILE": token},
			identity: true, mode: latchkey.ModeShadow, roles: "shadow",
		},
		"remote moves roles to Latchkey": {
			env:      map[string]string{"LATCHKEY_MODE": "remote", "LATCHKEY_ADDR": "http://latchkey", "LATCHKEY_TOKEN_FILE": token},
			identity: true, mode: latchkey.ModeRemote, roles: "latchkey",
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := FromEnv(reg, func(k string) string { return tc.env[k] }, tc.identity)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("FromEnv: %v, want an error naming %s", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var roles string
			switch r := a.Roles.(type) {
			case identity.ProviderRoles:
				roles = "provider"
			case Shadow:
				roles = "shadow"
				if r.Tenants == nil {
					t.Error("shadow provisions nowhere")
				}
			case Roles:
				roles = "latchkey"
				if r.Tenants == nil {
					t.Error("remote provisions nowhere")
				}
			}
			if a.Mode != tc.mode || roles != tc.roles {
				t.Errorf("mode %v, roles %s, want %v and %s", a.Mode, roles, tc.mode, tc.roles)
			}
		})
	}
}

func TestStartOff(t *testing.T) {
	a, err := FromEnv(registration(t), func(string) string { return "" }, false)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := a.Start(t.Context())
	if err != nil || ic == nil {
		t.Fatalf("Start = %v, %v", ic, err)
	}
	if err := a.Ready(t.Context()); err != nil {
		t.Errorf("Ready in off mode: %v", err)
	}
}
