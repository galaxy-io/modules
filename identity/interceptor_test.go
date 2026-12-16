package identity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"

	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
	"github.com/galaxy-io/modules/identity/auth/v1/authv1connect"
)

type fakeAuth struct {
	caller Caller
	err    error
}

func (f fakeAuth) Authenticate(context.Context, http.Header) (Caller, error) { return f.caller, f.err }

type fakeDir struct {
	tenants, users int
	err            error
}

func (d *fakeDir) ResolveTenant(_ context.Context, externalID, _ string) (string, error) {
	d.tenants++
	return "t-" + externalID, d.err
}

func (d *fakeDir) EnsureUser(_ context.Context, tenant, userID string) (string, error) {
	d.users++
	return tenant + "/u-" + userID, d.err
}

const procedure = "/app.v1.ThingService/GetThing"

func TestInterceptorWithoutAuth(t *testing.T) {
	i := NewInterceptor(nil, nil, "default")
	ctx, err := i.authenticate(t.Context(), procedure, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tenant, err := RequireTenant(ctx); tenant != "default" || err != nil {
		t.Errorf("RequireTenant = %q, %v, want default", tenant, err)
	}
	if _, ok := CallerFrom(ctx); ok {
		t.Error("a caller was made up with auth off")
	}
}

func TestInterceptorResolvesAndCaches(t *testing.T) {
	dir := &fakeDir{}
	i := NewInterceptor(fakeAuth{caller: Caller{UserID: "sub", TenantExternalID: "org"}}, dir, "default")
	for range 2 {
		ctx, err := i.authenticate(t.Context(), procedure, nil)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := CallerFrom(ctx)
		if c.Tenant != "t-org" || c.ID != "t-org/u-sub" {
			t.Fatalf("caller = %+v", c)
		}
	}
	if dir.tenants != 1 || dir.users != 1 {
		t.Errorf("directory called %d/%d times, want once each", dir.tenants, dir.users)
	}
}

func TestInterceptorServiceHasNoUser(t *testing.T) {
	dir := &fakeDir{}
	i := NewInterceptor(fakeAuth{caller: Caller{Service: "gateway", TenantExternalID: "org"}}, dir, "")
	ctx, err := i.authenticate(t.Context(), procedure, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := CallerFrom(ctx); c.Tenant != "t-org" || c.ID != "" || dir.users != 0 {
		t.Errorf("caller = %+v, %d users minted", c, dir.users)
	}
}

func TestInterceptorRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		auth Authenticator
		dir  *fakeDir
		want connect.Code
	}{
		"bad credential":       {auth: fakeAuth{err: errors.New("bad token")}, dir: &fakeDir{}, want: connect.CodeUnauthenticated},
		"provider keeps code":  {auth: fakeAuth{err: connect.NewError(connect.CodeUnavailable, errors.New("down"))}, dir: &fakeDir{}, want: connect.CodeUnavailable},
		"no tenant":            {auth: fakeAuth{caller: Caller{UserID: "sub"}}, dir: &fakeDir{}, want: connect.CodeUnauthenticated},
		"directory unreadable": {auth: fakeAuth{caller: Caller{UserID: "sub", TenantExternalID: "org"}}, dir: &fakeDir{err: errors.New("db down")}, want: connect.CodeInternal},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewInterceptor(tc.auth, tc.dir, "").authenticate(t.Context(), procedure, nil)
			if got := connect.CodeOf(err); got != tc.want {
				t.Errorf("code = %v, want %v (%v)", got, tc.want, err)
			}
		})
	}
}

func TestInterceptorPublicProcedures(t *testing.T) {
	i := NewInterceptor(fakeAuth{err: errors.New("no credentials")}, &fakeDir{}, "")
	if _, err := i.authenticate(t.Context(), authv1connect.AuthServiceLoginProcedure, nil); err != nil {
		t.Errorf("Login needed credentials: %v", err)
	}
	if _, err := i.authenticate(t.Context(), authv1connect.AuthServiceListMembersProcedure, nil); err == nil {
		t.Error("ListMembers went through without credentials")
	}
}

func TestInterceptorHandler(t *testing.T) {
	i := NewInterceptor(fakeAuth{err: errors.New("bad token")}, &fakeDir{}, "")
	h := i.Handler(procedure, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("next ran for a rejected request")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/download", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestRequireTenantMissing(t *testing.T) {
	if _, err := RequireTenant(t.Context()); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("RequireTenant on a bare context: %v", err)
	}
}

func TestAuthHandler(t *testing.T) {
	for name, a := range map[string]Authenticator{"no auth": nil, "gateway": fakeAuth{}} {
		h := AuthHandler(a)
		res, err := h.GetAuthConfig(t.Context(), connect.NewRequest(&authv1.GetAuthConfigRequest{}))
		if err != nil || res.Msg.GetIssuer() != "" {
			t.Errorf("%s: GetAuthConfig = %v, %v, want an empty config", name, res, err)
		}
		if _, err := h.Login(t.Context(), connect.NewRequest(&authv1.LoginRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
			t.Errorf("%s: Login = %v, want Unimplemented", name, err)
		}
	}
}
