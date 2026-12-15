package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const audience = "app"

// testIssuer serves a discovery document and its public key, and signs
// tokens with the private one.
type testIssuer struct {
	url    string
	signer jose.Signer
}

func newIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "test"}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "test", Algorithm: "ES256", Use: "sig"},
		}})
	})
	return &testIssuer{url: srv.URL, signer: signer}
}

func (i *testIssuer) issuer() Issuer { return Issuer{URL: i.url, Keys: i.url + "/keys"} }

// token signs claims over defaults for the test audience, valid a minute. A
// nil claim is dropped.
func (i *testIssuer) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now()
	all := map[string]any{"iss": i.url, "aud": audience, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	maps.Copy(all, claims)
	maps.DeleteFunc(all, func(_ string, v any) bool { return v == nil })
	raw, err := jwt.Signed(i.signer).Claims(all).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const worker = "system:serviceaccount:team-a:worker"

type want struct {
	code    connect.Code
	tenant  string
	user    string
	service string
}

func check(t *testing.T, a *Authenticator, ctx context.Context, header http.Header, w want) {
	t.Helper()
	caller, err := a.Authenticate(ctx, header)
	if w.code != 0 {
		if connect.CodeOf(err) != w.code {
			t.Fatalf("got %v, want code %v", err, w.code)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if caller.TenantExternalID != w.tenant || caller.UserID != w.user || caller.Service != w.service {
		t.Fatalf("unexpected caller %+v", caller)
	}
}

func assertion(token string) http.Header { return http.Header{AssertionHeader: {token}} }

func TestAuthenticate(t *testing.T) {
	gateway, cluster, other := newIssuer(t), newIssuer(t), newIssuer(t)
	a, err := New(t.Context(), Options{
		Gateway:  gateway.issuer(),
		Audience: audience,
		Tenant:   "tenant-1",
		Services: &Services{Issuer: cluster.issuer(), Allowed: []string{worker}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bearer := func(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }
	for name, tc := range map[string]struct {
		header http.Header
		want   want
	}{
		"user": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1"})),
			want:   want{tenant: "tenant-1", user: "u1"},
		},
		"no tenant claim takes the pinned one": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1"})),
			want:   want{tenant: "tenant-1", user: "u1"},
		},
		"service through the gateway": {
			header: assertion(gateway.token(t, map[string]any{"sub": "s1", "tenant": "tenant-1", "service": "operator"})),
			want:   want{tenant: "tenant-1", service: "operator"},
		},
		"listed workload": {
			header: bearer(cluster.token(t, map[string]any{"sub": worker, "exp": time.Now().Add(time.Hour).Unix()})),
			want:   want{tenant: "tenant-1", service: worker},
		},
		"no iat": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "iat": nil})),
			want:   want{code: connect.CodeUnauthenticated},
		},
		"lives too long": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "exp": time.Now().Add(time.Hour).Unix()})),
			want:   want{code: connect.CodeUnauthenticated},
		},
		"unsigned headers": {
			header: http.Header{"X-Forwarded-Tenant": {"tenant-1"}, "X-Forwarded-User": {"u1"}},
			want:   want{code: connect.CodeUnauthenticated},
		},
		"another issuer": {
			header: assertion(other.token(t, map[string]any{"sub": "u1"})),
			want:   want{code: connect.CodeUnauthenticated},
		},
		"expired": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "exp": time.Now().Add(-time.Minute).Unix()})),
			want:   want{code: connect.CodeUnauthenticated},
		},
		"another audience": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "aud": "other-app"})),
			want:   want{code: connect.CodeUnauthenticated},
		},
		"no subject": {
			header: assertion(gateway.token(t, map[string]any{"tenant": "tenant-1"})),
			want:   want{code: connect.CodeUnauthenticated},
		},
		"another tenant": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-2"})),
			want:   want{code: connect.CodePermissionDenied},
		},
		"unlisted workload": {
			header: bearer(cluster.token(t, map[string]any{"sub": "system:serviceaccount:team-b:worker"})),
			want:   want{code: connect.CodePermissionDenied},
		},
		"gateway token as a bearer": {
			header: bearer(gateway.token(t, map[string]any{"sub": worker})),
			want:   want{code: connect.CodeUnauthenticated},
		},
	} {
		t.Run(name, func(t *testing.T) { check(t, a, t.Context(), tc.header, tc.want) })
	}
}

func TestAuthenticateUnpinned(t *testing.T) {
	gateway := newIssuer(t)
	a, err := New(t.Context(), Options{Gateway: gateway.issuer(), Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	check(t, a, t.Context(), assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-2"})), want{tenant: "tenant-2", user: "u1"})
	check(t, a, t.Context(), assertion(gateway.token(t, map[string]any{"sub": "u1"})), want{code: connect.CodeUnauthenticated})
}

func TestAuthenticateHeader(t *testing.T) {
	gateway := newIssuer(t)
	const header = "Cf-Access-Jwt-Assertion"
	a, err := New(t.Context(), Options{Gateway: gateway.issuer(), Audience: audience, Tenant: "tenant-1", Header: header})
	if err != nil {
		t.Fatal(err)
	}
	token := gateway.token(t, map[string]any{"sub": "u1"})
	check(t, a, t.Context(), http.Header{header: {token}}, want{tenant: "tenant-1", user: "u1"})
	check(t, a, t.Context(), assertion(token), want{code: connect.CodeUnauthenticated})
}

func TestAuthenticateProcedures(t *testing.T) {
	gateway := newIssuer(t)
	a, err := New(t.Context(), Options{Gateway: gateway.issuer(), Audience: audience, Tenant: "tenant-1", Procedures: true})
	if err != nil {
		t.Fatal(err)
	}
	const procedure = "/svc.v1.Service/Get"
	ctx := WithProcedure(t.Context(), procedure)
	signed := func(rpc any) http.Header { return assertion(gateway.token(t, map[string]any{"sub": "u1", "rpc": rpc})) }
	check(t, a, ctx, signed(procedure), want{tenant: "tenant-1", user: "u1"})
	check(t, a, ctx, signed("/svc.v1.Service/Delete"), want{code: connect.CodeUnauthenticated})
	check(t, a, ctx, signed(nil), want{code: connect.CodeUnauthenticated})
	check(t, a, t.Context(), signed(procedure), want{code: connect.CodeUnauthenticated})
}

func TestAuthenticateMaxLifetime(t *testing.T) {
	gateway := newIssuer(t)
	long := map[string]any{"sub": "u1", "exp": time.Now().Add(time.Hour).Unix()}
	for name, tc := range map[string]struct {
		max    time.Duration
		claims map[string]any
		want   want
	}{
		"raised bound":         {max: 2 * time.Hour, claims: long, want: want{tenant: "tenant-1", user: "u1"}},
		"raised bound, longer": {max: 30 * time.Minute, claims: long, want: want{code: connect.CodeUnauthenticated}},
		"no bound":             {max: -1, claims: long, want: want{tenant: "tenant-1", user: "u1"}},
		"no bound, no iat":     {max: -1, claims: map[string]any{"sub": "u1", "iat": nil}, want: want{tenant: "tenant-1", user: "u1"}},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := New(t.Context(), Options{Gateway: gateway.issuer(), Audience: audience, Tenant: "tenant-1", MaxLifetime: tc.max})
			if err != nil {
				t.Fatal(err)
			}
			check(t, a, t.Context(), assertion(gateway.token(t, tc.claims)), tc.want)
		})
	}
}

func TestNewOptions(t *testing.T) {
	gateway := newIssuer(t)
	base := Options{Gateway: gateway.issuer(), Audience: audience}
	with := func(f func(*Options)) Options { o := base; f(&o); return o }
	services := func(o *Options) {
		o.Tenant = "tenant-1"
		o.Services = &Services{Issuer: Issuer{URL: "https://k8s", Keys: "https://k8s/keys"}, Allowed: []string{worker}}
	}
	for name, o := range map[string]Options{
		"no gateway":              with(func(o *Options) { o.Gateway.URL = "" }),
		"no gateway keys":         with(func(o *Options) { o.Gateway.Keys = "" }),
		"no audience":             with(func(o *Options) { o.Audience = "" }),
		"services without keys":   with(func(o *Options) { services(o); o.Services.Issuer.Keys = "" }),
		"services without list":   with(func(o *Options) { services(o); o.Services.Allowed = nil }),
		"services without pin":    with(func(o *Options) { services(o); o.Tenant = "" }),
		"services as the gateway": with(func(o *Options) { services(o); o.Services.Issuer = gateway.issuer() }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(t.Context(), o); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestNewWhileIssuerIsDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if _, err := New(t.Context(), Options{Gateway: Issuer{URL: srv.URL, Keys: srv.URL + "/keys"}, Audience: audience}); err != nil {
		t.Fatal(err)
	}
}
