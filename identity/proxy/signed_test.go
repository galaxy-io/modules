package proxy

import (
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
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"jwks_uri":                              srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "test", Algorithm: "ES256", Use: "sig"},
		}})
	})
	return &testIssuer{url: srv.URL, signer: signer}
}

func (i *testIssuer) keys() string { return i.url + "/keys" }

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

func TestSignedAuthenticate(t *testing.T) {
	gateway, cluster, other := newIssuer(t), newIssuer(t), newIssuer(t)
	s, err := NewSigned(t.Context(), Options{
		Tenant:            "tenant-1",
		Issuer:            gateway.url,
		IssuerKeys:        gateway.keys(),
		Audience:          audience,
		ServiceIssuer:     cluster.url,
		ServiceIssuerKeys: cluster.keys(),
		Services:          []string{worker},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertion := func(token string) http.Header { return http.Header{AssertionHeader: {token}} }
	bearer := func(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }
	for name, tc := range map[string]struct {
		header  http.Header
		code    connect.Code
		user    string
		service string
	}{
		"user": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1"})),
			user:   "u1",
		},
		"service through the gateway": {
			header:  assertion(gateway.token(t, map[string]any{"sub": "s1", "tenant": "tenant-1", "service": "operator"})),
			service: "operator",
		},
		"listed service account": {
			header:  bearer(cluster.token(t, map[string]any{"sub": worker, "exp": time.Now().Add(time.Hour).Unix()})),
			service: worker,
		},
		"no iat": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1", "iat": nil})),
			code:   connect.CodeUnauthenticated,
		},
		"lives too long": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1", "exp": time.Now().Add(time.Hour).Unix()})),
			code:   connect.CodeUnauthenticated,
		},
		"unsigned headers": {
			header: http.Header{TenantHeader: {"tenant-1"}, UserHeader: {"u1"}},
			code:   connect.CodeUnauthenticated,
		},
		"another issuer": {
			header: assertion(other.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1"})),
			code:   connect.CodeUnauthenticated,
		},
		"expired": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1", "exp": time.Now().Add(-time.Minute).Unix()})),
			code:   connect.CodeUnauthenticated,
		},
		"another audience": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-1", "aud": "other-app"})),
			code:   connect.CodeUnauthenticated,
		},
		"no tenant": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1"})),
			code:   connect.CodeUnauthenticated,
		},
		"another tenant": {
			header: assertion(gateway.token(t, map[string]any{"sub": "u1", "tenant": "tenant-2"})),
			code:   connect.CodePermissionDenied,
		},
		"unlisted service account": {
			header: bearer(cluster.token(t, map[string]any{"sub": "system:serviceaccount:team-b:worker"})),
			code:   connect.CodePermissionDenied,
		},
		"gateway token as a bearer": {
			header: bearer(gateway.token(t, map[string]any{"sub": worker})),
			code:   connect.CodeUnauthenticated,
		},
	} {
		t.Run(name, func(t *testing.T) {
			caller, err := s.Authenticate(t.Context(), tc.header)
			if tc.code != 0 {
				if connect.CodeOf(err) != tc.code {
					t.Fatalf("got %v, want code %v", err, tc.code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if caller.TenantExternalID != "tenant-1" || caller.UserID != tc.user || caller.Service != tc.service {
				t.Fatalf("unexpected caller %+v", caller)
			}
		})
	}
}

func TestNewSignedOptions(t *testing.T) {
	gateway := newIssuer(t)
	base := Options{Issuer: gateway.url, IssuerKeys: gateway.keys(), Audience: audience}
	with := func(f func(*Options)) Options { o := base; f(&o); return o }
	service := func(o *Options) {
		o.ServiceIssuer, o.ServiceIssuerKeys, o.Tenant, o.Services = "https://k8s", "https://k8s/keys", "tenant-1", []string{worker}
	}
	for name, o := range map[string]Options{
		"no issuer":                with(func(o *Options) { o.Issuer = "" }),
		"no issuer keys":           with(func(o *Options) { o.IssuerKeys = "" }),
		"no audience":              with(func(o *Options) { o.Audience = "" }),
		"service issuer no keys":   with(func(o *Options) { service(o); o.ServiceIssuerKeys = "" }),
		"service issuer no tenant": with(func(o *Options) { service(o); o.Tenant = "" }),
		"service issuer no list":   with(func(o *Options) { service(o); o.Services = nil }),
		"same issuers":             with(func(o *Options) { service(o); o.ServiceIssuer = gateway.url }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSigned(t.Context(), o); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestNewSignedWhileIssuerIsDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if _, err := NewSigned(t.Context(), Options{Issuer: srv.URL, IssuerKeys: srv.URL + "/keys", Audience: audience}); err != nil {
		t.Fatal(err)
	}
}
