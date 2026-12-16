package latchkey

import (
	"context"

	"github.com/galaxy-io/latchkey"

	"github.com/galaxy-io/modules/identity"
)

// Access is an app's link to Latchkey for one mode: who decides access, and
// where roles live.
type Access struct {
	// Mode is LATCHKEY_MODE.
	Mode latchkey.Mode
	// Roles is where roles live, for the identity provider's Options.Roles:
	// Latchkey in remote mode; the identity provider's grants in off and
	// shadow mode, which do not enforce, with shadow still provisioning
	// tenants in Latchkey.
	Roles identity.Roles

	svc *latchkey.Service
}

// FromEnv reads LATCHKEY_MODE, LATCHKEY_ADDR and LATCHKEY_TOKEN_FILE with
// getenv, as latchkey.ServiceFromEnv does, for the app's Registration.
// identityConfigured is whether the app has an identity provider. Latchkey
// refuses an unset LATCHKEY_MODE while one is configured, so a missing
// variable never turns enforcement off; an app that wants off by default
// supplies a getenv that says so.
func FromEnv(reg *latchkey.Registration, getenv func(string) string, identityConfigured bool) (*Access, error) {
	svc, err := latchkey.ServiceFromEnv(reg, getenv, identityConfigured)
	if err != nil {
		return nil, err
	}
	return New(svc), nil
}

// New returns the Access for svc's mode.
func New(svc *latchkey.Service) *Access {
	a := &Access{Mode: svc.Mode, svc: svc}
	switch svc.Mode {
	case latchkey.ModeRemote:
		a.Roles = Roles{Tenants: svc.Tenants()}
	case latchkey.ModeShadow:
		// Shadow provisions tenants too, so its decisions match remote's.
		a.Roles = Shadow{Tenants: svc.Tenants()}
	default:
		a.Roles = identity.ProviderRoles{}
	}
	return a
}

// Start returns the Latchkey interceptor for a's mode, which the app chains
// after identity's. It also starts two goroutines that stop when ctx ends:
// one pushes the Registration's kinds until Latchkey accepts them, and one
// purges the bindings of deleted resources. In off mode both return at
// once. opts are the app's own, such as its parent resolvers.
func (a *Access) Start(ctx context.Context, opts ...latchkey.InterceptorOption) (*latchkey.Interceptor, error) {
	ic, err := a.svc.Interceptor(Caller, opts...)
	if err != nil {
		return nil, err
	}
	go a.svc.Run(ctx)
	go ic.Run(ctx)
	return ic, nil
}

// Ready is the app's readiness check. In remote mode the app is ready once
// Latchkey has its kinds, since until then its checks deny.
func (a *Access) Ready(context.Context) error { return a.svc.Ready() }
