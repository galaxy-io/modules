// Package latchkey connects an app's identity port to Latchkey. It maps the
// callers identity's interceptor admits onto Latchkey subjects, keeps the
// identity providers' roles in step with where Latchkey's mode says they
// live, and starts the Latchkey interceptor for that mode. The app supplies
// its own Registration and any per-resource interceptor options.
package latchkey

import (
	"context"
	"strings"

	"golang.org/x/mod/semver"

	latchkeyv1 "github.com/galaxy-io/latchkey/api/latchkey/v1"

	"github.com/galaxy-io/modules/identity"
)

// Subject is who Latchkey checks for c: service:<name> for a trusted
// service, service:<user id> for a service account and user:<user id> for a
// person.
func Subject(c identity.Caller) *latchkeyv1.Subject {
	switch {
	case c.Service != "":
		return &latchkeyv1.Subject{Type: latchkeyv1.SubjectType_SUBJECT_TYPE_SERVICE, Id: c.Service}
	case c.Machine:
		return &latchkeyv1.Subject{Type: latchkeyv1.SubjectType_SUBJECT_TYPE_SERVICE, Id: c.UserID}
	}
	return &latchkeyv1.Subject{Type: latchkeyv1.SubjectType_SUBJECT_TYPE_USER, Id: c.UserID}
}

// Caller is the latchkey.CallerFunc for requests identity's interceptor
// admitted: the identity provider's tenant id, which Latchkey's tenants are
// provisioned by, and the caller's subject.
func Caller(ctx context.Context) (string, *latchkeyv1.Subject, bool) {
	c, ok := identity.CallerFrom(ctx)
	if !ok || c.TenantExternalID == "" {
		return "", nil, false
	}
	return c.TenantExternalID, Subject(c), true
}

// RegistrationVersion is v as Latchkey orders an app's pushes by it, or
// 0.0.0 for a development build, which never overrides a release.
func RegistrationVersion(v string) string {
	if full := "v" + strings.TrimPrefix(v, "v"); semver.Canonical(full) == full {
		return v
	}
	return "0.0.0"
}
