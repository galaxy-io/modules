package identity

import (
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/galaxy-io/latchkey"
	latchkeyv1 "github.com/galaxy-io/latchkey/api/latchkey/v1"

	authv1 "github.com/galaxy-io/modules/identity/auth/v1"
)

var authService = authv1.File_auth_v1_service_proto.Services().ByName("AuthService")

// AuthService's annotations register under whichever app's domain uses them.
func TestAuthServiceRegistersUnderAnyDomain(t *testing.T) {
	for _, domain := range []string{"filament", "alchemy"} {
		t.Run(domain, func(t *testing.T) {
			r, err := latchkey.NewRegistration(domain, "1.0.0", []protoreflect.ServiceDescriptor{authService})
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := r.Manifest()
			if err != nil {
				t.Fatal(err)
			}
			var push latchkeyv1.RegisterDomainRequest
			if err := protojson.Unmarshal(manifest, &push); err != nil {
				t.Fatal(err)
			}
			kinds := push.GetKinds()
			if len(kinds) != 1 || kinds[0].GetName() != domain+".member" || !kinds[0].GetAdminOnly() {
				t.Errorf("pushed kinds %v, want one admin-only %s.member", kinds, domain)
			}
		})
	}
}

// The interceptor lets through exactly the procedures annotated public.
func TestPublicProceduresMatchAnnotations(t *testing.T) {
	methods := authService.Methods()
	annotated := 0
	for i := range methods.Len() {
		m := methods.Get(i)
		procedure := "/" + string(authService.FullName()) + "/" + string(m.Name())
		public, _ := proto.GetExtension(m.Options(), latchkeyv1.E_Public).(bool)
		if public {
			annotated++
		}
		if public != publicProcedures[procedure] {
			t.Errorf("%s: annotated public %v, in publicProcedures %v", procedure, public, publicProcedures[procedure])
		}
	}
	if annotated != len(publicProcedures) {
		t.Errorf("publicProcedures has %d entries, %d procedures are annotated public", len(publicProcedures), annotated)
	}
}
