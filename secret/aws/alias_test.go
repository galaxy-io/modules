package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/galaxy-io/modules/secret"
)

// namedAPI stores secrets by name. arns maps an ARN to the name it resolves
// to, as Secrets Manager does for a SecretId.
type namedAPI struct {
	API
	secrets map[string]string
	arns    map[string]string
	deleted []string
}

func newNamedAPI() *namedAPI {
	return &namedAPI{secrets: map[string]string{}, arns: map[string]string{}}
}

func (f *namedAPI) resolve(id string) string {
	if name, ok := f.arns[id]; ok {
		return name
	}
	return id
}

func (f *namedAPI) PutSecretValue(_ context.Context, in *secretsmanager.PutSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.PutSecretValueOutput, error) {
	name := f.resolve(sdk.ToString(in.SecretId))
	if _, ok := f.secrets[name]; !ok {
		return nil, &smtypes.ResourceNotFoundException{}
	}
	f.secrets[name] = sdk.ToString(in.SecretString)
	return &secretsmanager.PutSecretValueOutput{}, nil
}

func (f *namedAPI) CreateSecret(_ context.Context, in *secretsmanager.CreateSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error) {
	f.secrets[sdk.ToString(in.Name)] = sdk.ToString(in.SecretString)
	return &secretsmanager.CreateSecretOutput{}, nil
}

func (f *namedAPI) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	raw, ok := f.secrets[f.resolve(sdk.ToString(in.SecretId))]
	if !ok {
		return nil, &smtypes.ResourceNotFoundException{}
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: sdk.String(raw)}, nil
}

func (f *namedAPI) DeleteSecret(_ context.Context, in *secretsmanager.DeleteSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error) {
	f.deleted = append(f.deleted, f.resolve(sdk.ToString(in.SecretId)))
	return &secretsmanager.DeleteSecretOutput{}, nil
}

var aliasScope = secret.Scope{Prefix: "app/"}

// A tenant's secret may only be reached through the ref it was saved under,
// however else Secrets Manager could resolve its name.
func TestManagedSecretsAreOnlyReachableByTheirRef(t *testing.T) {
	ref := aliasScope.Ref("tenant", "conn", "password", "v1")
	saved := secret.Secret{Tenant: "tenant", Value: []byte("saved")}

	cases := []struct {
		name   string
		prefix string
		// alias returns another ref for the same secret, given the
		// secret's Secrets Manager name.
		alias func(api *namedAPI, name string) string
	}{
		{
			name:   "prefix set, ref without the scope's root",
			prefix: "acme",
			alias:  func(*namedAPI, string) string { return strings.TrimPrefix(ref, aliasScope.Prefix) },
		},
		{
			name: "no prefix, ARN",
			alias: func(api *namedAPI, name string) string {
				arn := "arn:aws:secretsmanager:us-east-1:123456789012:secret:" + name
				api.arns[arn] = name
				return arn
			},
		},
		// Under a prefix an ARN-shaped ref becomes "acme/arn:...", which
		// Secrets Manager treats as a plain name, so it cannot alias.
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newNamedAPI()
			p, err := New(api, aliasScope, WithPrefix(tc.prefix))
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Write(t.Context(), ref, saved); err != nil {
				t.Fatal(err)
			}
			name := p.name(ref)
			alias := tc.alias(api, name)
			// Guard against a vacuous pass: the alias must really reach the
			// saved secret.
			if got := api.resolve(p.name(alias)); got != name {
				t.Fatalf("alias %q resolves to %q, not the saved secret %q", alias, got, name)
			}

			if got, err := p.Read(t.Context(), ref); err != nil || string(got.Value) != "saved" {
				t.Fatalf("read by its own ref = %q, %v", got.Value, err)
			}
			if got, err := p.Read(t.Context(), alias); !errors.Is(err, ErrRefMismatch) {
				t.Errorf("read by alias %q = %q, %v, want ErrRefMismatch", alias, got.Value, err)
			}
			if err := p.Delete(t.Context(), alias); !errors.Is(err, ErrUnmanaged) {
				t.Errorf("delete by alias %q: err = %v, want ErrUnmanaged", alias, err)
			}
			if len(api.deleted) != 0 {
				t.Errorf("delete by alias removed %v", api.deleted)
			}
		})
	}
}

// A secret saved under one tenant's ref is refused for another tenant's.
func TestReadRefusesAnotherTenantsSecret(t *testing.T) {
	api := newNamedAPI()
	p, err := New(api, aliasScope)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Write(t.Context(), aliasScope.Ref("a", "x"), secret.Secret{Tenant: "a", Value: []byte("a's")}); err != nil {
		t.Fatal(err)
	}
	// What a copy of tenant a's secret under tenant b's name would read as.
	api.secrets[p.name(aliasScope.Ref("b", "x"))] = api.secrets[p.name(aliasScope.Ref("a", "x"))]
	if got, err := p.Read(t.Context(), aliasScope.Ref("b", "x")); !errors.Is(err, ErrRefMismatch) {
		t.Errorf("read = %q, %v, want ErrRefMismatch", got.Value, err)
	}
}

// Secrets saved before the provider recorded tenants carry the owner in
// their metadata, as filament's server stored it, and are checked the same.
func TestReadChecksTenantInMetadata(t *testing.T) {
	api := newNamedAPI()
	p, err := New(api, aliasScope)
	if err != nil {
		t.Fatal(err)
	}
	ref := aliasScope.Ref("tenant", "x")
	api.secrets[p.name(ref)] = `{"value":"c2F2ZWQ=","meta":{"tenant":"tenant"}}`
	if got, err := p.Read(t.Context(), ref); err != nil || string(got.Value) != "saved" {
		t.Fatalf("read by its own ref = %q, %v", got.Value, err)
	}
	api.arns["arn:x"] = p.name(ref)
	if _, err := p.Read(t.Context(), "arn:x"); !errors.Is(err, ErrRefMismatch) {
		t.Errorf("read by ARN: %v, want ErrRefMismatch", err)
	}
}

// Secrets an operator stores for env-style refs carry no tenant and stay
// readable by the ref that names them.
func TestUnmanagedSecretsStayReadable(t *testing.T) {
	for _, prefix := range []string{"", "acme"} {
		t.Run("prefix "+prefix, func(t *testing.T) {
			p, err := New(newNamedAPI(), aliasScope, WithPrefix(prefix))
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Write(t.Context(), "PG_PASSWORD", secret.Secret{Value: []byte("operator")}); err != nil {
				t.Fatal(err)
			}
			if got, err := p.Read(t.Context(), "PG_PASSWORD"); err != nil || string(got.Value) != "operator" {
				t.Fatalf("read = %q, %v", got.Value, err)
			}
		})
	}
}
