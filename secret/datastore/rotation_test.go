package datastore_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/galaxy-io/modules/secret"
	"github.com/galaxy-io/modules/secret/datastore"
)

// rotStore is a memStore that can re-encrypt, as an app's table would with
// a key_id filter and a compare-and-swap update.
type rotStore struct {
	*memStore
	// beforeSwap runs before each Swap, to land a concurrent write.
	beforeSwap func(r datastore.Row)
	// maxPage caps the rows Stale returns, as a store with its own page
	// size may, when set.
	maxPage int
}

func newRotStore() *rotStore { return &rotStore{memStore: &memStore{rows: map[string]datastore.Row{}}} }

func (s *rotStore) Rows(_ context.Context, after string, limit int) ([]datastore.Row, error) {
	if s.maxPage > 0 {
		limit = min(limit, s.maxPage)
	}
	refs := slices.Sorted(func(yield func(string) bool) {
		for ref := range s.rows {
			if !yield(ref) {
				return
			}
		}
	})
	var out []datastore.Row
	for _, ref := range refs {
		if ref > after && len(out) < limit {
			out = append(out, s.rows[ref])
		}
	}
	return out, nil
}

func (s *rotStore) Swap(_ context.Context, r datastore.Row, old []byte) (bool, error) {
	if s.beforeSwap != nil {
		s.beforeSwap(r)
	}
	cur, ok := s.rows[r.Ref]
	if !ok || cur.Tenant != r.Tenant || !bytes.Equal(cur.Ciphertext, old) {
		return false, nil
	}
	s.rows[r.Ref] = r
	return true, nil
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// pod is one instance's provider: the key it writes with and those it only
// reads with.
func pod(t *testing.T, store datastore.Store, writeID string, write []byte, decrypt map[string][]byte) *datastore.Provider {
	t.Helper()
	p, err := datastore.New(store, scope, writeID, write, datastore.WithDecryptKeys(decrypt))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func write(t *testing.T, p *datastore.Provider, ref, value string) {
	t.Helper()
	if err := p.Write(t.Context(), ref, secret.Secret{Tenant: "t", Value: []byte(value)}); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p *datastore.Provider, ref, want string) {
	t.Helper()
	got, err := p.Read(t.Context(), ref)
	if err != nil || string(got.Value) != want {
		t.Fatalf("read %s = %q, %v, want %q", ref, got.Value, err, want)
	}
}

// Each step of a rotation is one rolling deploy, so the instances of the
// step before and the step after run side by side, and each must read what
// the other writes.
func TestRotationAcrossRollingDeploys(t *testing.T) {
	store := newRotStore()
	k1, k2 := key(1), key(2)
	ref := func(n int) string { return scope.Ref("t", fmt.Sprint(n)) }

	before := pod(t, store, "k1", k1, nil)
	write(t, before, ref(0), "v0")

	// 1. k2 added to read with only.
	added := pod(t, store, "k1", k1, map[string][]byte{"k2": k2})
	write(t, before, ref(1), "v1")
	write(t, added, ref(2), "v2")
	for _, p := range []*datastore.Provider{before, added} {
		read(t, p, ref(1), "v1")
		read(t, p, ref(2), "v2")
	}

	// 2. k2 writes; k1 kept to read with.
	switched := pod(t, store, "k2", k2, map[string][]byte{"k1": k1})
	write(t, added, ref(3), "v3")
	write(t, switched, ref(4), "v4")
	for _, p := range []*datastore.Provider{added, switched} {
		read(t, p, ref(3), "v3")
		read(t, p, ref(4), "v4")
	}
	if store.rows[ref(4)].KeyID != "k2" {
		t.Fatalf("switched wrote under %q", store.rows[ref(4)].KeyID)
	}

	// Re-encrypt moves the rows still under k1.
	done, err := switched.Reencrypt(t.Context())
	if err != nil || done.Moved != 4 || done.Changed != 0 {
		t.Fatalf("Reencrypt = %+v, %v, want 4 moved", done, err)
	}

	// 3. k1 removed: nothing is left that needs it.
	after := pod(t, store, "k2", k2, nil)
	for n := range 5 {
		read(t, after, ref(n), fmt.Sprintf("v%d", n))
		read(t, switched, ref(n), fmt.Sprintf("v%d", n))
	}
	if done, err := after.Reencrypt(t.Context()); err != nil || done != (datastore.Reencrypted{}) {
		t.Fatalf("second pass = %+v, %v, want nothing to do", done, err)
	}
}

// Skipping a step fails loudly, naming the key that is missing.
func TestReadNamesMissingKey(t *testing.T) {
	store := newRotStore()
	write(t, pod(t, store, "k2", key(2), nil), scope.Ref("t", "x"), "v")
	_, err := pod(t, store, "k1", key(1), nil).Read(t.Context(), scope.Ref("t", "x"))
	if err == nil || !strings.Contains(err.Error(), `no key "k2"`) {
		t.Fatalf("read without k2: %v", err)
	}
}

// Rows were read with the one key whatever their id before keys were
// chosen by id, so a row under an id with no key still reads with the
// writing key when that is the key that wrote it.
func TestUnknownKeyIDReadsWithWritingKey(t *testing.T) {
	store := newRotStore()
	write(t, pod(t, store, "old-name", key(1), nil), scope.Ref("t", "x"), "v")
	read(t, pod(t, store, "default", key(1), nil), scope.Ref("t", "x"), "v")
}

// A deployment that changed ENCRYPTION_KEY_ID without changing its key has
// rows under the old id. They stay readable once that key only decrypts,
// under whatever id it now has, and Reencrypt moves them.
func TestUnmappedRowsSurviveTheSwitch(t *testing.T) {
	store := newRotStore()
	ref := scope.Ref("t", "x")
	write(t, pod(t, store, "old-name", key(1), nil), ref, "v")
	switched := pod(t, store, "k2", key(2), map[string][]byte{"default": key(1)})
	read(t, switched, ref, "v")
	if done, err := switched.Reencrypt(t.Context()); err != nil || done.Moved != 1 {
		t.Fatalf("Reencrypt = %+v, %v, want 1 moved", done, err)
	}
	read(t, pod(t, store, "k2", key(2), nil), ref, "v")
}

// A deployment that renamed its key's id from default to k1 still has rows
// labelled default. If default is later given to a new key, those rows are
// labelled with the writing key's id but encrypted under k1. They must stay
// readable, and Reencrypt must move them, or retiring k1 after a clean pass
// would lose them.
func TestReusedKeyIDIsMoved(t *testing.T) {
	store := newRotStore()
	dormant, renamed := scope.Ref("t", "dormant"), scope.Ref("t", "renamed")
	write(t, pod(t, store, "default", key(1), nil), dormant, "old")
	write(t, pod(t, store, "k1", key(1), nil), renamed, "new")

	p := pod(t, store, "default", key(2), map[string][]byte{"k1": key(1)})
	read(t, p, dormant, "old")
	if done, err := p.Reencrypt(t.Context()); err != nil || done.Moved != 2 {
		t.Fatalf("Reencrypt = %+v, %v, want 2 moved", done, err)
	}
	if done, err := p.Reencrypt(t.Context()); err != nil || done != (datastore.Reencrypted{}) {
		t.Fatalf("second pass = %+v, %v, want nothing to do", done, err)
	}
	retired := pod(t, store, "default", key(2), nil)
	read(t, retired, dormant, "old")
	read(t, retired, renamed, "new")
}

// A row whose nonce is the wrong length is an error, not a panic.
func TestMalformedNonce(t *testing.T) {
	store := newRotStore()
	p := pod(t, store, "k1", key(1), nil)
	ref := scope.Ref("t", "x")
	write(t, p, ref, "v")
	row := store.rows[ref]
	row.Nonce = row.Nonce[:4]
	store.rows[ref] = row
	if _, err := p.Read(t.Context(), ref); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("Read: %v", err)
	}
	next := pod(t, store, "k2", key(2), map[string][]byte{"k1": key(1)})
	if _, err := next.Reencrypt(t.Context()); err == nil || !strings.Contains(err.Error(), ref) {
		t.Fatalf("Reencrypt: %v", err)
	}
}

// A store may return short pages; only an empty one ends the pass.
func TestReencryptShortPages(t *testing.T) {
	store := newRotStore()
	store.maxPage = 50
	old := pod(t, store, "k1", key(1), nil)
	for n := range 150 {
		write(t, old, scope.Ref("t", fmt.Sprintf("%03d", n)), fmt.Sprint(n))
	}
	p := pod(t, store, "k2", key(2), map[string][]byte{"k1": key(1)})
	if done, err := p.Reencrypt(t.Context()); err != nil || done.Moved != 150 {
		t.Fatalf("Reencrypt = %+v, %v, want 150 moved", done, err)
	}
}

func TestNewRejectsBadDecryptKeys(t *testing.T) {
	store := newRotStore()
	for name, keys := range map[string]map[string][]byte{
		"same id as the writing key": {"k1": key(2)},
		"no id":                      {"": key(2)},
		"bad length":                 {"k2": []byte("short")},
	} {
		if _, err := datastore.New(store, scope, "k1", key(1), datastore.WithDecryptKeys(keys)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := datastore.New(store, scope, "", key(1)); err == nil {
		t.Error("accepted a writing key with no id")
	}
}

// A write that lands while Reencrypt runs is never undone.
func TestReencryptKeepsConcurrentWrites(t *testing.T) {
	store := newRotStore()
	old := pod(t, store, "k1", key(1), nil)
	ref := scope.Ref("t", "x")
	write(t, old, ref, "before")
	p := pod(t, store, "k2", key(2), map[string][]byte{"k1": key(1)})
	store.beforeSwap = func(datastore.Row) {
		store.beforeSwap = nil
		write(t, old, ref, "during")
	}
	done, err := p.Reencrypt(t.Context())
	if err != nil || done.Moved != 0 || done.Changed != 1 {
		t.Fatalf("Reencrypt = %+v, %v, want 1 changed", done, err)
	}
	read(t, p, ref, "during")
	// The write came from an instance still on k1, so the next pass moves it.
	if done, err := p.Reencrypt(t.Context()); err != nil || done.Moved != 1 {
		t.Fatalf("next pass = %+v, %v, want 1 moved", done, err)
	}
	read(t, p, ref, "during")
}

func TestReencryptPagesAndStops(t *testing.T) {
	store := newRotStore()
	old := pod(t, store, "k1", key(1), nil)
	for n := range 250 {
		write(t, old, scope.Ref("t", fmt.Sprintf("%03d", n)), fmt.Sprint(n))
	}
	p := pod(t, store, "k2", key(2), map[string][]byte{"k1": key(1)})
	if done, err := p.Reencrypt(t.Context()); err != nil || done.Moved != 250 {
		t.Fatalf("Reencrypt = %+v, %v, want 250 moved", done, err)
	}

	// A row no key reads stops the pass, so its key is not retired.
	write(t, pod(t, store, "lost", key(9), nil), scope.Ref("t", "lost"), "v")
	if _, err := p.Reencrypt(t.Context()); err == nil || !strings.Contains(err.Error(), "lost") {
		t.Fatalf("Reencrypt over an unreadable row: %v", err)
	}
}

func TestReencryptNeedsAReencrypter(t *testing.T) {
	p, _ := newProvider(t)
	if _, err := p.Reencrypt(t.Context()); !errors.Is(err, datastore.ErrNoReencrypt) {
		t.Fatalf("Reencrypt = %v, want ErrNoReencrypt", err)
	}
}

// writeSecretDir lays keys out as a mounted Kubernetes Secret does: files in
// a hidden timestamped directory, reached through ..data and one link per
// key.
func writeSecretDir(t *testing.T, keys map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	stamp := filepath.Join(dir, "..2026_12_23_00_00_00.000000000")
	if err := os.Mkdir(stamp, 0o700); err != nil {
		t.Fatal(err)
	}
	for id, k := range keys {
		if err := os.WriteFile(filepath.Join(stamp, id), []byte(base64.StdEncoding.EncodeToString(k)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Base(stamp), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	for id := range keys {
		if err := os.Symlink(filepath.Join("..data", id), filepath.Join(dir, id)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestKeysFromDir(t *testing.T) {
	dir := writeSecretDir(t, map[string][]byte{"k1": key(1), "k2": key(2)})
	keys, err := datastore.KeysFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !bytes.Equal(keys["k1"], key(1)) || !bytes.Equal(keys["k2"], key(2)) {
		t.Fatalf("keys = %v, want k1 and k2 only", slices.Sorted(func(yield func(string) bool) {
			for id := range keys {
				yield(id)
			}
		}))
	}
	if _, err := datastore.KeysFromDir(t.TempDir()); err == nil {
		t.Error("an empty directory read as keys")
	}

	// A key that cannot be read is an error, not a key quietly left out.
	if err := os.Symlink(filepath.Join("..data", "gone"), filepath.Join(dir, "k3")); err != nil {
		t.Fatal(err)
	}
	if _, err := datastore.KeysFromDir(dir); err == nil || !strings.Contains(err.Error(), `"k3"`) {
		t.Fatalf("broken key link: %v", err)
	}
}

func TestNewFromEnv(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString(key(1))
	dir := writeSecretDir(t, map[string][]byte{"default": key(1), "k2": key(2)})
	for name, tc := range map[string]struct {
		env  map[string]string
		want string // the key id writes go under, or empty for an error
	}{
		"key":              {env: map[string]string{"ENCRYPTION_KEY": encoded}, want: "default"},
		"key with id":      {env: map[string]string{"ENCRYPTION_KEY": encoded, "ENCRYPTION_KEY_ID": "k1"}, want: "k1"},
		"dir":              {env: map[string]string{"ENCRYPTION_KEYS_DIR": dir}, want: "default"},
		"dir with id":      {env: map[string]string{"ENCRYPTION_KEYS_DIR": dir, "ENCRYPTION_KEY_ID": "k2"}, want: "k2"},
		"dir missing id":   {env: map[string]string{"ENCRYPTION_KEYS_DIR": dir, "ENCRYPTION_KEY_ID": "k3"}},
		"key and dir both": {env: map[string]string{"ENCRYPTION_KEY": encoded, "ENCRYPTION_KEYS_DIR": dir}},
		"neither":          {env: map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"ENCRYPTION_KEY", "ENCRYPTION_KEY_ID", "ENCRYPTION_KEYS_DIR"} {
				t.Setenv(k, tc.env[k])
			}
			store := newRotStore()
			p, err := datastore.NewFromEnv(store, scope)
			if tc.want == "" {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			write(t, p, scope.Ref("t", "x"), "v")
			if got := store.rows[scope.Ref("t", "x")].KeyID; got != tc.want {
				t.Errorf("wrote under %q, want %q", got, tc.want)
			}
		})
	}

	// With a directory every key reads, not only the writing one.
	t.Setenv("ENCRYPTION_KEY", "")
	t.Setenv("ENCRYPTION_KEYS_DIR", dir)
	t.Setenv("ENCRYPTION_KEY_ID", "default")
	store := newRotStore()
	write(t, pod(t, store, "k2", key(2), nil), scope.Ref("t", "x"), "v")
	p, err := datastore.NewFromEnv(store, scope)
	if err != nil {
		t.Fatal(err)
	}
	read(t, p, scope.Ref("t", "x"), "v")
}
