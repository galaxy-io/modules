package datastore_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galaxy-io/modules/secret"
	"github.com/galaxy-io/modules/secret/datastore"
)

// lockedStore is a rotStore safe to share with KeepCurrent's goroutine.
type lockedStore struct {
	mu sync.Mutex
	s  *rotStore
}

func (l *lockedStore) Put(ctx context.Context, r datastore.Row) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Put(ctx, r)
}

func (l *lockedStore) Replace(ctx context.Context, r datastore.Row) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Replace(ctx, r)
}

func (l *lockedStore) Get(ctx context.Context, tenant, ref string) (datastore.Row, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Get(ctx, tenant, ref)
}

func (l *lockedStore) Delete(ctx context.Context, tenant, ref string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Delete(ctx, tenant, ref)
}

func (l *lockedStore) Rows(ctx context.Context, after string, limit int) ([]datastore.Row, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Rows(ctx, after, limit)
}

func (l *lockedStore) Swap(ctx context.Context, r datastore.Row, old []byte) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Swap(ctx, r, old)
}

// onKey reports how many rows are labelled id.
func (l *lockedStore) onKey(id string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, r := range l.s.rows {
		if r.KeyID == id {
			n++
		}
	}
	return n
}

// syncBuffer collects log output written from KeepCurrent's goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// keep runs KeepCurrent until the test ends and returns a channel closed
// when it returns.
func keep(t *testing.T, ctx context.Context, p *datastore.Provider, interval time.Duration, out io.Writer) <-chan struct{} {
	t.Helper()
	stopped := make(chan struct{})
	go func() {
		p.KeepCurrent(ctx, interval, slog.New(slog.NewTextHandler(out, nil)))
		close(stopped)
	}()
	return stopped
}

func waitClosed(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(2 * time.Second):
		t.Fatal(what)
	}
}

func TestKeepCurrentMovesRowsDuringRotation(t *testing.T) {
	store := &lockedStore{s: newRotStore()}
	old := pod(t, store, "k1", key(1), nil)
	for i := range 3 {
		if err := old.Write(t.Context(), scope.Ref("t1", fmt.Sprint(i)), secret.Secret{Tenant: "t1", Value: []byte("v")}); err != nil {
			t.Fatal(err)
		}
	}
	next := pod(t, store, "k2", key(2), map[string][]byte{"k1": key(1)})
	ctx, cancel := context.WithCancel(t.Context())
	logs := &syncBuffer{}
	stopped := keep(t, ctx, next, 10*time.Millisecond, logs)

	// An instance still on k1 writes after the first pass; a later pass
	// moves it.
	time.Sleep(30 * time.Millisecond)
	if err := old.Write(t.Context(), scope.Ref("t1", "late"), secret.Secret{Tenant: "t1", Value: []byte("v")}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for store.onKey("k1") > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d rows still on k1", store.onKey("k1"))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	waitClosed(t, stopped, "KeepCurrent did not stop with its context")
	if !strings.Contains(logs.String(), "moved=3 changed=0") || !strings.Contains(logs.String(), "moved=0 changed=0") {
		t.Fatalf("passes not logged:\n%s", logs)
	}

	retired := pod(t, store, "k2", key(2), nil)
	for _, name := range []string{"0", "1", "2", "late"} {
		if _, err := retired.Read(t.Context(), scope.Ref("t1", name)); err != nil {
			t.Fatalf("read %s with only k2: %v", name, err)
		}
	}
}

func TestKeepCurrentIdleWithOnlyTheWritingKey(t *testing.T) {
	store := &lockedStore{s: newRotStore()}
	logs := &syncBuffer{}
	stopped := keep(t, t.Context(), pod(t, store, "k2", key(2), nil), time.Hour, logs)
	waitClosed(t, stopped, "KeepCurrent ran with only the writing key")
	if logs.String() != "" {
		t.Fatalf("logged with nothing to do:\n%s", logs)
	}
}

func TestKeepCurrentNeedsAReencrypter(t *testing.T) {
	p := pod(t, &memStore{rows: map[string]datastore.Row{}}, "k2", key(2), map[string][]byte{"k1": key(1)})
	logs := &syncBuffer{}
	stopped := keep(t, t.Context(), p, time.Hour, logs)
	waitClosed(t, stopped, "KeepCurrent kept running on a store that cannot re-encrypt")
	if !strings.Contains(logs.String(), "store cannot re-encrypt") {
		t.Fatalf("missing store not reported:\n%s", logs)
	}
}
