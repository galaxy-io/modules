package datastore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Reencrypter is the part of a Store that moves rows to the writing key. A
// store without it still reads and writes; it cannot retire a key.
type Reencrypter interface {
	// Stale returns up to limit rows whose KeyID is not keyID, ordered by
	// ref, starting after the ref after (the start when empty). A page may
	// be short; only an empty one means there are no more.
	Stale(ctx context.Context, keyID, after string, limit int) ([]Row, error)
	// Swap replaces the row at (r.Tenant, r.Ref) with r only while its
	// ciphertext is still old, reporting whether it did, so a write that
	// landed since the row was read is never undone.
	Swap(ctx context.Context, r Row, old []byte) (bool, error)
}

// ErrNoReencrypt is returned by Reencrypt for a store that is not a
// Reencrypter.
var ErrNoReencrypt = errors.New("secret/datastore: store cannot re-encrypt")

// reencryptBatch is how many rows Reencrypt reads at a time.
const reencryptBatch = 100

// Reencrypted is what one Reencrypt pass did.
type Reencrypted struct {
	// Moved rows are now under the writing key.
	Moved int
	// Changed rows were written to while the pass ran. Those writes used
	// the writing key unless an instance still on the previous one made
	// them, so a later pass picks up any that remain.
	Changed int
}

// Reencrypt moves every row not under the writing key to it, so the keys
// it was under can be retired once a pass moves and finds nothing. It stops
// at the first row it cannot decrypt, whose key must not be retired.
func (p *Provider) Reencrypt(ctx context.Context) (Reencrypted, error) {
	var done Reencrypted
	store, ok := p.store.(Reencrypter)
	if !ok {
		return done, ErrNoReencrypt
	}
	after := ""
	for {
		rows, err := store.Stale(ctx, p.keyID, after, reencryptBatch)
		if err != nil {
			return done, fmt.Errorf("secret/datastore: re-encrypt: %w", err)
		}
		for _, row := range rows {
			moved, err := p.reencrypt(ctx, store, row)
			if err != nil {
				return done, err
			}
			if moved {
				done.Moved++
			} else {
				done.Changed++
			}
			after = row.Ref
		}
		if len(rows) == 0 {
			return done, nil
		}
	}
}

func (p *Provider) reencrypt(ctx context.Context, store Reencrypter, row Row) (bool, error) {
	value, err := p.open(row)
	if err != nil {
		return false, fmt.Errorf("secret/datastore: re-encrypt %q: %w", row.Ref, err)
	}
	nonce := make([]byte, p.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return false, fmt.Errorf("secret/datastore: nonce: %w", err)
	}
	next := row
	next.Ciphertext, next.Nonce, next.KeyID = p.gcm.Seal(nil, nonce, value, nil), nonce, p.keyID
	moved, err := store.Swap(ctx, next, bytes.Clone(row.Ciphertext))
	if err != nil {
		return false, fmt.Errorf("secret/datastore: re-encrypt %q: %w", row.Ref, err)
	}
	return moved, nil
}
