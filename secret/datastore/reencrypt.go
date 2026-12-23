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
	// Rows returns up to limit rows, ordered by ref, starting after the ref
	// after (the start when empty). A page may be short; only an empty one
	// means there are no more. It returns every row, not only those labelled
	// with another key: a row's label can be wrong, so only decrypting it
	// shows which key it needs.
	Rows(ctx context.Context, after string, limit int) ([]Row, error)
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

// Reencrypt moves every row not labelled with and encrypted under the
// writing key to it. It stops at the first row it cannot decrypt, whose key
// must not be retired.
//
// A pass shows the other keys can be retired only when it started after
// every instance writes with the writing key, and it moved and changed
// nothing. An instance still on an older key can write under it during the
// pass, including to rows the pass has already checked.
func (p *Provider) Reencrypt(ctx context.Context) (Reencrypted, error) {
	var done Reencrypted
	store, ok := p.store.(Reencrypter)
	if !ok {
		return done, ErrNoReencrypt
	}
	after := ""
	for {
		rows, err := store.Rows(ctx, after, reencryptBatch)
		if err != nil {
			return done, fmt.Errorf("secret/datastore: re-encrypt: %w", err)
		}
		for _, row := range rows {
			after = row.Ref
			if p.current(row) {
				continue
			}
			moved, err := p.reencrypt(ctx, store, row)
			if err != nil {
				return done, err
			}
			if moved {
				done.Moved++
			} else {
				done.Changed++
			}
		}
		if len(rows) == 0 {
			return done, nil
		}
	}
}

// current reports whether row is labelled with the writing key and is
// encrypted under it.
func (p *Provider) current(row Row) bool {
	if row.KeyID != p.keyID || len(row.Nonce) != p.gcm.NonceSize() {
		return false
	}
	_, err := p.gcm.Open(nil, row.Nonce, row.Ciphertext, nil)
	return err == nil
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
