// SPDX-License-Identifier: MIT
package keystore

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/femtech-web/pq-verify/signer/internal/hbs"
)

// A closed handle has released the directory lock. If it could still sign, it
// and a newly opened handle could release the same leaf for two digests.
func TestClosedHandleRefusesToSign(t *testing.T) {
	dir, first := newStore(t)
	mustSign(t, first, "before close")
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := first.Sign(digest("after close"), false); !errors.Is(err, ErrClosed) {
		t.Fatalf("Sign after Close: got %v, want ErrClosed", err)
	}
	if _, err := first.Next(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Next after Close: got %v, want ErrClosed", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	second, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, q := mustSign(t, second, "new handle"); q != 1 {
		t.Fatalf("new handle signed leaf %d, want 1", q)
	}
}

// Journal records are created, never replaced. A second, conflicting record for
// one leaf (what two racing handles would produce) is refused, and the leftover
// attempt makes the journal inconsistent so signing stops instead of continuing.
func TestConflictingJournalRecordStopsSigning(t *testing.T) {
	_, ks := newStore(t)
	mustSign(t, ks, "first")
	other := digest("conflicting")
	sig, err := hbs.SignAt(ks.key.Params, ks.id, ks.seed, 0, other[:])
	if err != nil {
		t.Fatal(err)
	}
	conflict := record{Leaf: 0, Digest: hex.EncodeToString(other[:]), Signature: hex.EncodeToString(sig), Key: ks.key.ID}
	if err := writeNew(ks.recordPath(0), conflict); err == nil {
		t.Fatal("replaced an existing journal record")
	}
	if _, err := ks.Journal(); err == nil {
		t.Fatal("journal accepted two signatures for one leaf")
	}
	if _, _, err := ks.Sign(digest("next"), false); err == nil {
		t.Fatal("signed after a conflicting record appeared")
	}
}
