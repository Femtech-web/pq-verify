// SPDX-License-Identifier: MIT
package keystore

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestJournalCorruptionStopsCachedAndUnrelatedSigning(t *testing.T) {
	for _, requested := range []string{"persisted", "unrelated"} {
		t.Run(requested, func(t *testing.T) {
			_, ks := newStore(t)
			mustSign(t, ks, "persisted")
			var r record
			if err := readJSON(ks.recordPath(0), &r); err != nil {
				t.Fatal(err)
			}
			sig, err := hex.DecodeString(r.Signature)
			if err != nil {
				t.Fatal(err)
			}
			sig[len(sig)-1] ^= 1
			r.Signature = hex.EncodeToString(sig)
			if err := writeDurable(ks.recordPath(0), r); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(ks.dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := ks.Sign(digest(requested), false); err == nil {
				t.Fatal("signing proceeded with a cryptographically corrupt journal")
			}
			after, err := os.ReadFile(filepath.Join(ks.dir, "state.json"))
			if err != nil || string(after) != string(before) {
				t.Fatal("refusing corruption consumed or rewound state")
			}
		})
	}
}

func TestJournalDigestCorruptionStopsSigning(t *testing.T) {
	_, ks := newStore(t)
	mustSign(t, ks, "persisted")
	var r record
	if err := readJSON(ks.recordPath(0), &r); err != nil {
		t.Fatal(err)
	}
	r.Digest = hex.EncodeToString(digestSlice("altered-record"))
	if err := writeDurable(ks.recordPath(0), r); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.Sign(digest("unrelated"), false); err == nil {
		t.Fatal("journal digest and signature mismatch was ignored")
	}
}

func TestPublicKeyCacheCannotBeModifiedByCaller(t *testing.T) {
	_, ks := newStore(t)
	key, err := ks.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), key...)
	key[24] ^= 1
	again, err := ks.PublicKey()
	if err != nil || string(again) != string(original) {
		t.Fatal("caller mutated the journal verification key")
	}
	mustSign(t, ks, "still-valid")
}

// The Go signer has no submission API. Losing contact with a relayer, or a
// dropped/replaced/reverted transaction, cannot refund persisted signing state.
// This checks durable state across restart without simulating an Ethereum RPC.
func TestSubmissionOutcomeDoesNotReleaseSigningLeaf(t *testing.T) {
	dir, ks := newStore(t)
	first, q := mustSign(t, ks, "pending-authorization")
	if q != 0 {
		t.Fatal("wrong first index")
	}
	ks.Close() // Signature was returned; nothing was submitted or confirmed.
	ks, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	retry, q := mustSign(t, ks, "pending-authorization")
	if q != 0 || string(retry) != string(first) {
		t.Fatal("network-independent retry changed the signature or index")
	}
	if _, q := mustSign(t, ks, "replacement-with-new-deadline"); q != 1 {
		t.Fatal("replacement reused an exposed one-time key")
	}
	if _, q := mustSign(t, ks, "next-authorization-after-failure"); q != 2 {
		t.Fatal("an unconfirmed instruction refunded a signing leaf")
	}
}

func TestCorruptStateAndChangedSeedFailClosed(t *testing.T) {
	t.Run("torn-state", func(t *testing.T) {
		dir, ks := newStore(t)
		mustSign(t, ks, "released")
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"next":`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ks.Sign(digest("another"), false); err == nil {
			t.Fatal("torn state accepted")
		}
	})
	t.Run("same-identifier-changed-seed", func(t *testing.T) {
		dir, ks := newStore(t)
		mustSign(t, ks, "released")
		seed, err := hex.DecodeString(ks.key.Seed)
		if err != nil {
			t.Fatal(err)
		}
		seed[0] ^= 1
		ks.key.Seed = hex.EncodeToString(seed)
		if err := writeDurable(filepath.Join(dir, "key.json"), ks.key); err != nil {
			t.Fatal(err)
		}
		ks.Close()
		ks, err = Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ks.Close()
		if _, _, err := ks.Sign(digest("another"), false); err == nil {
			t.Fatal("old signatures did not bind the persisted signing identity")
		}
	})
}
