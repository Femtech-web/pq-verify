// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
package keystore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/femtech-web/pq-verify/signer/internal/hbs"
)

// H5 test keys exercise lifecycle with the same LM-OTS code in less time.
var testConfig = Config{Params: hbs.Params{LmsType: 5, OtsType: 3}, ReservedTail: 2}

func digest(s string) [32]byte { return sha256.Sum256([]byte(s)) }
func newStore(t *testing.T) (string, *Keystore) {
	t.Helper()
	dir := t.TempDir()
	if err := Create(dir, testConfig); err != nil {
		t.Fatal(err)
	}
	ks, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ks.Close() })
	return dir, ks
}
func mustSign(t *testing.T, ks *Keystore, label string) ([]byte, uint32) {
	t.Helper()
	d := digest(label)
	s, q, err := ks.Sign(d, false)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ks.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !hbs.Verify(pub, d[:], s) {
		t.Fatal("released invalid signature")
	}
	return s, q
}
func TestSequentialSigningHasNoChainDependencyOrWindow(t *testing.T) {
	_, ks := newStore(t)
	for i := uint32(0); i < 20; i++ {
		if _, q := mustSign(t, ks, fmt.Sprint(i)); q != i {
			t.Fatalf("q=%d want %d", q, i)
		}
	}
}
func TestIdempotentRetry(t *testing.T) {
	_, ks := newStore(t)
	a, qa := mustSign(t, ks, "same")
	b, qb := mustSign(t, ks, "same")
	next, err := ks.Next()
	if err != nil || qa != qb || string(a) != string(b) || next != 1 {
		t.Fatalf("retry changed signature or consumed leaf: %d %v", next, err)
	}
}
func TestExclusiveOpenAndConcurrentCreate(t *testing.T) {
	dir, _ := newStore(t)
	if _, err := Open(dir); !errors.Is(err, ErrLocked) {
		t.Fatal("second opener accepted")
	}
	fresh := t.TempDir()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if Create(fresh, testConfig) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok != 1 {
		t.Fatalf("concurrent key creation successes %d", ok)
	}
}
func TestConcurrentSigningNeverSharesLeaf(t *testing.T) {
	_, ks := newStore(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[uint32]bool{}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, q := mustSign(t, ks, fmt.Sprintf("worker-%d", i))
			mu.Lock()
			defer mu.Unlock()
			if seen[q] {
				t.Errorf("shared leaf %d", q)
			}
			seen[q] = true
		}(i)
	}
	wg.Wait()
	if len(seen) != 8 {
		t.Fatal("not all workers signed")
	}
}
func TestCrashStagesNeverReclaimReservation(t *testing.T) {
	for _, stage := range []Stage{AfterReserve, AfterSign, AfterPersist} {
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			dir, ks := newStore(t)
			ks.InjectCrash(stage)
			if _, _, err := ks.Sign(digest("crashed"), false); err == nil {
				t.Fatal("no crash")
			}
			ks.Close()
			ks, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer ks.Close()
			next, err := ks.Next()
			if err != nil || next != 1 {
				t.Fatalf("reservation not durable: %d %v", next, err)
			}
			if stage == AfterPersist {
				if _, q := mustSign(t, ks, "crashed"); q != 0 {
					t.Fatal("persisted retry did not return original")
				}
			}
			if _, q := mustSign(t, ks, "fresh"); q != 1 {
				t.Fatalf("burned reservation reused at %d", q)
			}
		})
	}
}
func TestStateRollbackCrossChecksJournal(t *testing.T) {
	dir, ks := newStore(t)
	stale, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	mustSign(t, ks, "first")
	if err := os.WriteFile(filepath.Join(dir, "state.json"), stale, 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := ks.Next()
	if err != nil || next != 1 {
		t.Fatalf("stale capacity %d %v", next, err)
	}
	if _, q := mustSign(t, ks, "second"); q != 1 {
		t.Fatal("state rollback reused released leaf")
	}
}
func TestJournalLossNeverRewindsState(t *testing.T) {
	dir, ks := newStore(t)
	mustSign(t, ks, "first")
	if err := os.Remove(ks.recordPath(0)); err != nil {
		t.Fatal(err)
	}
	ks.InjectCrash(AfterSign)
	ks.Sign(digest("crashed"), false)
	ks.Close()
	ks, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	if _, q := mustSign(t, ks, "fresh"); q != 2 {
		t.Fatal("journal loss reused reserved leaf")
	}
}
func TestMissingStateFailsClosed(t *testing.T) {
	dir, ks := newStore(t)
	mustSign(t, ks, "first")
	if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	// Even an idempotent retry refuses without state. There is no restore/reclaim API.
	if _, _, err := ks.Sign(digest("first"), false); !errors.Is(err, ErrNoState) {
		t.Fatalf("missing state accepted: %v", err)
	}
}
func TestForeignStateAndJournalRefused(t *testing.T) {
	dir, ks := newStore(t)
	other, ks2 := newStore(t)
	mustSign(t, ks2, "other")
	data, err := os.ReadFile(filepath.Join(other, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.Sign(digest("x"), false); !errors.Is(err, ErrForeign) {
		t.Fatalf("foreign state accepted: %v", err)
	}
	// Fresh own state with foreign journal must also fail.
	if err := ks.writeState(stateFile{}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(ks2.recordPath(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ks.recordPath(0), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.Sign(digest("x"), false); !errors.Is(err, ErrForeign) {
		t.Fatalf("foreign journal accepted: %v", err)
	}
}
func TestTempRecordsAndTornWrites(t *testing.T) {
	dir, ks := newStore(t)
	a, _ := mustSign(t, ks, "same")
	if err := os.Rename(ks.recordPath(0), ks.recordPath(0)+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "journal", "0000000001.json.tmp"), []byte(`{"leaf":1`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, q := mustSign(t, ks, "same")
	if q != 0 || string(a) != string(b) {
		t.Fatal("complete tmp record lost idempotence")
	}
	if _, q := mustSign(t, ks, "new"); q != 1 {
		t.Fatal("complete temp record reused")
	}
}
func TestExhaustionAndRotationReserve(t *testing.T) {
	_, ks := newStore(t)
	for q := uint32(0); q < 30; q++ {
		if _, got := mustSign(t, ks, fmt.Sprint(q)); got != q {
			t.Fatal("wrong leaf")
		}
	}
	if _, _, err := ks.Sign(digest("ordinary"), false); !errors.Is(err, ErrExhausted) {
		t.Fatal("ordinary action used rotation reserve")
	}
	for q := uint32(30); q < 32; q++ {
		if _, got, err := ks.Sign(digest(fmt.Sprint(q)), true); err != nil || got != q {
			t.Fatalf("reserved rotation %d %v", got, err)
		}
	}
	if _, _, err := ks.Sign(digest("after-capacity"), true); !errors.Is(err, ErrExhausted) {
		t.Fatal("signed beyond capacity")
	}
}
func TestJournalLeafMismatchRejected(t *testing.T) {
	_, ks := newStore(t)
	s, _ := mustSign(t, ks, "first")
	rec := record{Leaf: 1, Digest: hex.EncodeToString(digestSlice("first")), Signature: hex.EncodeToString(s), Key: ks.key.ID}
	if err := writeDurable(ks.recordPath(1), rec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.Sign(digest("first"), false); err == nil {
		t.Fatal("mismatching journal leaf accepted")
	}
}
func digestSlice(label string) []byte { d := digest(label); return d[:] }
func TestInvalidSeedOrStateRefused(t *testing.T) {
	dir, ks := newStore(t)
	ks.key.Seed = "00"
	if err := writeDurable(filepath.Join(dir, "key.json"), ks.key); err != nil {
		t.Fatal(err)
	}
	ks.Close()
	if reopened, err := Open(dir); err == nil {
		reopened.Close()
		t.Fatal("truncated seed accepted")
	}
	_, ks2 := newStore(t)
	if err := ks2.writeState(stateFile{Next: 1, Released: 2}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks2.Sign(digest("x"), false); err == nil {
		t.Fatal("invalid state bounds accepted")
	}
}
