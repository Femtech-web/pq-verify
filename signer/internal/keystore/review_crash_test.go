// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
package keystore

import (
	"os"
	"path/filepath"
	"testing"
)

// This test demonstrates an unresolved operational risk. Passing means
// rollback DOES reproduce two valid signatures sharing a one-time leaf.
func TestResidualFullDirectoryRollbackReusesLeaf(t *testing.T) {
	dir, ks := newStore(t)
	stale, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	first, q1 := mustSign(t, ks, "before-rollback")
	if err := os.WriteFile(filepath.Join(dir, "state.json"), stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ks.recordPath(0)); err != nil {
		t.Fatal(err)
	}
	second, q2 := mustSign(t, ks, "after-rollback")
	if q1 != q2 || string(first) == string(second) {
		t.Fatal("expected documented full rollback vulnerability")
	}
	t.Log("Residual demonstrated: rolling back all mutable state reused a leaf; software-only signer cannot detect this")
}

func TestResidualClonedDirectoryReusesLeaf(t *testing.T) {
	dir, ks := newStore(t)
	clone := t.TempDir()
	for _, name := range []string{"key.json", "state.json"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clone, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(clone, "journal"), 0o700); err != nil {
		t.Fatal(err)
	}
	ks2, err := Open(clone)
	if err != nil {
		t.Fatal(err)
	}
	defer ks2.Close()
	_, a := mustSign(t, ks, "machine-A")
	_, b := mustSign(t, ks2, "machine-B")
	if a != b {
		t.Fatal("expected documented clone risk")
	}
	t.Log("Residual demonstrated: copied key directory bypasses local process lock and reuses a leaf")
}
