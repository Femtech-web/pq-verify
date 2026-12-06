// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
package keystore

import "testing"

func TestFreshEntropy(t *testing.T) {
	_, a := newStore(t)
	_, b := newStore(t)
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("separately generated keys match")
	}
}
