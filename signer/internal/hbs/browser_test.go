package hbs

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The demo's in-browser TypeScript signer (demo/src/lib/lms) wrote this fixture from public
// seeds. lms-go, given the same seed, identifier, leaf and randomizer, must produce the
// same bytes for every leaf, and must reject the fixture's altered cases.
func TestBrowserSignerMatchesLmsGo(t *testing.T) {
	raw, err := os.ReadFile("../../../test/vectors/browser-signer/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Seed       string `json:"seed"`
		Identifier string `json:"identifier"`
		Cases      []struct {
			Label      string  `json:"label"`
			PublicKey  string  `json:"publicKey"`
			Message    string  `json:"message"`
			Signature  string  `json:"signature"`
			Valid      bool    `json:"valid"`
			Leaf       *uint32 `json:"leaf"`
			Randomizer string  `json:"randomizer"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	params := Params{LmsType: 5, OtsType: 3}
	seed := decode(fixture.Seed)
	var id [IDLen]byte
	copy(id[:], decode(fixture.Identifier))
	public, err := PublicKey(params, id, seed)
	if err != nil {
		t.Fatal(err)
	}

	leaves := map[uint32]bool{}
	for _, c := range fixture.Cases {
		key, message, signature := decode(c.PublicKey), decode(c.Message), decode(c.Signature)
		if got := Verify(key, message, signature); got != c.Valid {
			t.Errorf("%s: lms-go verify=%v, fixture says %v", c.Label, got, c.Valid)
		}
		if c.Leaf == nil {
			continue
		}
		if !bytes.Equal(key, public) {
			t.Fatalf("%s: lms-go derives a different public key from the fixture seed", c.Label)
		}
		private, err := KeyAt(params, id, seed, *c.Leaf)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := private.Sign(message, bytes.NewReader(decode(c.Randomizer)))
		if err != nil {
			t.Fatal(err)
		}
		mine, err := sig.ToBytes()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(mine, signature) {
			t.Errorf("%s: lms-go signature differs from the browser signer's", c.Label)
		}
		leaves[*c.Leaf] = true
	}
	if len(leaves) != 32 {
		t.Fatalf("expected all 32 leaves, got %d", len(leaves))
	}
}
