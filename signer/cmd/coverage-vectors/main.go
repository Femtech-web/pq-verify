// SPDX-License-Identifier: MIT
// Public, deterministic test material only. Never use these keys for an account.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/trailofbits/lms-go/lms/common"
	"github.com/trailofbits/lms-go/lms/lms"
	"github.com/trailofbits/lms-go/lms/ots"
)

const version = "pq-verify-rfc8554-coverage-v1"

type vector struct {
	Label     string `json:"label"`
	Origin    string `json:"origin"`
	SeedLabel string `json:"seedLabel"`
	LmsType   uint32 `json:"lmsType"`
	OtsType   uint32 `json:"otsType"`
	Leaf      uint32 `json:"leaf"`
	PublicKey string `json:"publicKey"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

type hierarchy struct {
	Label     string `json:"label"`
	Origin    string `json:"origin"`
	Levels    uint32 `json:"levels"`
	PublicKey string `json:"publicKey"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

type document struct {
	SchemaVersion uint32      `json:"schemaVersion"`
	Generator     string      `json:"generator"`
	Reference     string      `json:"reference"`
	Limits        []string    `json:"limits"`
	LMS           []vector    `json:"lms"`
	HSS           []hierarchy `json:"hss"`
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func hx(v []byte) string  { return "0x" + hex.EncodeToString(v) }
func hash(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// The entire seed source is public. The counter avoids repeating a 32-byte block.
func deterministic(label string, count int) []byte {
	var out []byte
	for counter := uint32(0); len(out) < count; counter++ {
		out = append(out, hash([]byte(version+"/"+label), u32(counter))...)
	}
	return out[:count]
}
func verify(pub, msg, sig []byte) bool {
	p, err := lms.LmsPublicKeyFromBytes(pub)
	if err != nil {
		return false
	}
	s, err := lms.LmsSignatureFromBytes(sig)
	return err == nil && p.Verify(msg, s)
}

// Signs one real LM-OTS leaf, assigns deterministic sibling digests and folds a
// matching Merkle root. This is a verifier fixture, NOT a generated full tree.
func sparse(lt, ot, q uint32) vector {
	label := fmt.Sprintf("sparse-lms%d-ots%d-q%d", lt, ot, q)
	var id common.ID
	copy(id[:], deterministic(label+"/id", 16))
	message := deterministic(label+"/message", 32)
	private := must(ots.NewPrivateKeyFromSeed(common.Uint32ToLmotsType(ot), q, id, deterministic(label+"/seed", 32)))
	otsPublic := must(private.Public())
	otsSignature := must(private.Sign(message, bytes.NewReader(deterministic(label+"/randomizer", 32))))
	height := (lt - 4) * 5
	node := (uint32(1) << height) + q
	root := hash(id[:], u32(node), []byte{0x82, 0x82}, otsPublic.Key())
	path := make([][]byte, height)
	for level := uint32(0); level < height; level++ {
		path[level] = deterministic(fmt.Sprintf("%s/path%d", label, level), 32)
		if node&1 == 0 {
			root = hash(id[:], u32(node>>1), []byte{0x83, 0x83}, root, path[level])
		} else {
			root = hash(id[:], u32(node>>1), []byte{0x83, 0x83}, path[level], root)
		}
		node >>= 1
	}
	s := must(lms.NewLmsSignature(common.Uint32ToLmsType(lt), q, otsSignature, path))
	sig := must(s.ToBytes())
	publicKey := must(lms.NewPublicKey(common.Uint32ToLmsType(lt), common.Uint32ToLmotsType(ot), id, root))
	pub := publicKey.ToBytes()
	if !verify(pub, message, sig) {
		panic("lms-go rejected sparse fixture")
	}
	return vector{label, "root-consistent-sparse-path", label, lt, ot, q, hx(pub), hx(message), hx(sig)}
}

func fullKey(label string, lt, ot uint32) lms.LmsPrivateKey {
	var id common.ID
	copy(id[:], deterministic(label+"/id", 16))
	return must(lms.NewPrivateKeyFromSeed(common.Uint32ToLmsType(lt), common.Uint32ToLmotsType(ot), id, deterministic(label+"/seed", 32)))
}

func full(lt, ot uint32) vector {
	label := fmt.Sprintf("full-lms%d-ots%d", lt, ot)
	key := fullKey(label, lt, ot)
	message := deterministic(label+"/message", 32)
	s := must(key.Sign(message, bytes.NewReader(deterministic(label+"/randomizer", 32))))
	sig := must(s.ToBytes())
	pubKey := key.Public()
	pub := pubKey.ToBytes()
	if !verify(pub, message, sig) {
		panic("lms-go rejected full-tree fixture")
	}
	return vector{label, "full-tree-lms-go", label, lt, ot, 0, hx(pub), hx(message), hx(sig)}
}

func build() document {
	d := document{SchemaVersion: 1, Generator: version,
		Reference: "github.com/trailofbits/lms-go v0.0.0-20250218220503-d2f2806cebf9",
		Limits: []string{"All keys/seeds are deterministic public test material, not production keys",
			"Sparse cases derive a root from one honest LM-OTS leaf and arbitrary sibling digests; no full H15/H20/H25 tree was generated",
			"Full-tree LMS cases cover H5/H10 only; HSS cases use full H5 trees with mixed W1/W2/W4/W8",
			"Finite verifier fixtures do not establish signing-state safety, worst-case gas, a professional audit or every HSS parameter combination"}}
	for lt := uint32(5); lt <= 9; lt++ {
		h := (lt - 4) * 5
		for ot := uint32(1); ot <= 4; ot++ {
			for _, q := range []uint32{0, uint32(1) << (h - 1), (uint32(1) << h) - 1} {
				d.LMS = append(d.LMS, sparse(lt, ot, q))
			}
		}
	}
	for lt := uint32(5); lt <= 6; lt++ {
		for ot := uint32(1); ot <= 4; ot++ {
			d.LMS = append(d.LMS, full(lt, ot))
		}
	}
	// One full eight-level hierarchy. Every key certifies its unique child using
	// leaf 0 and signs its final 32-byte test message using leaf 1. Prefix cases
	// reuse the exact same child certificate bytes, never sign another digest
	// with a reused leaf. Nothing here is an operational HSS signing service.
	keys := make([]lms.LmsPrivateKey, 8)
	publicKeys := make([][]byte, 8)
	for level := range keys {
		keys[level] = fullKey(fmt.Sprintf("hss-level%d", level), 5, uint32(level%4+1))
		p := keys[level].Public()
		publicKeys[level] = p.ToBytes()
	}
	certificates := make([][]byte, 7)
	for level := range certificates {
		label := fmt.Sprintf("hss-level%d/certificate", level)
		s := must(keys[level].Sign(publicKeys[level+1], bytes.NewReader(deterministic(label, 32))))
		certificates[level] = must(s.ToBytes())
		if !verify(publicKeys[level], publicKeys[level+1], certificates[level]) {
			panic("invalid child certificate")
		}
	}
	// The bottom key has not certified a child, so burn leaf 0 with a public test
	// message to give every final signature the same nonzero leaf index.
	must(keys[7].Sign([]byte("public unused test leaf"), bytes.NewReader(deterministic("hss-level7/burn", 32))))
	for level := range keys {
		label := fmt.Sprintf("hss-%d-levels", level+1)
		message := deterministic(label+"/message", 32)
		s := must(keys[level].Sign(message, bytes.NewReader(deterministic(label+"/randomizer", 32))))
		last := must(s.ToBytes())
		if !verify(publicKeys[level], message, last) || keys[level].Q() != 2 {
			panic("invalid final hierarchy signature")
		}
		signature := u32(uint32(level))
		for parent := 0; parent < level; parent++ {
			signature = append(signature, certificates[parent]...)
			signature = append(signature, publicKeys[parent+1]...)
		}
		signature = append(signature, last...)
		d.HSS = append(d.HSS, hierarchy{label, "full-tree-mixed-H5-hierarchy", uint32(level + 1), hx(append(u32(uint32(level+1)), publicKeys[0]...)), hx(message), hx(signature)})
	}
	return d
}

func main() {
	out := flag.String("out", "../test/vectors/coverage.json", "public fixture path")
	check := flag.Bool("check", false, "reproduce and compare without changing the fixture")
	flag.Parse()
	data := must(json.MarshalIndent(build(), "", "  "))
	data = append(data, '\n')
	if *check {
		if !bytes.Equal(must(os.ReadFile(*out)), data) {
			panic("coverage fixture differs from deterministic reproduction")
		}
	} else if err := os.WriteFile(*out, data, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("Coverage fixture: 68 LMS vectors (20 pairs;8 full-tree),8 HSS levels; reproduced=%v\n", *check)
}
