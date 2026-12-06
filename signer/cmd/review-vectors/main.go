// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
// Review vectors: fresh RFC 8554 vectors from Trail of Bits' lms-go, plus
// structured mutations whose expected verdicts come from lms-go. Emits a
// Solidity library with the data embedded as hex.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/trailofbits/lms-go/lms/common"
	"github.com/trailofbits/lms-go/lms/lms"
	"github.com/trailofbits/lms-go/lms/ots"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func rnd(n int) []byte {
	b := make([]byte, n)
	must(rand.Read(b))
	return b
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func lmsTC(t uint32) common.LmsAlgorithmType    { return common.Uint32ToLmsType(t) }
func otsTC(t uint32) common.LmsOtsAlgorithmType { return common.Uint32ToLmotsType(t) }

var otsP = map[uint32]int{1: 265, 2: 133, 3: 67, 4: 34}

func height(lt uint32) int { return int(must(lmsTC(lt).LmsParams()).H) }

// oracle is lms-go's verdict on raw bytes; any parse error is invalid.
func oracle(pub, msg, sig []byte) bool {
	p, err := lms.LmsPublicKeyFromBytes(pub)
	if err != nil {
		return false
	}
	s, err := lms.LmsSignatureFromBytes(sig)
	if err != nil {
		return false
	}
	return p.Verify(msg, s)
}

// synth signs msg at leaf q with lms-go's LM-OTS and a random authentication
// path, then derives the root. lms-go must accept the result.
func synth(lt, ot, q uint32, msg []byte) (pub, sig []byte) {
	var id common.ID
	copy(id[:], rnd(16))
	priv := must(ots.NewPrivateKeyFromSeed(otsTC(ot), q, id, rnd(32)))
	opub := must(priv.Public())
	osig := must(priv.Sign(msg, nil))
	h := height(lt)
	node := (uint32(1) << h) + q
	tmp := sha(id[:], u32(node), []byte{0x82, 0x82}, opub.Key())
	path := make([][]byte, h)
	for i := 0; i < h; i++ {
		path[i] = rnd(32)
		parent := node >> 1
		if node&1 == 1 {
			tmp = sha(id[:], u32(parent), []byte{0x83, 0x83}, path[i], tmp)
		} else {
			tmp = sha(id[:], u32(parent), []byte{0x83, 0x83}, tmp, path[i])
		}
		node = parent
	}
	ls := must(lms.NewLmsSignature(lmsTC(lt), q, osig, path))
	sig = must(ls.ToBytes())
	lp := must(lms.NewPublicKey(lmsTC(lt), otsTC(ot), id, tmp))
	pub = lp.ToBytes()
	if !oracle(pub, msg, sig) {
		panic(fmt.Sprintf("lms-go rejected synthetic lms=%d ots=%d q=%d", lt, ot, q))
	}
	return
}

func sha(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// realSign builds the full tree (lms-go) and signs at leaf q.
func realSign(lt, ot uint32, id []byte, seed []byte, q uint32, msg []byte) (pub, sig []byte) {
	raw := append(append(append(u32(lt), u32(ot)...), u32(q)...), id...)
	raw = append(raw, seed...)
	key := must(lms.LmsPrivateKeyFromBytes(raw))
	s := must(key.Sign(msg, nil))
	sig = must(s.ToBytes())
	p := key.Public()
	pub = p.ToBytes()
	if binary.BigEndian.Uint32(sig[0:4]) != q || !oracle(pub, msg, sig) {
		panic("realSign self-check failed")
	}
	return
}

// Mutation descriptor: kind u8 | a u32 | b u32 | expect u8 (10 bytes).
const (
	mIdentity  = 0
	mSigSetU32 = 1
	mKeySetU32 = 2
	mSigXor    = 3
	mKeyXor    = 4
	mMsgXor    = 5
	mSigTrunc  = 6
	mSigExtend = 7
	mKeyResize = 8
	mMsgResize = 9
	mSigSwap32 = 10
)

type mut struct {
	kind uint8
	a, b uint32
}

func apply(m mut, pub, msg, sig []byte) ([]byte, []byte, []byte) {
	pub, msg, sig = bytes.Clone(pub), bytes.Clone(msg), bytes.Clone(sig)
	switch m.kind {
	case mIdentity:
	case mSigSetU32:
		binary.BigEndian.PutUint32(sig[m.a:], m.b)
	case mKeySetU32:
		binary.BigEndian.PutUint32(pub[m.a:], m.b)
	case mSigXor:
		sig[m.a] ^= byte(m.b)
	case mKeyXor:
		pub[m.a] ^= byte(m.b)
	case mMsgXor:
		msg[m.a] ^= byte(m.b)
	case mSigTrunc:
		sig = sig[:m.a]
	case mSigExtend:
		for i := uint32(0); i < m.a; i++ {
			sig = append(sig, 0xab)
		}
	case mKeyResize:
		pub = resize(pub, int(m.a))
	case mMsgResize:
		msg = resize(msg, int(m.a))
	case mSigSwap32:
		var t [32]byte
		copy(t[:], sig[m.a:m.a+32])
		copy(sig[m.a:m.a+32], sig[m.b:m.b+32])
		copy(sig[m.b:m.b+32], t[:])
	}
	return pub, msg, sig
}

func resize(b []byte, n int) []byte {
	if n <= len(b) {
		return b[:n]
	}
	return append(b, make([]byte, n-len(b))...)
}

func mutations(lt, ot uint32, pub, msg, sig []byte, perElement bool) []mut {
	p := otsP[ot]
	h := height(lt)
	q := binary.BigEndian.Uint32(sig[0:4])
	lmsOff := uint32(40 + 32*p)
	pathOff := lmsOff + 4
	L := uint32(len(sig))
	var ms []mut
	add := func(k uint8, a, b uint32) { ms = append(ms, mut{k, a, b}) }
	add(mIdentity, 0, 0)
	for _, v := range []uint32{q ^ 1, q + 1, (1 << h) - 1 - q, 1 << h, (1 << h) + q, q | 1<<31, 1<<(h+1) - 1, 0xffffffff} {
		if v != q {
			add(mSigSetU32, 0, v)
		}
	}
	otsVals := []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 16, 0x100 + ot, 0x01000000 + ot, 0xffffffff}
	lmsVals := []uint32{0, 4, 5, 6, 7, 8, 9, 10, 14, 15, 19, 20, 24, 0x100 + lt, 0x01000000 + lt, 0xffffffff}
	for _, v := range otsVals {
		if v != ot {
			add(mSigSetU32, 4, v)
			add(mKeySetU32, 4, v)
		}
	}
	for _, v := range lmsVals {
		if v != lt {
			add(mSigSetU32, lmsOff, v)
			add(mKeySetU32, 0, v)
		}
	}
	for _, n := range []uint32{0, 3, 4, 7, 8, 11, 12, 39, 40, lmsOff - 1, lmsOff, lmsOff + 3, lmsOff + 4, L - 32, L - 1} {
		add(mSigTrunc, n, 0)
	}
	for _, n := range []uint32{1, 31, 32, 33, 64} {
		add(mSigExtend, n, 0)
	}
	for _, off := range []uint32{0, 3, 4, 7, 8, 39, lmsOff, lmsOff + 3} {
		add(mSigXor, off, 0x01)
	}
	add(mSigXor, 8, 0x80)
	if perElement {
		for i := 0; i < p; i++ {
			add(mSigXor, uint32(40+32*i), 0x01)
			add(mSigXor, uint32(40+32*i+31), 0x80)
		}
		for i := 0; i < h; i++ {
			add(mSigXor, pathOff+uint32(32*i), 0x01)
			add(mSigXor, pathOff+uint32(32*i+31), 0x80)
		}
	} else {
		add(mSigXor, 40, 0x01)
		add(mSigXor, lmsOff-1, 0x80)
		add(mSigXor, pathOff, 0x01)
		add(mSigXor, L-1, 0x80)
	}
	add(mSigSwap32, pathOff, pathOff+32)
	add(mSigSwap32, pathOff+uint32(32*(h-2)), pathOff+uint32(32*(h-1)))
	add(mSigSwap32, 40, 72)
	add(mSigSwap32, 8, 40)
	for _, off := range []uint32{0, 3, 4, 7, 8, 23, 24, 55} {
		add(mKeyXor, off, 0x01)
	}
	for _, n := range []uint32{0, 8, 24, 55, 57, 60} {
		add(mKeyResize, n, 0)
	}
	if len(msg) > 0 {
		add(mMsgXor, 0, 0x01)
		add(mMsgXor, uint32(len(msg)-1), 0x80)
		add(mMsgResize, uint32(len(msg)-1), 0)
	}
	add(mMsgResize, uint32(len(msg)+1), 0)
	add(mMsgResize, uint32(len(msg)+32), 0)
	return ms
}

func encodeMuts(lt, ot uint32, pub, msg, sig []byte, ms []mut) (string, int) {
	var out []byte
	valid := 0
	for _, m := range ms {
		p2, m2, s2 := apply(m, pub, msg, sig)
		v := oracle(p2, m2, s2)
		e := byte(0)
		if v {
			e = 1
			valid++
		}
		out = append(out, m.kind)
		out = append(out, u32(m.a)...)
		out = append(out, u32(m.b)...)
		out = append(out, e)
	}
	return hex.EncodeToString(out), valid
}

type vec struct {
	lt, ot, q     uint32
	pub, msg, sig []byte
	muts          string
	nMut, nValid  int
}

func hx(b []byte) string { return `hex"` + hex.EncodeToString(b) + `"` }

func main() {
	out := os.Args[1]
	var sb strings.Builder
	sb.WriteString("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.28;\n\n")
	sb.WriteString("// GENERATED by signer/cmd/review-vectors (make vectors) with github.com/trailofbits/lms-go v0.0.0-20250218220503-d2f2806cebf9.\n")
	sb.WriteString("// Every vector marked valid was accepted by lms-go; every mutation verdict is lms-go's.\n\n")
	sb.WriteString("library ReviewVectors {\n")
	sb.WriteString("    struct Vec {\n        uint32 lmsType;\n        uint32 otsType;\n        uint32 q;\n        bytes pub;\n        bytes message;\n        bytes sig;\n        bytes mutations;\n    }\n\n")

	// 1. Parameter matrix: every SHA-256/M32 LMS type x every SHA-256/N32 LM-OTS type.
	msgLens := []int{0, 1, 31, 32, 33, 63, 64, 65, 1000, 32, 32, 0}
	var vecs []vec
	k := 0
	for lt := uint32(5); lt <= 9; lt++ {
		h := height(lt)
		max := uint32(1)<<h - 1
		alt := uint32(0xAAAAAAAA) & max
		qs := map[uint32][]uint32{1: {max}, 2: {alt}, 3: {0, max}, 4: {alt ^ max, max}}
		for ot := uint32(1); ot <= 4; ot++ {
			for _, q := range qs[ot] {
				msg := rnd(msgLens[k%len(msgLens)])
				k++
				pub, sig := synth(lt, ot, q, msg)
				// per-element flips on one vector per (lms, ots) pair
				ms := mutations(lt, ot, pub, msg, sig, q == qs[ot][0])
				m, nv := encodeMuts(lt, ot, pub, msg, sig, ms)
				if nv != 1 {
					panic(fmt.Sprintf("lms-go accepted %d mutations for lms=%d ots=%d", nv, lt, ot))
				}
				vecs = append(vecs, vec{lt, ot, q, pub, msg, sig, m, len(ms), nv})
			}
		}
	}
	fmt.Fprintf(&sb, "    uint256 internal constant MATRIX_LENGTH = %d;\n\n", len(vecs))
	sb.WriteString("    function matrix(uint256 i) internal pure returns (Vec memory) {\n")
	totalMut := 0
	for i, v := range vecs {
		fmt.Fprintf(&sb, "        if (i == %d) return Vec(%d, %d, %d, %s, %s, %s, %s);\n", i, v.lt, v.ot, v.q, hx(v.pub), hx(v.msg), hx(v.sig), `hex"`+v.muts+`"`)
		totalMut += v.nMut
	}
	sb.WriteString("        revert(\"matrix index\");\n    }\n\n")
	fmt.Fprintf(os.Stderr, "matrix: %d vectors, %d lms-go mutation verdicts\n", len(vecs), totalMut)

	// 2. A real H5/W4 tree (lms-go builds every leaf), plus trees sharing I or seed.
	idA, seedA := rnd(16), rnd(32)
	idC, seedB := rnd(16), rnd(32)
	msg := rnd(32)
	sb.WriteString("    // Real LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W4 trees, all signing the same 32-byte message.\n")
	fmt.Fprintf(&sb, "    function realMessage() internal pure returns (bytes memory) { return %s; }\n", hx(msg))
	var pubA []byte
	for _, q := range []uint32{0, 1, 2, 31} {
		pub, sig := realSign(6-1, 3, idA, seedA, q, msg)
		pubA = pub
		fmt.Fprintf(&sb, "    function realA%d() internal pure returns (bytes memory) { return %s; }\n", q, hx(sig))
	}
	fmt.Fprintf(&sb, "    function realAPub() internal pure returns (bytes memory) { return %s; }\n", hx(pubA))
	pubB, sigB := realSign(5, 3, idA, seedB, 0, msg)
	fmt.Fprintf(&sb, "    // Same I as tree A, different seed.\n    function realBPub() internal pure returns (bytes memory) { return %s; }\n", hx(pubB))
	fmt.Fprintf(&sb, "    function realB0() internal pure returns (bytes memory) { return %s; }\n", hx(sigB))
	pubC, sigC := realSign(5, 3, idC, seedA, 0, msg)
	fmt.Fprintf(&sb, "    // Same seed as tree A, different I.\n    function realCPub() internal pure returns (bytes memory) { return %s; }\n", hx(pubC))
	fmt.Fprintf(&sb, "    function realC0() internal pure returns (bytes memory) { return %s; }\n", hx(sigC))
	// ERC-7913: tree A leaf 3 signs the raw 32-byte hash; leaf 4 signs sha256(hash).
	hash := rnd(32)
	_, s3 := realSign(5, 3, idA, seedA, 3, hash)
	_, s4 := realSign(5, 3, idA, seedA, 4, sha(hash))
	fmt.Fprintf(&sb, "    function adapterHash() internal pure returns (bytes32) { return bytes32(%s); }\n", hx(hash))
	fmt.Fprintf(&sb, "    function realA3OverHash() internal pure returns (bytes memory) { return %s; }\n", hx(s3))
	fmt.Fprintf(&sb, "    function realA4OverSha256Hash() internal pure returns (bytes memory) { return %s; }\n\n", hx(s4))

	// 3. Parameter sets outside Bedrock's set that lms-go accepts (SP 800-208 SHA-256/192).
	sb.WriteString("    // lms-go-valid vectors on SHA-256/192 sets (SP 800-208), which Bedrock does not support.\n")
	for _, c := range []struct {
		name   string
		lt, ot uint32
	}{{"M24H5N24W4", 0x0A, 0x07}, {"M24H5N24W8", 0x0A, 0x08}} {
		m := rnd(32)
		pub, sig := realSign(c.lt, c.ot, rnd(16), rnd(32), 1, m)
		fmt.Fprintf(&sb, "    function unsupported%s() internal pure returns (bytes memory pub, bytes memory message, bytes memory sig) {\n        return (%s, %s, %s);\n    }\n", c.name, hx(pub), hx(m), hx(sig))
	}
	// Mixed M32 tree with N24 OTS: emit only if lms-go accepts it.
	func() {
		defer func() { recover() }()
		m := rnd(32)
		pub, sig := realSign(5, 0x07, rnd(16), rnd(32), 0, m)
		fmt.Fprintf(&sb, "    function unsupportedM32H5N24W4() internal pure returns (bytes memory pub, bytes memory message, bytes memory sig) {\n        return (%s, %s, %s);\n    }\n", hx(pub), hx(m), hx(sig))
		fmt.Fprintln(os.Stderr, "mixed M32/N24 accepted by lms-go: emitted")
	}()
	sb.WriteString("\n")

	// 4. HSS (RFC 8554 Section 6), each level a real lms-go key.
	hss := func(name string, params [][2]uint32, leaves []uint32) {
		L := len(params)
		var pubs, ids, seeds [][]byte
		for i := 0; i < L; i++ {
			ids = append(ids, rnd(16))
			seeds = append(seeds, rnd(32))
			p, _ := realSign(params[i][0], params[i][1], ids[i], seeds[i], 0, []byte{})
			pubs = append(pubs, p)
		}
		m := rnd(48)
		sig := u32(uint32(L - 1))
		for i := 0; i < L-1; i++ {
			_, s := realSign(params[i][0], params[i][1], ids[i], seeds[i], leaves[i], pubs[i+1])
			fmt.Fprintf(&sb, "    function %sSig%d() internal pure returns (bytes memory) { return %s; }\n", name, i, hx(s))
			sig = append(sig, s...)
			sig = append(sig, pubs[i+1]...)
		}
		_, s := realSign(params[L-1][0], params[L-1][1], ids[L-1], seeds[L-1], leaves[L-1], m)
		fmt.Fprintf(&sb, "    function %sSig%d() internal pure returns (bytes memory) { return %s; }\n", name, L-1, hx(s))
		sig = append(sig, s...)
		for i := 0; i < L; i++ {
			fmt.Fprintf(&sb, "    function %sPub%d() internal pure returns (bytes memory) { return %s; }\n", name, i, hx(pubs[i]))
		}
		fmt.Fprintf(&sb, "    function %sMessage() internal pure returns (bytes memory) { return %s; }\n", name, hx(m))
		fmt.Fprintf(&sb, "    uint256 internal constant %s_LEVELS = %d;\n\n", strings.ToUpper(name), L)
	}
	hss("hss3", [][2]uint32{{6, 3}, {5, 4}, {5, 2}}, []uint32{1023, 7, 30})
	hss("hss8", [][2]uint32{{5, 4}, {5, 4}, {5, 4}, {5, 4}, {5, 4}, {5, 4}, {5, 4}, {5, 4}}, []uint32{0, 1, 2, 3, 28, 29, 30, 31})

	sb.WriteString("}\n")
	must(0, os.WriteFile(out, []byte(sb.String()), 0o644))
	fmt.Fprintln(os.Stderr, "wrote", out)
}
