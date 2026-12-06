// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/femtech-web/pq-verify/signer/internal/hbs"
)

type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) {
	return json.Marshal("0x" + hex.EncodeToString(h))
}

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	*h = v
	return err
}

type rfcFile struct {
	Cases []struct {
		Name string `json:"name"`
		LMS  []struct {
			Level     int      `json:"level"`
			PublicKey hexBytes `json:"publicKey"`
			Message   hexBytes `json:"message"`
			Signature hexBytes `json:"signature"`
		} `json:"lms"`
		PrivateKey *struct {
			TopSeed    hexBytes `json:"topSeed"`
			TopI       hexBytes `json:"topI"`
			BottomSeed hexBytes `json:"bottomSeed"`
			BottomI    hexBytes `json:"bottomI"`
		} `json:"privateKey"`
	} `json:"cases"`
}

// rfcCheck verifies the extracted RFC vectors with lms-go, and re-derives the
// Test Case 2 public keys from the published seeds. Both checks are independent
// of Bedrock's Solidity verifier.
func rfcCheck(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var f rfcFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	failures := 0
	for _, c := range f.Cases {
		for _, v := range c.LMS {
			ok := hbs.Verify(v.PublicKey, v.Message, v.Signature)
			fmt.Printf("%s level %d: lms-go verify=%v\n", c.Name, v.Level, ok)
			if !ok {
				failures++
			}
		}
		if c.PrivateKey == nil {
			continue
		}
		pairs := []struct {
			seed, id hexBytes
			want     hexBytes
			label    string
		}{
			{c.PrivateKey.TopSeed, c.PrivateKey.TopI, c.LMS[0].PublicKey, "top"},
			{c.PrivateKey.BottomSeed, c.PrivateKey.BottomI, c.LMS[1].PublicKey, "bottom"},
		}
		for _, p := range pairs {
			params := hbs.Params{
				LmsType: binary.BigEndian.Uint32(p.want[0:4]),
				OtsType: binary.BigEndian.Uint32(p.want[4:8]),
			}
			var id [hbs.IDLen]byte
			copy(id[:], p.id)
			got, err := hbs.PublicKey(params, id, p.seed)
			match := err == nil && bytes.Equal(got, p.want)
			fmt.Printf("%s %s key re-derived from published seed: match=%v\n", c.Name, p.label, match)
			if !match {
				failures++
			}
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d RFC checks failed", failures)
	}
	return nil
}

type diffCase struct {
	Label     string   `json:"label"`
	PublicKey hexBytes `json:"publicKey"`
	Message   hexBytes `json:"message"`
	Signature hexBytes `json:"signature"`
	Valid     bool     `json:"valid"`
}

type diffFile struct {
	Generator string     `json:"generator"`
	Cases     []diffCase `json:"cases"`
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

func flipBit(b []byte, from, to int) []byte {
	out := bytes.Clone(b)
	i := from + randInt(to-from)
	out[i] ^= 1 << randInt(8)
	return out
}

// mutations derive invalid inputs from a valid triple. The expected verdict is
// whatever lms-go says, so the Solidity verifier is held to an independent oracle.
func mutations(pub, msg, sig []byte, n, p, h int) []diffCase {
	cOff, yOff := 8, 8+n
	pathOff := 8 + n + p*n + 4
	put := func(b []byte, off int, v uint32) []byte {
		out := bytes.Clone(b)
		binary.BigEndian.PutUint32(out[off:], v)
		return out
	}
	q := binary.BigEndian.Uint32(sig[0:4])
	cases := []struct {
		label         string
		pub, msg, sig []byte
	}{
		{"bit flip in C", pub, msg, flipBit(sig, cOff, yOff)},
		{"bit flip in y", pub, msg, flipBit(sig, yOff, yOff+p*n)},
		{"bit flip in path", pub, msg, flipBit(sig, pathOff, len(sig))},
		{"leaf index q+1", pub, msg, put(sig, 0, q+1)},
		{"leaf index 2^h", pub, msg, put(sig, 0, uint32(1)<<h)},
		{"leaf index max uint32", pub, msg, put(sig, 0, ^uint32(0))},
		{"LM-OTS type changed in signature", pub, msg, put(sig, 4, 1+(binary.BigEndian.Uint32(sig[4:8])%4))},
		{"LMS type changed in signature", pub, msg, put(sig, 8+n+p*n, 5+(binary.BigEndian.Uint32(sig[8+n+p*n:])-4)%5)},
		{"signature truncated by one byte", pub, msg, sig[:len(sig)-1]},
		{"signature extended by one byte", pub, msg, append(bytes.Clone(sig), 0)},
		{"empty signature", pub, msg, []byte{}},
		{"message extended", pub, append(bytes.Clone(msg), 0x00), sig},
		{"bit flip in public key I", flipBit(pub, 8, 24), msg, sig},
		{"bit flip in public key root", flipBit(pub, 24, 56), msg, sig},
		{"public key LM-OTS type mismatch", put(pub, 4, 1+(binary.BigEndian.Uint32(pub[4:8])%4)), msg, sig},
		{"public key truncated", pub[:55], msg, sig},
	}
	if len(msg) > 0 {
		cases = append(cases, struct {
			label         string
			pub, msg, sig []byte
		}{"bit flip in message", pub, flipBit(msg, 0, len(msg)), sig})
	}
	out := make([]diffCase, 0, len(cases))
	for _, c := range cases {
		out = append(out, diffCase{c.label, c.pub, c.msg, c.sig, hbs.Verify(c.pub, c.msg, c.sig)})
	}
	return out
}

func diffVectors(out string) error {
	sets := []hbs.Params{
		{LmsType: 5, OtsType: 1}, {LmsType: 5, OtsType: 2}, {LmsType: 5, OtsType: 3}, {LmsType: 5, OtsType: 4},
		{LmsType: 6, OtsType: 3}, {LmsType: 6, OtsType: 4}, {LmsType: 7, OtsType: 3},
	}
	otsDims := map[uint32][2]int{1: {32, 265}, 2: {32, 133}, 3: {32, 67}, 4: {32, 34}}
	file := diffFile{Generator: "github.com/trailofbits/lms-go v0.0.0-20250218220503-d2f2806cebf9"}
	for _, params := range sets {
		h, err := params.Height()
		if err != nil {
			return err
		}
		var id [hbs.IDLen]byte
		copy(id[:], randBytes(hbs.IDLen))
		seed := randBytes(hbs.SeedLen)
		pub, err := hbs.PublicKey(params, id, seed)
		if err != nil {
			return err
		}
		leaves := uint32(1) << h
		messages := [][]byte{{}, randBytes(32), randBytes(1 + randInt(300))}
		qs := []uint32{0, leaves - 1, uint32(randInt(int(leaves)))}
		for i, msg := range messages {
			sig, err := hbs.SignAt(params, id, seed, qs[i], msg)
			if err != nil {
				return err
			}
			name := fmt.Sprintf("lms=%d ots=%d q=%d msgLen=%d", params.LmsType, params.OtsType, qs[i], len(msg))
			file.Cases = append(file.Cases, diffCase{"valid " + name, pub, msg, sig, true})
			dims := otsDims[params.OtsType]
			for _, m := range mutations(pub, msg, sig, dims[0], dims[1], int(h)) {
				m.Label = m.Label + " / " + name
				file.Cases = append(file.Cases, m)
			}
		}
	}
	valid := 0
	for _, c := range file.Cases {
		if c.Valid {
			valid++
		}
	}
	if valid != 3*len(sets) {
		return errors.New("lms-go accepted a mutated input; inspect before using these vectors")
	}
	data, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		return err
	}
	fmt.Printf("wrote %d cases (%d valid) to %s\n", len(file.Cases), valid, out)
	return os.WriteFile(out, append(data, '\n'), 0o644)
}

// tallVectors covers H20, which diffVectors leaves out because every signature
// rebuilds a tree of 2^20 leaves. One build yields the key and its last leaf.
func tallVectors(out string) error {
	params := hbs.Params{LmsType: 8, OtsType: 1}
	var id [hbs.IDLen]byte
	copy(id[:], randBytes(hbs.IDLen))
	q := uint32(1)<<20 - 1
	key, err := hbs.KeyAt(params, id, randBytes(hbs.SeedLen), q)
	if err != nil {
		return err
	}
	public := key.Public()
	pub := public.ToBytes()
	msg := randBytes(32)
	signed, err := key.Sign(msg, nil)
	if err != nil {
		return err
	}
	sig, err := signed.ToBytes()
	if err != nil {
		return err
	}
	if !hbs.Verify(pub, msg, sig) {
		return errors.New("self-check failed: signature does not verify")
	}
	name := fmt.Sprintf("lms=8 ots=1 q=%d msgLen=%d", q, len(msg))
	file := diffFile{Generator: "github.com/trailofbits/lms-go v0.0.0-20250218220503-d2f2806cebf9", Cases: []diffCase{{"valid " + name, pub, msg, sig, true}}}
	for _, m := range mutations(pub, msg, sig, 32, 265, 20) {
		if m.Valid {
			return errors.New("lms-go accepted a mutated input; inspect before using these vectors")
		}
		m.Label = m.Label + " / " + name
		file.Cases = append(file.Cases, m)
	}
	data, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		return err
	}
	fmt.Printf("wrote %d cases (1 valid) to %s\n", len(file.Cases), out)
	return os.WriteFile(out, append(data, '\n'), 0o644)
}

type gasSet struct {
	LmsType    uint32     `json:"lmsType"`
	OtsType    uint32     `json:"otsType"`
	PublicKey  hexBytes   `json:"publicKey"`
	Digests    []hexBytes `json:"digests"`
	Signatures []hexBytes `json:"signatures"`
}

// gasVectors signs random 32-byte digests on consecutive leaves. LM-OTS cost
// depends on the digest's Winternitz coefficients, so gas is reported as a
// distribution rather than one number.
func gasVectors(out string, count int) error {
	sets := []hbs.Params{
		{LmsType: 5, OtsType: 3}, {LmsType: 6, OtsType: 2}, {LmsType: 6, OtsType: 3},
		{LmsType: 6, OtsType: 4}, {LmsType: 7, OtsType: 3},
	}
	var file struct {
		Generator string   `json:"generator"`
		Sets      []gasSet `json:"sets"`
	}
	file.Generator = "github.com/trailofbits/lms-go v0.0.0-20250218220503-d2f2806cebf9"
	for _, params := range sets {
		var id [hbs.IDLen]byte
		copy(id[:], randBytes(hbs.IDLen))
		seed := randBytes(hbs.SeedLen)
		pub, err := hbs.PublicKey(params, id, seed)
		if err != nil {
			return err
		}
		set := gasSet{LmsType: params.LmsType, OtsType: params.OtsType, PublicKey: pub}
		for q := 0; q < count; q++ {
			digest := randBytes(32)
			sig, err := hbs.SignAt(params, id, seed, uint32(q), digest)
			if err != nil {
				return err
			}
			set.Digests = append(set.Digests, digest)
			set.Signatures = append(set.Signatures, sig)
		}
		file.Sets = append(file.Sets, set)
	}
	data, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		return err
	}
	fmt.Printf("wrote %d sets x %d signatures to %s\n", len(sets), count, out)
	return os.WriteFile(out, append(data, '\n'), 0o644)
}
