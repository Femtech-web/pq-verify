// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
// Package hbs is a narrow adapter over Trail of Bits' lms-go (RFC 8554).
// The Solidity verifier uses the SHA-256/M32 parameter sets; anything else is
// rejected here before it reaches the library.
package hbs

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/trailofbits/lms-go/lms/common"
	"github.com/trailofbits/lms-go/lms/lms"
)

const (
	PublicKeyLen = 56
	IDLen        = 16
	SeedLen      = 32
)

type Params struct {
	LmsType uint32
	OtsType uint32
}

var lmsTypes = map[uint32]common.LmsAlgorithmType{
	5: common.LMS_SHA256_M32_H5,
	6: common.LMS_SHA256_M32_H10,
	7: common.LMS_SHA256_M32_H15,
	8: common.LMS_SHA256_M32_H20,
	9: common.LMS_SHA256_M32_H25,
}

var otsTypes = map[uint32]common.LmsOtsAlgorithmType{
	1: common.LMOTS_SHA256_N32_W1,
	2: common.LMOTS_SHA256_N32_W2,
	3: common.LMOTS_SHA256_N32_W4,
	4: common.LMOTS_SHA256_N32_W8,
}

func (p Params) types() (common.LmsAlgorithmType, common.LmsOtsAlgorithmType, error) {
	lt, ok := lmsTypes[p.LmsType]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported LMS type %d", p.LmsType)
	}
	ot, ok := otsTypes[p.OtsType]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported LM-OTS type %d", p.OtsType)
	}
	return lt, ot, nil
}

// Height is the Merkle tree height h; the key has 2^h one-time leaves.
func (p Params) Height() (uint32, error) {
	lt, _, err := p.types()
	if err != nil {
		return 0, err
	}
	params, err := lt.LmsParams()
	if err != nil {
		return 0, err
	}
	return uint32(params.H), nil
}

// KeyAt rebuilds the private key positioned at leaf q. The caller owns q;
// lms-go's in-memory counter is never trusted across calls.
func KeyAt(p Params, id [IDLen]byte, seed []byte, q uint32) (*lms.LmsPrivateKey, error) {
	if len(seed) != SeedLen {
		return nil, errors.New("seed must be 32 bytes")
	}
	if _, _, err := p.types(); err != nil {
		return nil, err
	}
	raw := make([]byte, 0, 12+IDLen+SeedLen)
	raw = binary.BigEndian.AppendUint32(raw, p.LmsType)
	raw = binary.BigEndian.AppendUint32(raw, p.OtsType)
	raw = binary.BigEndian.AppendUint32(raw, q)
	raw = append(raw, id[:]...)
	raw = append(raw, seed...)
	key, err := lms.LmsPrivateKeyFromBytes(raw)
	if err != nil {
		return nil, err
	}
	return &key, nil
}

func PublicKey(p Params, id [IDLen]byte, seed []byte) ([]byte, error) {
	key, err := KeyAt(p, id, seed, 0)
	if err != nil {
		return nil, err
	}
	pub := key.Public()
	return pub.ToBytes(), nil
}

// SignAt signs msg with leaf q and checks the result against the public key
// before returning it, so a library fault cannot release a bad signature.
func SignAt(p Params, id [IDLen]byte, seed []byte, q uint32, msg []byte) ([]byte, error) {
	key, err := KeyAt(p, id, seed, q)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(msg, nil)
	if err != nil {
		return nil, err
	}
	out, err := sig.ToBytes()
	if err != nil {
		return nil, err
	}
	pub := key.Public()
	if !Verify(pub.ToBytes(), msg, out) {
		return nil, errors.New("self-check failed: signature does not verify")
	}
	if got := binary.BigEndian.Uint32(out[0:4]); got != q {
		return nil, fmt.Errorf("signature carries leaf %d, expected %d", got, q)
	}
	return out, nil
}

// Verify is lms-go's verdict; any parse error counts as invalid.
func Verify(publicKey, msg, signature []byte) bool {
	if len(publicKey) != PublicKeyLen || len(signature) < 8 {
		return false
	}
	params := Params{LmsType: binary.BigEndian.Uint32(publicKey[:4]), OtsType: binary.BigEndian.Uint32(publicKey[4:8])}
	height, err := params.Height()
	if err != nil {
		return false
	}
	p := map[uint32]int{1: 265, 2: 133, 3: 67, 4: 34}[params.OtsType]
	off := 40 + 32*p
	if len(signature) != off+4+32*int(height) || binary.BigEndian.Uint32(signature[4:8]) != params.OtsType || binary.BigEndian.Uint32(signature[off:off+4]) != params.LmsType || binary.BigEndian.Uint32(signature[:4]) >= uint32(1)<<height {
		return false
	}
	pub, err := lms.LmsPublicKeyFromBytes(publicKey)
	if err != nil {
		return false
	}
	sig, err := lms.LmsSignatureFromBytes(signature)
	if err != nil {
		return false
	}
	return pub.Verify(msg, sig)
}
