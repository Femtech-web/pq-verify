// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/femtech-web/pq-verify/signer/internal/hbs"
	"github.com/femtech-web/pq-verify/signer/internal/keystore"
)

func emit(v any) error                   { return json.NewEncoder(os.Stdout).Encode(v) }
func decodeHex(s string) ([]byte, error) { return hex.DecodeString(strings.TrimPrefix(s, "0x")) }
func digestBytes(s string) ([32]byte, error) {
	var d [32]byte
	b, err := decodeHex(s)
	if err != nil || len(b) != 32 {
		return d, errors.New("--digest must be exactly 32 bytes of hex")
	}
	copy(d[:], b)
	return d, nil
}

func keyCommand(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	dir := fs.String("dir", ".secrets/lms", "local development keystore directory")
	digestHex := fs.String("digest", "", "raw 32-byte authorization digest")
	rotation := fs.Bool("rotation", false, "use reserved tail only for a separately prepared key-rotation authorization")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if cmd == "keygen" {
		// Restrict the user-facing signer to the documented H10/W4 parameter set.
		cfg := keystore.Config{Params: hbs.Params{LmsType: 6, OtsType: 3}, ReservedTail: 8}
		if err := keystore.Create(*dir, cfg); err != nil {
			return err
		}
	}
	ks, err := keystore.Open(*dir)
	if err != nil {
		return err
	}
	defer ks.Close()
	switch cmd {
	case "keygen", "pubkey", "status":
		pub, err := ks.PublicKey()
		if err != nil {
			return err
		}
		next, err := ks.Next()
		if err != nil {
			return err
		}
		cap := ks.Capacity()
		ordinary := cap - ks.Config().ReservedTail
		remaining := uint32(0)
		if next < ordinary {
			remaining = ordinary - next
		}
		return emit(map[string]any{"publicKey": "0x" + hex.EncodeToString(pub), "fingerprint": ks.Fingerprint(), "config": ks.Config(), "nextLeaf": next, "capacity": cap, "remainingOrdinary": remaining, "remainingIncludingRotation": cap - next, "developmentOnly": true})
	case "sign":
		digest, err := digestBytes(*digestHex)
		if err != nil {
			return err
		}
		sig, q, err := ks.Sign(digest, *rotation)
		if err != nil {
			return err
		}
		return emit(map[string]any{"leaf": q, "signature": "0x" + hex.EncodeToString(sig)})
	}
	return fmt.Errorf("unknown command %s", cmd)
}

func publicCommand(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	publicHex := fs.String("public-key", "", "RFC 8554 56-byte LMS public key")
	digestHex := fs.String("digest", "", "raw 32-byte digest")
	sigHex := fs.String("signature", "", "RFC 8554 LMS signature")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if cmd == "parameters" {
		return emit(map[string]any{"signer": map[string]any{"lmsType": 6, "otsType": 3, "height": 10, "width": 4, "capacity": 1024, "reservedForRotation": 8, "signatureBytes": 2508, "publicKeyBytes": 56}, "verifier": map[string]any{"lmsTypes": []int{5, 6, 7, 8, 9}, "otsTypes": []int{1, 2, 3, 4}}, "developmentOnly": true})
	}
	pub, err := decodeHex(*publicHex)
	if err != nil || len(pub) != 56 {
		return errors.New("--public-key must be exactly 56 bytes of hex")
	}
	p := hbs.Params{LmsType: binary.BigEndian.Uint32(pub[:4]), OtsType: binary.BigEndian.Uint32(pub[4:8])}
	h, err := p.Height()
	if err != nil {
		return err
	}
	if cmd == "inspect" {
		return emit(map[string]any{"lmsType": p.LmsType, "otsType": p.OtsType, "height": h, "capacity": uint32(1) << h, "identifier": "0x" + hex.EncodeToString(pub[8:24]), "root": "0x" + hex.EncodeToString(pub[24:]), "publicKeyBytes": 56})
	}
	d, err := digestBytes(*digestHex)
	if err != nil {
		return err
	}
	sig, err := decodeHex(*sigHex)
	if err != nil {
		return err
	}
	valid := hbs.Verify(pub, d[:], sig)
	if err := emit(map[string]any{"valid": valid}); err != nil {
		return err
	}
	if !valid {
		return errors.New("invalid signature")
	}
	return nil
}
