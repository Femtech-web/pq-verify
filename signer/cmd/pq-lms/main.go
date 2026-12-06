// SPDX-License-Identifier: MIT
// Adapted from Bedrock (c) 2026 Femtech-web, commit 69ea4b2e1044322dc72c3c702e29fcea08f30b97.
// Command pq-lms is a development-only RFC 8554 LMS signer and vector tool.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	var err error
	switch os.Args[1] {
	case "rfc-check":
		path := fs.String("vectors", "../test/vectors/rfc8554/vectors.json", "extracted RFC vectors")
		fs.Parse(os.Args[2:])
		err = rfcCheck(*path)
	case "diff-vectors":
		path := fs.String("out", "../test/vectors/lmsgo/vectors.json", "output path")
		fs.Parse(os.Args[2:])
		err = diffVectors(*path)
	case "gas-vectors":
		path := fs.String("out", "../test/vectors/lmsgo/gas.json", "output path")
		n := fs.Int("count", 32, "signatures per parameter set")
		fs.Parse(os.Args[2:])
		err = gasVectors(*path, *n)
	case "keygen", "pubkey", "status", "sign":
		err = keyCommand(os.Args[1], os.Args[2:])
	case "verify", "inspect", "parameters":
		err = publicCommand(os.Args[1], os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
func usage() {
	fmt.Fprintln(os.Stderr, "usage: pq-lms <keygen|pubkey|status|sign|verify|inspect|parameters|rfc-check|diff-vectors|gas-vectors> [flags]")
	os.Exit(2)
}
