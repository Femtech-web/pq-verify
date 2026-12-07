# Notices and attribution

PQ-Verify is MIT licensed (see `LICENSE`). It includes or derives from the
following work.

- **Bedrock** (Femtech-web, MIT), commit `69ea4b2e1044322dc72c3c702e29fcea08f30b97`:
  `LMS.sol`, `HSS.sol`, `VerifyStatus.sol`, the ERC-7913 interface, the Solidity
  test signer, the core tests, the RFC vector extraction script, the differential
  fixtures and the Go signer were ported from it. The cryptographic core was ported
  without algorithm changes.
- **RFC 8554** (IETF Trust): `third_party/rfc8554.txt` and the Appendix F test
  vectors extracted from it. The RFC's copyright and terms apply to that text. The
  example private seeds in the RFC are public test material.
- **Trail of Bits `lms-go`** (`github.com/trailofbits/lms-go`,
  `v0.0.0-20250218220503-d2f2806cebf9`, pinned in `signer/go.mod`): used by the Go
  signer and to generate the differential test vectors.
- **forge-std** (MIT/Apache-2.0, licenses alongside the source in `lib/forge-std`):
  test-only dependency.
- **Fireblocks `evm-ml-dsa-verifier`** (Fireblocks Ltd., MIT), revision
  `cca262b537a5ac2ee55efb427e5c61de0308e566`: the experimental ML-DSA-44 arithmetic,
  helper bytecode, preparation code and safety report under `algorithms/mldsa44`,
  copied byte-for-byte with their license and file hashes (`UPSTREAM.json`). The
  generator for the Keccak core helper was not preserved upstream. This code is
  not part of the npm package.
- **NIST ACVP-Server** revision `c719d09ba78c58c8a2083f0967c23fafb2e088bc`: public
  ML-DSA test inputs under `algorithms/mldsa44/test/vectors`.
- **Philogy's Lamport verifier** (Philippe Dumonet, MIT, commit `0e6a37a13bb872163135a56ec34506532b3183b2`,
  `benchmarks/philogy`): used only for a
  benchmark comparison.
- **OpenZeppelin Contracts 5.5.0** (MIT): used only by `examples/openzeppelin`.
- **Zama FHEVM** packages: used only by `examples/zama`, under their own licenses.
