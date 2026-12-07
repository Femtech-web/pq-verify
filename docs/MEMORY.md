# Actual verifier-frame memory profiling

Measured on a disposable local Cancun Anvil chain. This closes the earlier measurement gap for the cases below; it does not establish memory bounds for every supported parameter, application or Ethereum fork.

**What we built**

A streaming profiler measures the memory high-water mark of actual deployed verifier execution. It records raw trace hashes, deployed runtime bytes, compiler settings, canonical receipts and cryptographic return values. A separate examiner checks the traces, runtime/source binding and verdicts.

**Like I'm five**

We watched how much desk space the checker actually used while checking a ticket. We checked the checker's own desk, rather than measuring the delivery person's desk or guessing from the ticket's size.

**Why it matters**

Large signatures and expensive verification do not necessarily imply large EVM memory use. A failed proof can still use the same workspace as a valid proof. Reliable numbers require the actual executed contract frame and a calibrated tracing method.

**How it fits**

The profiler deploys the existing LMS/HSS adapters and raw-message verification harness unchanged. It does not modify production cryptography, account logic, compiler settings, SDKs or historical Sepolia evidence. It complements `PERFORMANCE.md` and its gas/failure measurements.

**Code references**

- `scripts/memory.py`: creates and stops a disposable loopback Anvil chain, runs profiling and examination.
- `scripts/memory-profile.py`: deploys exact artifacts and tiny known-memory controls; streams JSON-RPC traces directly into compressed files.
- `examiner/memory_trace.py`: bounded JSON opcode reader and primary executed-operand accounting.
- `examiner/memory.py`: second operand-accounting formulation, actual-snapshot calibration, trace/source integrity, RPC receipt/runtime and independent cryptographic checks.

**Evidence**

```sh
forge build --offline
python3 scripts/memory.py
```

Observed initial complete run: **nine actual verifier transactions**, five known-memory controls, one actual verifier snapshot calibration, and **108 examiner checks with zero mismatches**. Summaries are `evidence/memory.json` and `evidence/memory-examined.json`. Trace files are regenerated under ignored `.cache/memory-traces/`; the public summary pins both compressed and uncompressed SHA-256 hashes.

**Limitations**

These are local EVM frame measurements. They are not host-process RAM, total application memory, Sepolia measurements, production throughput, a compiler correctness proof or a professional audit. The runtime, source and input scopes below matter.

## Measured high-water marks

Solidity 0.8.28, Cancun, optimizer 10,000 runs, no via IR, no metadata hash/CBOR; Anvil 1.4.4. Calls go directly from a disposable unlocked native account into the deployed verifier/harness. Therefore the root EVM frame at depth 1 is the measured verifier frame. The parser rejects unexpected child EVM frames for these cases; their only subcalls are the native SHA-256 precompile, which has no child EVM opcode memory to attribute.

| Actual runtime/case | Peak verifier-frame memory |
| --- | ---: |
| LMS H10/W2, valid | 4,544 bytes |
| LMS H10/W4, valid | 2,432 bytes |
| LMS H10/W4, early malformed signature | 224 bytes |
| LMS H10/W4, final-path-byte invalid | 2,432 bytes |
| LMS H10/W8, valid | 1,376 bytes |
| ERC-7913 HSS level 1, H10/W4, valid | 2,432 bytes |
| Raw HSS level 2, official RFC case 2, valid | 2,656 bytes |
| Same HSS, early malformed | 352 bytes |
| Same HSS, final-path-byte invalid | 2,656 bytes |

LMS and level-1 adapter inputs are authentic 32-byte digest cases from the pinned `lms-go` corpus. The level-2 HSS case is official RFC 8554 Appendix F case 2: a 3,860-byte signature and 131-byte arbitrary message, measured through the deployed `VerifyHarness.hss` runtime. It is not a 32-byte ERC-7913 adapter workload and should not be compared as an equivalent operation.

All these native transactions succeed at the EVM level because the interfaces return a verdict. The malformed and invalid signatures **return rejection**, not successful cryptographic verification. The examiner independently verifies the relevant LMS/HSS mathematics, checks the actual return bytes, and keeps receipt status separate from signature validity.

The W8 sample uses less memory than W4 but far more hash-chain work/gas. A late invalid H10/W4 proof uses the same memory peak as the valid baseline. These observations do not establish universal parameter-selection advice.

## How the measurement works

Anvil's geth-style trace with memory, stack and storage disabled has no memory-size field. It cannot directly establish memory usage. Enabling full snapshots for every long trace would unnecessarily repeat the contents of the same workspace thousands of times. The normal profiler therefore enables **stack operands**, disables memory/storage snapshots, and streams the actual executed steps.

For each executed memory-touching opcode, the profiler derives the exclusive end of its accessed memory ranges from the actual stack. It tracks the maximum range end and rounds it to the EVM's 32-byte words. `MLOAD/MSTORE`, `MSTORE8`, copying instructions including MCOPY's source and destination, hashing, logs, call input/output regions and return/revert ranges are handled. A zero-length range does not expand memory. Normally completed cases are required; exceptional instruction/OOG expansion is not guessed.

The independent examiner uses a separate table/range formulation rather than calling the profiler's extent function. It shares only the bounded JSON trace reader. It also checks that verifier subcalls target only the native SHA-256 precompile. Depth-only aggregation is explicitly limited to one root verifier frame, with exactly one child in the nested control; arbitrary sibling-frame attribution is unsupported by this report.

No caller `MSIZE`, deprecated `gasMemoryUsed`, static buffer-size estimate or Foundry test's own memory is reported as the verifier's peak. The earlier Foundry attempt failed while materializing a huge trace **inside the EVM test**. This method streams the trace on the host and does not incur that test-memory/gas artifact.

## Calibration controls

Tiny deployed raw runtimes have explicit, reviewable expected memory behavior:

| Control | Expected and observed peak |
| --- | ---: |
| MSTORE/return at offset `0x1000` | 4,128 bytes |
| Parent writes at `0x8000`, then calls that child | Parent 32,800; child 4,128 bytes |
| Zero-length MCOPY with large offsets | 0 bytes |
| MCOPY from offset `0x1000`, length 32 | 4,128 bytes |
| Native STATICCALL output at `0x1000`, length 32 | 4,128 bytes |

These controls use actual memory snapshots as an additional oracle. Snapshots are arrays of 32-byte words taken **before** the instruction. The second examiner checks the previous executed extent against each snapshot and checks the independently known peaks. The nested parent/child control specifically detects confusing caller memory with callee memory.

One complete actual H10/W4 verifier transaction was additionally traced with memory snapshots enabled: all 23,873 executed steps were checked and snapshot-derived peak matched **2,432 bytes**. That calibration response was 82,389,252 uncompressed bytes; it was streamed, not loaded as a giant JSON object or passed through an EVM ABI. The ordinary stack-only version was about 14.6 MB before compression. Trace size is a diagnostic-data cost, not the contract's EVM memory usage.

## Runtime, receipt and trace binding

The profiler requires exact local compiler/settings identity and matching compiler-source hashes. Each newly deployed runtime must equal its canonical artifact bytes; these contracts have no unknown immutables to patch. The examiner rechecks source hashes, exact deployed code, runtime hash, call target/input, successful canonical receipt and traced/receipt gas agreement. It independently derives cryptographic acceptance from the public inputs.

Each trace is streamed in 64 KiB chunks with a **512 MiB raw-response cap**. The parser bounds an individual step record at 2 MiB and bounds its header/suffix. Compressed trace files are small enough to retain locally; their paths and SHA-256 identities are recorded. Missing, changed, truncated or unsupported trace shapes fail examination. The workflow needs existing build artifacts and local `anvil`, `cast` and Python 3; it adds no EVM runtime library dependency.

The local RPC, Anvil trace implementation, compiler and local filesystem remain trusted. A matching trace and code hash do not prove Ethereum consensus or compiler correctness. Rerunning creates new disposable transaction hashes; local hashes are not public explorer links. The driver never reads `.env`, operator credentials or a live signing directory and sends no public-chain transaction.

## Separate ML-DSA-44 core measurement

The ML-DSA extension profiles the deployed **core root frame only**. It is a separate workflow, fixture and evidence set; the LMS/HSS summaries above remain unchanged.

```sh
forge build --root algorithms/mldsa44 --offline
python3 scripts/mldsa-memory.py
```

The workflow starts and stops a fresh loopback Anvil on port 8556, deploys the pinned Keccak helper, the public fixture's prepared-key blob and the actual ML-DSA-44 core. `evidence/mldsa-memory.json` pins their deployed bytes/hashes, exact inputs, receipts, trace identities and compiler/source binding. The separate checker is `examiner/mldsa_memory.py`; it shares the streaming reader, uses its own opcode-range formulation and verifies both verdicts with `dilithium-py` and `pqcrypto`. It also independently reconstructs the exact two scenarios and calldata from the fixed public fixture, rather than accepting their labels or expected results from the report.

Observed complete run: **33 examiner checks, zero mismatches**, saved in `evidence/mldsa-memory-examined.json`. Together with the preserved LMS/HSS run, this is 141 memory-examiner checks across separate evidence sets. These are AI-authored reproducibility checks, not an independent professional audit. The isolated ML-DSA reference venv must already exist; `--ca-file` supports an explicit trusted CA bundle, with `/etc/ssl/cert.pem` used when present, matching the shared examiner RPC policy.

This module uses Solidity 0.8.28, Cancun, optimizer 10,000 runs **with via IR**. The LMS/HSS profile above uses no via IR. Neither build profile was changed for this measurement. The core source is the pinned Fireblocks implementation at `cca262b537a5ac2ee55efb427e5c61de0308e566`; the helper runtime is pinned to Keccak-256 `0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b`. See `algorithms/mldsa44/UPSTREAM.json` and `MLDSA.md` for attribution and upstream limitations.

| Actual ML-DSA-44 core case | Root-frame memory peak | Root opcodes | Helper calls excluded |
| --- | ---: | ---: | ---: |
| Genuine public fixture, 32-byte message | 33,440 bytes | 261,252 | 3 |
| Same input with first challenge byte flipped | 33,440 bytes | 261,252 | 3 |

The late invalid case changes the challenge while preserving the signature's `z` and hint encoding, reaches the same full core path and returns false. Both native transactions have successful receipts; each trace reports 1,285,670 total transaction gas. That gas includes execution outside the selected memory frame and is not a core-only memory metric.

Each trace also contains **124,637 helper opcodes**, all explicitly ignored for this root-only peak. A depth-2 number would merge three distinct helper invocations; the profiler does not attribute that merged workspace to the core or advertise a combined core/helper peak. The deployed helper, prepared blob and core runtimes are 21,622, 20,545 and 23,978 bytes respectively. Runtime/code size is separate from EVM memory use.

The raw valid/invalid traces are 219,544,630 and 219,492,825 bytes, respectively; each stays below the unchanged 512 MiB cap and is streamed into a roughly 6.8 MB gzip file. Existing known-memory controls and the complete LMS snapshot calibration establish the opcode/snapshot accounting method; this extension does not create an enormous full-snapshot ML-DSA trace. The source/compiler/RPC and trusted-local-filesystem assumptions still apply.

This public-key fixture proves a local verification workload. It does not establish production prepared-key registration, helper-generator provenance, secret custody, every ML-DSA input's worst case or a professional audit. Algorithm/workload/profile differences preclude treating the memory values as an equivalent-security performance ranking.

## Remaining scope

H25 and all parameter/HSS-level combinations are not profiled. Account/FHE caller frames, large-message general-purpose harness workloads, production signer RAM and native precompile internals are not included. ML-DSA helper-frame peaks and combined core/helper memory remain outside this report. A runtime with ordinary contract helpers requires explicit root/child separation; a depth number must not silently merge multiple helper invocations or charge their memory to the root.
