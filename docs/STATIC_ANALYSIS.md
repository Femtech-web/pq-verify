# Solidity static-analysis gate

**What we built:** Pinned Slither 0.11.5 / crytic-compile 0.3.11 scans, with
source-bound, finding-by-finding review gates.

**Like I'm five:** A second checker points out suspicious shapes. We record why
each known shape is intentional or still needs expert attention; new shapes stop
the gate. We keep the warnings visible.

**Why it matters / How it fits:** Static analysis and vector tests find different
issues. Neither certifies cryptographic assembly or replaces professional review.

The root scan includes the new ML-DSA adapter and all root production contracts.
It retains **13 reviewed findings**, including four high-severity classifications:
authorized arbitrary-value calls, a guard-related reentrancy report and two Yul
shift conventions. Exact signed scope, guard/rollback tests and independent
LMS evidence support their dispositions. Deliberate timestamp/target policy and
assembly/low-level-call findings remain visible.

The isolated ML-DSA scan retains **21 informational findings**: four assembly
wrappers, fifteen unused free functions, one complexity warning in an unused
alternative kernel and one naming convention. Preserve the byte-identical
upstream source; unused source functions are not advertised as public entry
points. Raw helper bytecode is not analyzed by Slither.

`scripts/static-analysis.py` rejects tool/compile failure, changed production
source sets/hashes, unknown finding IDs/types/severity and stale review IDs.
It does not automatically approve findings or blanket-exclude detectors. The
production scan excludes tests, dependencies, scripts and benchmarks. Exact
dispositions are in `config/{static-analysis-triage,mldsa-static-analysis-triage}.json`.

```sh
python3 -m pip install -r tools/static-analysis-requirements.txt
make verify-analysis
```

**Evidence:** Both current gates pass with zero unreviewed/stale findings. A
temporary intentionally unprotected ETH-transfer contract is compiled/scanned;
the analyzer detects its high arbitrary-send finding and the gate rejects its
unreviewed ID. A tool/parser crash never counts as detection. Reports are
`evidence/static-analysis.json` and `evidence/mldsa-static-analysis.json`.

**Limitations:** Reviewed findings do not mean zero findings or absence of bugs.
Assembly/free-function coverage is limited. These scans do not prove RFC/FIPS
mathematics, helper provenance, private entropy, host storage, custody or the
complete framework. Source changes require review, not mechanically copying new
fingerprints into an allowlist.
