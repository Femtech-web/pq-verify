#!/usr/bin/env python3
"""Challenge public lifecycle expectations; never alter source, canonical evidence or chain."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--rpc', required=True)
args = parser.parse_args()
original = json.loads((root / 'evidence/lifecycle.json').read_text())
cases = []
false_success = copy.deepcopy(original)
false_success['observations'][2]['expected'] = 'success'
cases.append(('producer relabels reverted downstream transaction as success', false_success,
              'signature-accepted-downstream-write-reverted: expected receipt status and bounded gas'))
wrong_verifier = copy.deepcopy(original)
wrong_verifier['verifiers'][1] = original['verifiers'][0]
cases.append(('producer substitutes another reviewed verifier for actual replacement', wrong_verifier,
              'approved-rotation-wins-pending-race: independently specified instruction'))
results = []
with tempfile.TemporaryDirectory(prefix='pq-lifecycle-controls-') as directory:
    for index, (name, manifest, required_failure) in enumerate(cases):
        evidence = Path(directory) / f'{index}.json'
        report_file = Path(directory) / f'{index}-examined.json'
        evidence.write_text(json.dumps(manifest))
        outcome = subprocess.run([sys.executable, str(root / 'examiner/lifecycle.py'), '--rpc', args.rpc,
                                  '--evidence', str(evidence), '--out', str(report_file)], cwd=root,
                                 capture_output=True, text=True)
        if not report_file.exists():
            raise RuntimeError('Control had no completed examiner report; tool/parser failure is not detection')
        report = json.loads(report_file.read_text())
        failures = [item['name'] for item in report['checks'] if not item['passed']]
        detected = outcome.returncode == 1 and required_failure in failures
        results.append({'control': name, 'detected': detected, 'requiredFailedCheck': required_failure})
        if not detected:
            raise RuntimeError('Examiner failed to detect the required public-evidence substitution')
report = {'scope': 'local lifecycle examiner public-evidence controls', 'controls': results,
          'detected': sum(item['detected'] for item in results),
          'limitations': ['Two selected expectation/binding substitutions, not exhaustive examiner verification']}
(root / 'evidence/lifecycle-controls.json').write_text(json.dumps(report, indent=2) + '\n')
print(f"Lifecycle examiner controls: {report['detected']}/{len(results)} detected")
