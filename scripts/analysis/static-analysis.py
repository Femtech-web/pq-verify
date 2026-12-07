#!/usr/bin/env python3
"""Pinned Slither scan with an explicit, source-bound finding review gate."""
import argparse
import hashlib
from importlib import metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def scan(target, report):
    command = [sys.executable, '-m', 'slither', str(target), '--skip-clean',
               '--filter-paths', r'(^|/)(test|lib|scripts)/',
               '--exclude-dependencies', '--json', str(report), '--fail-none', '--disable-color']
    outcome = subprocess.run(command, cwd=target, capture_output=True, text=True)
    if outcome.returncode or not report.exists():
        raise RuntimeError('Slither compilation/analysis failed: ' + outcome.stderr[-3000:])
    result = json.loads(report.read_text())
    if not result.get('success') or result.get('error'):
        raise RuntimeError('Slither did not complete successfully')
    return result['results'].get('detectors', []), command


def portable(value):
    """Drop machine-specific absolute paths so reports are identical across checkouts."""
    if isinstance(value, dict):
        return {k: portable(v) for k, v in value.items() if k != 'filename_absolute'}
    if isinstance(value, list):
        return [portable(v) for v in value]
    if isinstance(value, str):
        return '.' if value == str(ROOT) else value.replace(str(ROOT) + '/', '')
    return value


def unknown(findings, triage):
    reviewed = {item['id']: item for item in triage['findings']}
    return [d['id'] for d in findings if d['id'] not in reviewed
            or reviewed[d['id']]['detector'] != d['check']
            or reviewed[d['id']]['impact'] != d['impact']]


def control(directory):
    project = directory / 'vulnerable'
    (project / 'contracts').mkdir(parents=True)
    (project / 'foundry.toml').write_text('[profile.default]\nsrc="contracts"\nsolc_version="0.8.28"\nevm_version="cancun"\n')
    (project / 'contracts/Unsafe.sol').write_text('''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
contract Unsafe {
    receive() external payable {}
    function drain(address payable recipient) external {
        (bool ok,) = recipient.call{value: address(this).balance}("");
        require(ok);
    }
}
''')
    findings, _ = scan(project, directory / 'unsafe-report.json')
    ids = [d['id'] for d in findings if d['check'] == 'arbitrary-send-eth' and d['impact'] == 'High']
    if not ids or not set(ids).issubset(unknown(findings, {'findings': []})):
        raise RuntimeError('Real intentionally unprotected Solidity transfer was not detected and gated')
    return {'case': 'unprotected arbitrary ETH transfer in temporary Solidity source',
            'scannerDetected': True, 'unreviewedGateRejected': True, 'detector': 'arbitrary-send-eth'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--mldsa', action='store_true', help='scan the isolated pinned ML-DSA arithmetic')
    args = parser.parse_args()
    expected = {'slither-analyzer': '0.11.5', 'crytic-compile': '0.3.11'}
    for name, version in expected.items():
        if metadata.version(name) != version:
            raise RuntimeError(f'Expected {name}=={version}')
    target = ROOT / 'algorithms/mldsa44' if args.mldsa else ROOT
    triage_path = ROOT / ('config/mldsa-static-analysis-triage.json' if args.mldsa else 'config/static-analysis-triage.json')
    triage = json.loads(triage_path.read_text())
    sources = {str(p.relative_to(target)): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in sorted((target / ('src' if args.mldsa else 'contracts')).rglob('*.sol'))}
    if sources != triage['sourceSha256']:
        raise RuntimeError('Production Solidity sources changed; review findings and source bindings before updating triage')
    with tempfile.TemporaryDirectory(prefix='pq-static-') as temporary:
        directory = Path(temporary)
        findings, command = scan(target, directory / 'report.json')
        unreviewed = unknown(findings, triage)
        stale = sorted({item['id'] for item in triage['findings']} - {item['id'] for item in findings})
        checks = [control(directory)] if args.controls else []
    report = {'scope': triage['scope'],
              'toolVersions': expected, 'command': portable(command[:-4] + ['--fail-none', '--disable-color']),
              'sourceSha256': sources, 'findings': portable(findings), 'reviewedFindings': triage['findings'],
              'reviewedBlindSpots': triage.get('blindSpots', []),
              'unreviewedFindingIds': unreviewed, 'staleReviewIds': stale, 'controls': checks,
              'passed': not unreviewed and not stale,
              'limitations': ['Reviewed findings remain visible; this does not mean zero findings',
                             'Assembly and cryptographic correctness are not proved by static analysis',
                             'Isolated ML-DSA arithmetic has a separate scan/report; no professional audit']}
    output = 'evidence/mldsa-static-analysis.json' if args.mldsa else 'evidence/static-analysis.json'
    (ROOT / output).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'findings': len(findings), 'unreviewed': len(unreviewed), 'stale': len(stale),
                      'controls': len(checks), 'passed': report['passed']}))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
