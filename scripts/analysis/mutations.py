#!/usr/bin/env python3
"""Require meaningful Solidity defects to fail existing acceptance tests in temporary copies."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
mutants = [
    ('wrong LMS message domain', 'contracts/crypto/LMS.sol', 'D_MESG = 0x8181', 'D_MESG = 0x8180', 'test_rfc8554_eachLevelVerifiesAsLms'),
    ('replay nonce check removed', 'contracts/accounts/PQAccount.sol', 'if (actionNonce != nonce) revert InvalidNonce();', '', 'test_replayRejected'),
    ('calldata binding removed', 'contracts/accounts/PQAccount.sol', 'keccak256(data), callGas', 'bytes32(0), callGas', 'test_modifiedCalldataRejected'),
    ('rotation epoch not advanced', 'contracts/accounts/PQAccount.sol', '++signerEpoch;', '', 'test_rotationAwayAndBackDoesNotRevivePresignedInstruction'),
    ('gas pre-check removed', 'contracts/accounts/PQAccount.sol', 'if (gasleft() < callGas + callGas / 63 + CALL_OVERHEAD) revert InsufficientGas();', '', 'test_relayerCannotConsumeInstructionWhileStarvingTheTarget'),
    ('callGas not bound into the digest', 'contracts/accounts/PQAccount.sol', 'keccak256(data), callGas, actionNonce', 'keccak256(data), uint256(0), actionNonce', 'test_relayerCannotChangeCommittedGas'),
    ('call forwards all gas instead of callGas', 'contracts/accounts/PQAccount.sol', 'call(callGas, target, value', 'call(gas(), target, value', 'test_targetReceivesExactlyCommittedGas'),
]
results = []
for name, file, before, after, test in mutants:
    with tempfile.TemporaryDirectory(prefix='pq-solidity-mutant-') as temp:
        path = Path(temp)
        for directory in ('contracts', 'test', 'lib'):
            shutil.copytree(root / directory, path / directory)
        shutil.copy2(root / 'foundry.toml', path / 'foundry.toml')
        (path / 'evidence').mkdir()
        source = (path / file).read_text()
        if source.count(before) != 1:
            raise ValueError(f'{name}: expected exactly one mutation site')
        (path / file).write_text(source.replace(before, after))
        outcome = subprocess.run(['forge', 'test', '--offline', '--match-test', '^' + test + r'\(', '--json'], cwd=path, capture_output=True, text=True)
        # A compilation/tool failure does not count as detection: inspect the named test verdict.
        try:
            report = json.loads(outcome.stdout)
            cases = [case for suite in report.values() for key, case in suite.get('test_results', {}).items() if key.startswith(test + '(')]
            detected = len(cases) == 1 and cases[0]['status'] == 'Failure'
        except (ValueError, KeyError):
            detected = False
        results.append({'mutation': name, 'test': test, 'detected': detected})
        print(name + ': ' + ('detected' if detected else 'FAILED TO DETECT'))
report = {'scope': 'Solidity implementation mutation controls', 'results': results, 'detected': sum(r['detected'] for r in results), 'mutants': len(results)}
(root / 'evidence/solidity-mutations.json').write_text(json.dumps(report, indent=2) + '\n')
raise SystemExit(0 if all(r['detected'] for r in results) else 1)
