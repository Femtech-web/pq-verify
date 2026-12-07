#!/usr/bin/env python3
"""Exercise the actual installed archive; expose only disposable public material."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('archive', type=Path)
parser.add_argument('--installed', type=Path, default=ROOT / 'examples/openzeppelin/node_modules/pq-verify')
args = parser.parse_args()
archive, installed = args.archive.resolve(), args.installed.resolve()
checks = []


def check(name, condition):
    checks.append({'check': name, 'passed': bool(condition)})
    if not condition:
        raise ValueError(name)


with tarfile.open(archive, 'r:gz') as tar:
    files = {m.name.removeprefix('package/'): tar.extractfile(m).read()
             for m in tar.getmembers() if m.isfile()}
    check('archive contains no links', all(not m.issym() and not m.islnk() for m in tar.getmembers()))
check('archive excludes secrets, environments, dependencies and Python caches',
      all(not any(part in {'.secrets', 'node_modules', '__pycache__'} or part.startswith('.env')
                  for part in Path(name).parts) and not name.endswith(('.pyc', '.pyo')) for name in files))
check('installed package exactly matches archive payload',
      all((installed / name).is_file() and (installed / name).read_bytes() == data for name, data in files.items()))
pins = json.loads(files['algorithms/mldsa44/UPSTREAM.json'])['fileSha256']
check('all 14 upstream source/helper pins ship unchanged', len(pins) == 14 and all(
    hashlib.sha256(files['algorithms/mldsa44/' + name]).hexdigest() == expected for name, expected in pins.items()))
for name in ['contracts/adapters/ERC7913MLDSA44Verifier.sol', 'scripts/mldsa-key.py',
             'algorithms/mldsa44/registration.py', 'algorithms/mldsa44/requirements.txt',
             'algorithms/mldsa44/foundry.toml', 'dist/authorization.js']:
    check('current package source: ' + name, files[name] == (ROOT / name).read_bytes())

parent = ROOT / '.secrets'
check('disposable private parent already provisioned', parent.is_dir())
keydir = parent / ('package-mldsa-' + secrets.token_hex(8))


def cli(command, *extra):
    output = subprocess.check_output([sys.executable, str(installed / 'scripts/mldsa-key.py'), command,
                                      '--dir', str(keydir), *extra], text=True)
    return json.loads(output)


public = cli('provision')
again = cli('public')
check('installed provisioning and reloading agree', public == again)
check('installed registration validates seed and every prepared byte',
      all(public['validation'].values()) and len(bytes.fromhex(public['publicKey'][2:])) == 1312
      and len(bytes.fromhex(public['preparedBlob'][2:])) == 20545)
check('disposable key file has private permissions', (keydir / 'key.json').stat().st_mode & 0o077 == 0)
digest = '0x' + '42' * 32
signature = cli('sign', '--digest', digest)['signature']
from pqcrypto.sign.ml_dsa_44 import verify
check('installed signer output verifies independently in PQClean C',
      len(bytes.fromhex(signature[2:])) == 2420 and verify(bytes.fromhex(public['publicKey'][2:]),
                                                        bytes.fromhex(digest[2:]), bytes.fromhex(signature[2:])))
build = subprocess.run(['forge', 'build', '--root', str(installed / 'algorithms/mldsa44'),
                        '--skip', 'test', '--force', '--silent'], capture_output=True, text=True)
if build.returncode:
    sys.stderr.write(build.stderr)
check('shipped isolated core builds without repository test fixtures', build.returncode == 0)
local_artifact = json.loads((ROOT / 'algorithms/mldsa44/out/MLDSA44Verifier.sol/MLDSA44Verifier.json').read_text())
packed_artifact = json.loads((installed / 'algorithms/mldsa44/out/MLDSA44Verifier.sol/MLDSA44Verifier.json').read_text())
check('shipped core creation and runtime bytes match tested core', all(
    local_artifact[field]['object'] == packed_artifact[field]['object'] for field in ('bytecode', 'deployedBytecode')))
report = {'scope': 'Actual npm archive and installed ML-DSA development tool/core; fresh ignored private key',
          'archiveSha256': hashlib.sha256(archive.read_bytes()).hexdigest(), 'archiveFiles': len(files),
          'checks': checks, 'mismatches': sum(not c['passed'] for c in checks),
          'limits': ['Development signer, not production custody', 'No public-chain ML-DSA deployment',
                     'Trusted local registration and upstream helper provenance limits remain']}
(ROOT / 'evidence/mldsa-package.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps({'checks': len(checks), 'mismatches': report['mismatches'], 'archiveFiles': len(files)}))
