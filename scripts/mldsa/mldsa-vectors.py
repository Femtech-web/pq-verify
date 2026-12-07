#!/usr/bin/env python3
"""Reproducible public ML-DSA fixtures, two oracles, and registration negative controls."""
import argparse
import copy
from hashlib import sha256, shake_256
from importlib import metadata
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'algorithms/mldsa44'))
from registration import D, checked_public_blob, independent_blob, upstream_build, validate_registration
from pqcrypto.sign.ml_dsa_44 import verify as c_verify
from dilithium_py.ml_dsa import HASH_ML_DSA_44_WITH_SHA512 as HD

parser = argparse.ArgumentParser()
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
if metadata.version('pqcrypto') != '0.4.0':
    raise ValueError('Expected independent pqcrypto==0.4.0')
upstream = json.loads((ROOT / 'algorithms/mldsa44/UPSTREAM.json').read_text())
for file, digest in upstream['fileSha256'].items():
    if sha256((ROOT / 'algorithms/mldsa44' / file).read_bytes()).hexdigest() != digest:
        raise ValueError('Vendored source pin changed: ' + file)
nist = json.loads((ROOT / 'algorithms/mldsa44/test/vectors/nist.json').read_text())
checks = []


def check(label, condition):
    checks.append({'check': label, 'passed': bool(condition)})
    if not condition:
        raise ValueError(label)


def raw(h):
    return bytes.fromhex(h.removeprefix('0x'))


def case(label, pk, message, signature, expected, source):
    try:
        python_result = D.verify(pk, message, signature)
    except (ValueError, IndexError):
        python_result = False
    try:
        c_result = c_verify(pk, message, signature)
    except ValueError:
        c_result = False
    check(label + ': independent Python and PQClean C verdict', python_result == c_result == expected)
    blob = checked_public_blob(pk)
    return {'label': label, 'source': source, 'publicKey': '0x' + pk.hex(), 'preparedBlob': '0x' + blob.hex(),
            'message': '0x' + message.hex(), 'signature': '0x' + signature.hex(), 'expected': expected}


for entry in nist['keygen']:
    pk, _ = D.key_derive(raw(entry['publicTestSeed']))
    check(f"NIST keyGen tcId {entry['tcId']}: seed to exact public key", pk == raw(entry['publicKey']))
    check(f"NIST keyGen tcId {entry['tcId']}: independent complete blob", independent_blob(pk) == upstream_build(pk))
cases = []
for entry in nist['cases']:
    label = entry['source'] + ':tc' + str(entry['tcId'])
    cases.append(case(label, raw(entry['publicKey']), raw(entry['message']), raw(entry['signature']),
                      entry['expectedAtEmptyContextPureInterface'], 'official NIST answer at its stated domain; empty-context Pure restriction applied'))

# Public deterministic seeds are TEST FIXTURES ONLY. Live local proof provisions
# fresh private seeds separately in ignored .secrets and never emits them.
seed = sha256(b'PQ-Verify public ML-DSA-44 fixture seed v1').digest()
pk, sk = D.key_derive(seed)
other_pk, _ = D.key_derive(sha256(b'PQ-Verify public alternative key v1').digest())
message = sha256(b'PQ-Verify exact ERC7913 digest fixture v1').digest()
signature = D.sign(sk, message, deterministic=True)
derived = [case('derived:valid-32-byte-digest', pk, message, signature, True, 'locally derived public test key; not a NIST signature answer')]
mutations = [('wrong-message', pk, bytes([message[0] ^ 1]) + message[1:], signature),
             ('wrong-key', other_pk, message, signature), ('truncated-signature', pk, message, signature[:-1]),
             ('extra-signature-byte', pk, message, signature + b'\0'),
             ('commitment-bit', pk, message, bytes([signature[0] ^ 1]) + signature[1:]),
             ('nonempty-context', pk, message, D.sign(sk, message, ctx=b'not-empty', deterministic=True)),
             ('prehash-confusion', pk, message, HD.sign(sk, message, deterministic=True))]
for label, p, m, sig in mutations:
    derived.append(case('derived:' + label, p, m, sig, False, 'local negative control'))
for label, hints in [('hint-overweight', bytes(80) + bytes([81] * 4)),
                     ('hint-nonzero-padding', bytes([1]) + bytes(83)),
                     ('hint-duplicate-indices', bytes([1, 1]) + bytes(78) + bytes([2] * 4))]:
    derived.append(case('derived:' + label, pk, message, signature[:2336] + hints, False, 'local signature parser control'))


def z_encoding(first):
    values = [131072 - first] + [131072] * 1023
    bits = sum(value << (18 * i) for i, value in enumerate(values))
    return bits.to_bytes(2304, 'little')


norms = []
for value in (130993, 130994, -130993, -130994):
    z = z_encoding(value)
    norms.append({'value': value, 'encoding': '0x' + z.hex(), 'expected': abs(value) < 130994})
    if abs(value) == 130994:
        derived.append(case('derived:strict-norm-' + str(value), pk, message, signature[:32] + z + signature[2336:], False, 'local strict FIPS 204 norm boundary'))

blob = checked_public_blob(pk)
check('genuine retained seed and public blob registration', all(validate_registration(seed, pk, blob).values()))
for label, changed_seed, changed_pk, changed_blob in [
    ('wrong KeyGen seed', bytes(32), pk, blob), ('wrong raw public key', seed, other_pk, blob),
    ('appended raw public key', seed, pk + b'\0', blob), ('truncated blob', seed, pk, blob[:-1]),
    ('changed tr', seed, pk, blob[:1] + bytes([blob[1] ^ 1]) + blob[2:]),
    ('changed NTT coefficient', seed, pk, blob[:65] + bytes([blob[65] ^ 1]) + blob[66:])]:
    try:
        validate_registration(changed_seed, changed_pk, changed_blob)
        rejected = False
    except ValueError:
        rejected = True
    check('registration rejects ' + label, rejected)

# Correct size and canonical coefficients alone permit a public forgery. An
# honest raw pk with a bogus zero-matrix/t1 blob must fail exact registration.
bad_blob = b'\0' + shake_256(pk).digest(64) + bytes(20480)
mu = shake_256(shake_256(pk).digest(64) + b'\0\0' + message).digest(64)
forged = shake_256(mu + bytes(768)).digest(32) + z_encoding(0) + bytes(84)
try:
    validate_registration(seed, pk, bad_blob)
    rejected = False
except ValueError:
    rejected = True
check('correct-sized forged blob rejected before deployment', rejected)
for body, label in [(bytes(1280), 'all-zero t1'), (bytes([255]) * 1280, 'maximal t1')]:
    try:
        checked_public_blob(pk[:32] + body)
        rejected = False
    except ValueError:
        rejected = True
    check('registration degeneracy floor rejects ' + label, rejected)

document = {'nistCases': cases, 'nistCaseCount': len(cases), 'derivedCases': derived, 'derivedCaseCount': len(derived), 'normCases': norms,
            'unsafeBlobControl': {'rawPublicKey': '0x' + pk.hex(), 'preparedBlob': '0x' + bad_blob.hex(),
                                  'message': '0x' + message.hex(), 'signature': '0x' + forged.hex()},
            'provenance': nist['provenance'], 'nistSubsetSha256': sha256((ROOT / 'algorithms/mldsa44/test/vectors/nist.json').read_bytes()).hexdigest()}
destination = ROOT / 'algorithms/mldsa44/test/vectors/verification.json'
encoded = json.dumps(document, indent=2) + '\n'
if args.check:
    if destination.read_text() != encoded:
        raise ValueError('ML-DSA fixtures changed')
else:
    destination.write_text(encoded)
report = {'scope': 'official public inputs, independent Python/PQClean C verdicts, private seed-bound registration controls',
          'nistKeyGenCases': 25, 'nistSignatureCases': len(cases),
          'officialMustAcceptAtEmptyContext': sum(c['expected'] for c in cases), 'derivedCases': len(derived),
          'checks': checks, 'mismatches': 0, 'fixtureSha256': sha256(encoded.encode()).hexdigest(),
          'referenceVersions': {'dilithium-py': '1.5.1', 'pqcrypto': '0.4.0'},
          'limits': ['Independent libraries share FIPS 204 definitions; finite differential evidence, not formal proof',
                     'Private KeyGen seed binding is a trusted-host registration guarantee, not public onchain proof',
                     'Educational Python signer is not constant-time or production custody']}
(ROOT / 'evidence/mldsa-vectors.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps({key: value for key, value in report.items() if key not in ('checks', 'limits')}))
