#!/usr/bin/env python3
"""Read-only examiner for the Sepolia LMS -> ML-DSA-44 -> composite (ECDSA + ML-DSA-44) run.

The expected scenario is written here, not read from the evidence. Signatures are checked
with independent libraries (dilithium-py and PQClean for ML-DSA-44, the RFC 8554 examiner
for LMS, a pure-Python secp256k1 recovery for ECDSA). No keys are read and nothing is sent.
"""
import argparse
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
import time
from dilithium_py.ml_dsa import ML_DSA_44 as D
from pqcrypto.sign.ml_dsa_44 import verify as c_verify
from live import ROOT, Rpc, RpcError, address, digest_of, dynamic, examine_runtime, execute_calldata, hx, keccak, raw, read_rpc_env_file, revert_data, selector, word
from rfc8554 import verify_lms

parser = argparse.ArgumentParser()
parser.add_argument('--rpc-env', default='SEPOLIA_RPC_URL')
parser.add_argument('--env-file', type=Path)
parser.add_argument('--ca-file', default='/etc/ssl/cert.pem' if Path('/etc/ssl/cert.pem').is_file() else None)
parser.add_argument('--evidence', type=Path, default=ROOT / 'evidence/mldsa-sepolia.json')
parser.add_argument('--out', type=Path, default=ROOT / 'evidence/mldsa-sepolia-examined.json')
args = parser.parse_args()
url = os.environ.get(args.rpc_env) or (read_rpc_env_file(args.env_file, args.rpc_env) if args.env_file else None)
node = Rpc(url, ca_file=args.ca_file)
m = json.loads(args.evidence.read_text())
checks = []


class PatientRpc:
    """Public endpoints rate-limit bursts; retry transport failures, never JSON-RPC answers."""

    def call(self, method, params):
        for attempt in range(8):
            try:
                return node.call(method, params)
            except RpcError as error:
                if 'rate' not in str(error).lower() or attempt == 7:
                    raise
            except (OSError, ValueError):
                if attempt == 7:
                    raise
            time.sleep(2 + attempt * 2)


rpc = PatientRpc()


def check(name, passed, observed=None):
    checks.append({'check': name, 'passed': bool(passed), 'observed': observed})


# secp256k1, for an ECDSA recovery that shares no code with the signer.
P = 2**256 - 2**32 - 977
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
     0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)


def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    slope = ((3 * a[0] * a[0]) * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def ec_mul(k, point):
    result = None
    while k:
        if k & 1:
            result = ec_add(result, point)
        point, k = ec_add(point, point), k >> 1
    return result


def ecrecover(digest, signature):
    r, s, v = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:64], 'big'), signature[64]
    if len(signature) != 65 or not (0 < r < N and 0 < s <= N // 2) or v not in (27, 28):
        return None
    y = pow((r**3 + 7) % P, (P + 1) // 4, P)
    if y % 2 != v - 27:
        y = P - y
    if (y * y - r**3 - 7) % P:
        return None
    e = int.from_bytes(digest, 'big')
    q = ec_mul(pow(r, -1, N), ec_add(ec_mul(s, (r, y)), ec_mul((N - e) % N, G)))
    return None if q is None else keccak(q[0].to_bytes(32, 'big') + q[1].to_bytes(32, 'big'))[12:]


def mldsa_valid(key, digest, signature):
    try:
        return c_verify(key, digest, signature) and D.verify(key, digest, signature)
    except ValueError:
        return False


keys = {name: raw(value) for name, value in m['keys'].items()}


def signature_valid(scheme, key, digest, signature):
    if scheme == 'lms':
        return verify_lms(key, digest, signature)
    if scheme == 'mldsa':
        return len(key) == 1312 and mldsa_valid(key, digest, signature)
    return (len(key) == 1332 and len(signature) == 2485 and ecrecover(digest, signature[:65]) == key[:20]
            and mldsa_valid(key[20:], digest, signature[65:]))


def getter(contract, name, tag='latest'):
    return raw(rpc.call('eth_call', [{'to': contract, 'data': hx(selector(name))}, tag]))


def key_at(tag):
    data = getter(m['account'], 'publicKey()', tag)
    offset = int.from_bytes(data[:32], 'big')
    return data[offset + 32:offset + 32 + int.from_bytes(data[offset:offset + 32], 'big')]


def runtime(name, deployed_address, base, values):
    artifact = json.loads((ROOT / base / 'out' / (name + '.sol') / (name + '.json')).read_text())
    meta = artifact['metadata']
    check(name + ' compiler settings', meta['compiler']['version'].startswith('0.8.28+')
          and meta['settings']['evmVersion'] == 'cancun' and meta['settings']['optimizer'] == {'enabled': True, 'runs': 10000})
    for source, entry in meta['sources'].items():
        path = ROOT / base / source
        check(name + ' source ' + source, path.is_file() and keccak(path.read_bytes()) == raw(entry['keccak256']))
    code = raw(rpc.call('eth_getCode', [deployed_address, 'latest']))
    template = bytearray(raw(artifact['deployedBytecode']['object']))
    observed = []
    for locations in artifact['deployedBytecode'].get('immutableReferences', {}).values():
        field = {code[item['start']:item['start'] + item['length']] for item in locations}
        if len(field) != 1 or any(item['length'] != 32 for item in locations):
            raise ValueError('Unexpected immutable layout')
        value = field.pop()
        observed.append(value)
        for item in locations:
            template[item['start']:item['start'] + 32] = value
    check(name + ' exact runtime and immutables', sorted(observed) == sorted(values) and bytes(template) == code)
    return code


check('Ethereum Sepolia', int(rpc.call('eth_chainId', []), 16) == m['chainId'] == 11155111)
for path, digest in m['sourceSha256'].items():
    check('source pin ' + path, sha256((ROOT / path).read_bytes()).hexdigest() == digest)

# The prepared key blob, rederived from the public key with the independent FIPS 204 library.
pk = keys['mldsa']
rho, t1 = D._unpack_pk(pk)
rows = [D.R([c * 8192 % 8380417 for c in poly.coeffs]).to_ntt().coeffs for poly in t1._data[0]]
rows += [poly.coeffs for row in D._expand_matrix_from_seed(rho)._data for poly in row]
expected_blob = b'\0' + shake_256(pk).digest(64)
for row in rows:
    for offset in range(0, 256, 8):
        expected_blob += sum(row[offset + lane] << (lane * 32) for lane in range(8)).to_bytes(32, 'big')
blob_code = raw(rpc.call('eth_getCode', [m['blob'], 'latest']))
check('prepared key blob independently rederived', len(expected_blob) == 20545 and blob_code == expected_blob)
helper = raw(rpc.call('eth_getCode', [m['helper'], 'latest']))
check('pinned Keccak helper', hx(keccak(helper)) == '0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b')
core_code = runtime('MLDSA44Verifier', m['core'], 'algorithms/mldsa44', [address(m['helper'])])
runtime('ERC7913MLDSA44Verifier', m['mldsaVerifier'], '', [address(m['core']), address(m['blob']), keccak(core_code), keccak(blob_code), keccak(pk)])
runtime('ERC7913CompositeVerifier', m['compositeVerifier'], '', [address(m['mldsaVerifier'])])
examine_runtime({'verifier': m['lmsVerifier'], 'account': m['account'],
                 'deployment': {'ProtectedCounter': {'address': m['counter']}}}, rpc, 'latest', check)
check('composite key is ECDSA signer || ML-DSA-44 key', keys['composite'] == keys['ecdsaSigner'] + keys['mldsa'])

LMS, MLDSA, COMPOSITE = ('lms', m['lmsVerifier'], 'lms'), ('mldsa', m['mldsaVerifier'], 'mldsa'), ('composite', m['compositeVerifier'], 'composite')
set_number = lambda n: selector('setNumber(uint256)') + word(n)
rotate = lambda verifier, key: selector('rotateSigner(address,bytes)') + address(verifier) + word(64) + dynamic(keys[key])
# label, signer, target, calldata, valid signature, refusal, state after (nonce, epoch, number, active signer)
scenario = [
    ('initial-lms-action', LMS, 'counter', set_number(1), True, None, (1, 1, 1, LMS)),
    ('lms-authorizes-mldsa-registration', LMS, 'account', rotate(m['mldsaVerifier'], 'mldsa'), True, None, (2, 2, 1, MLDSA)),
    ('wrong-mldsa-key-rejected', MLDSA, 'counter', set_number(2), False, 'InvalidSignature()', (2, 2, 1, MLDSA)),
    ('modified-mldsa-action-rejected', MLDSA, 'counter', set_number(20), False, 'InvalidSignature()', (2, 2, 1, MLDSA)),
    ('mldsa-authorized-state-change', MLDSA, 'counter', set_number(2), True, None, (3, 2, 2, MLDSA)),
    ('mldsa-replay-rejected', MLDSA, 'counter', set_number(2), True, 'InvalidNonce()', (3, 2, 2, MLDSA)),
    ('mldsa-authorizes-composite', MLDSA, 'account', rotate(m['compositeVerifier'], 'composite'), True, None, (4, 3, 2, COMPOSITE)),
    ('composite-with-wrong-mldsa-rejected', COMPOSITE, 'counter', set_number(3), False, 'InvalidSignature()', (4, 3, 2, COMPOSITE)),
    ('composite-with-wrong-ecdsa-rejected', COMPOSITE, 'counter', set_number(3), False, 'InvalidSignature()', (4, 3, 2, COMPOSITE)),
    ('composite-authorized-state-change', COMPOSITE, 'counter', set_number(3), True, None, (5, 3, 3, COMPOSITE)),
]
check('scenario matches the independently expected sequence', [o['label'] for o in m['observations']] == [s[0] for s in scenario])
nonces = {}
for entry, (label, (scheme, verifier, key_name), target, call, valid, refusal, after) in zip(m['observations'], scenario):
    a = entry['authorization']
    digest = digest_of(a)
    check(label + ' scope', a['chainId'] == 11155111 and a['account'].lower() == m['account'].lower()
          and a['verifier'].lower() == verifier.lower() and raw(a['publicKey']) == keys[key_name]
          and a['target'].lower() == m[target].lower() and raw(a['data']) == call and int(a['value']) == 0
          and digest == raw(entry['digest']))
    receipt = rpc.call('eth_getTransactionReceipt', [entry['transactionHash']])
    tx = rpc.call('eth_getTransactionByHash', [entry['transactionHash']])
    check(label + ' receipt', receipt['status'] == ('0x0' if refusal else '0x1') and receipt['blockHash'] == tx['blockHash']
          and int(receipt['gasUsed'], 16) == int(entry['gasUsed']) < int(tx['gas'], 16))
    check(label + ' exact calldata', tx['to'].lower() == m['account'].lower() and int(tx['value'], 16) == 0
          and raw(tx['input']) == execute_calldata({**a, 'signature': entry['signature']}))
    signature = raw(entry['signature'])
    check(label + ' independent signature verdict', signature_valid(scheme, keys[key_name], digest, signature) == valid)
    if label == 'wrong-mldsa-key-rejected':
        check(label + ': genuine signature by the other ML-DSA key', mldsa_valid(keys['wrongMldsa'], digest, signature))
    if label == 'modified-mldsa-action-rejected':
        original = digest_of({**a, 'data': hx(set_number(2))})
        check(label + ': genuine signature for the original setNumber(2)', mldsa_valid(keys['mldsa'], original, signature))
    if label == 'composite-with-wrong-mldsa-rejected':
        check(label + ': valid ECDSA half, ML-DSA half from the other key', ecrecover(digest, signature[:65]) == keys['ecdsaSigner']
              and mldsa_valid(keys['wrongMldsa'], digest, signature[65:]))
    if label == 'composite-with-wrong-ecdsa-rejected':
        recovered = ecrecover(digest, signature[:65])
        check(label + ': valid ML-DSA half, ECDSA half from another key', mldsa_valid(keys['mldsa'], digest, signature[65:])
              and recovered is not None and recovered != keys['ecdsaSigner'])
    nonce, epoch, number, (_, active_verifier, active_key) = after
    tag, prior = receipt['blockNumber'], hex(int(receipt['blockNumber'], 16) - 1)
    check(label + ' state after', getter(m['account'], 'nonce()', tag) == word(nonce)
          and getter(m['account'], 'signerEpoch()', tag) == word(epoch)
          and getter(m['account'], 'verifier()', tag) == address(active_verifier)
          and key_at(tag) == keys[active_key] and getter(m['counter'], 'number()', tag) == word(number))
    if refusal:
        try:
            rpc.call('eth_call', [{'from': tx['from'], 'to': m['account'], 'data': tx['input'], 'gas': tx['gas']}, prior])
            observed = None
        except RpcError as error:
            observed = revert_data(error)
        check(label + ' exact historical refusal ' + refusal, observed == hx(selector(refusal)), observed)

for acceptance, (index, verifier, key_name, scheme) in zip(m['acceptances'], [(1, m['mldsaVerifier'], 'mldsa', 'mldsa'),
                                                                               (6, m['compositeVerifier'], 'composite', 'composite')]):
    rotation = m['observations'][index]['authorization']
    domain = keccak(keccak(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
                    + keccak(b'PQVerify Key Acceptance') + keccak(b'1') + word(11155111) + address(m['account']))
    struct = keccak(keccak(b'KeyAcceptance(bytes32 authorization,address verifier,bytes32 keyHash)')
                    + digest_of(rotation) + address(verifier) + keccak(keys[key_name]))
    digest = keccak(b'\x19\x01' + domain + struct)
    check(key_name + ' key proved possession before rotation', digest == raw(acceptance['digest'])
          and raw(acceptance['publicKey']) == keys[key_name] and signature_valid(scheme, keys[key_name], digest, raw(acceptance['signature'])))
check('two key-acceptance proofs', len(m['acceptances']) == 2)

report = {'scope': 'independent public checks of the Sepolia LMS -> ML-DSA-44 -> composite account run',
          'checks': checks, 'mismatches': sum(not c['passed'] for c in checks),
          'limits': ['ML-DSA key registration trusts the host that holds the KeyGen seed; the blob is rederived from the public key only',
                     'RPC, compiler and the independent cryptographic libraries are trusted; finite evidence, not an audit']}
args.out.write_text(json.dumps(report, indent=2) + '\n')
print(f"Sepolia ML-DSA examiner: {len(checks)} checks; {report['mismatches']} mismatches")
raise SystemExit(bool(report['mismatches']))
