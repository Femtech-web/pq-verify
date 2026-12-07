#!/usr/bin/env python3
"""Read-only ML-DSA registration bytes, independent signatures and account outcomes."""
import argparse
from hashlib import sha256, shake_256
import json
from pathlib import Path
import sys
from urllib.parse import urlparse
from dilithium_py.ml_dsa import ML_DSA_44 as D
from pqcrypto.sign.ml_dsa_44 import verify as c_verify
from live import ROOT, Rpc, RpcError, address, digest_of, dynamic, examine_runtime, execute_calldata, hx, keccak, raw, revert_data, selector, word
from rfc8554 import verify_lms

parser = argparse.ArgumentParser()
parser.add_argument('--rpc', required=True)
parser.add_argument('--ca-file', default='/etc/ssl/cert.pem' if Path('/etc/ssl/cert.pem').is_file() else None)
args = parser.parse_args()
if urlparse(args.rpc).hostname not in ('127.0.0.1', 'localhost', '::1'):
    raise ValueError('This proof uses a disposable local chain only')
rpc = Rpc(args.rpc, ca_file=args.ca_file)
m = json.loads((ROOT / 'evidence/mldsa-local.json').read_text())
checks = []


def check(name, passed, observed=None):
    checks.append({'check': name, 'passed': bool(passed), 'observed': observed})


def getter(contract, name, tag='latest'):
    return raw(rpc.call('eth_call', [{'to': contract, 'data': hx(selector(name))}, tag]))


def key_at(tag):
    data = getter(m['account'], 'publicKey()', tag)
    offset = int.from_bytes(data[:32], 'big')
    length = int.from_bytes(data[offset:offset + 32], 'big')
    return data[offset + 32:offset + 32 + length]


def signature_valid(key, digest, sig):
    if len(key) == 56:
        return verify_lms(key, digest, sig)
    if len(key) == 1312:
        try:
            return c_verify(key, digest, sig) and D.verify(key, digest, sig)
        except ValueError:
            return False
    return False


def rotation_data(verifier, key):
    return selector('rotateSigner(address,bytes)') + address(verifier) + word(64) + dynamic(raw(key))


check('local chain', int(rpc.call('eth_chainId', []), 16) == m['chainId'] == 31337)
for path, digest in m['sourceSha256'].items():
    check('source pin ' + path, sha256((ROOT / path).read_bytes()).hexdigest() == digest)
upstream = json.loads((ROOT / 'algorithms/mldsa44/UPSTREAM.json').read_text())
for path, digest in upstream['fileSha256'].items():
    check('vendored pin ' + path, sha256((ROOT / 'algorithms/mldsa44' / path).read_bytes()).hexdigest() == digest)
pk = raw(m['mldsaKey'])
# Deliberately do not import the registration validator. Reconstruct the public
# expansion using the independent FIPS polynomial library and a separate packing.
rho, t1 = D._unpack_pk(pk)
matrix = D._expand_matrix_from_seed(rho)
rows = [D.R([coefficient * 8192 % 8380417 for coefficient in polynomial.coeffs]).to_ntt().coeffs for polynomial in t1._data[0]]
rows += [polynomial.coeffs for row in matrix._data for polynomial in row]
expected = b'\0' + shake_256(pk).digest(64)
for row in rows:
    for offset in range(0, 256, 8):
        packed = sum(row[offset + lane] << (lane * 32) for lane in range(8))
        expected += packed.to_bytes(32, 'big')
blob_code = raw(rpc.call('eth_getCode', [m['blob'], 'latest']))
check('complete prepared blob independently rederived', len(expected) == 20545 and expected == blob_code == raw(m['preparedBlob']))
helper = raw(rpc.call('eth_getCode', [m['helper'], 'latest']))
check('exact pinned Keccak helper', hx(keccak(helper)) == '0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b'
      and helper == raw('0x' + (ROOT / 'algorithms/mldsa44/helpers/f1600_170.hex').read_text().strip()))

def runtime(name, deployed_address, base, values):
    artifact = json.loads((ROOT / base / 'out' / (name + '.sol') / (name + '.json')).read_text())
    meta = artifact['metadata']
    check(name + ' compiler settings', meta['compiler']['version'].startswith('0.8.28+') and meta['settings']['evmVersion'] == 'cancun'
          and meta['settings']['optimizer'] == {'enabled': True, 'runs': 10000}
          and bool(meta['settings'].get('viaIR', False)) == bool(base))
    for source, entry in meta['sources'].items():
        # Resolve the core's local src imports, or the root adapter's contract imports.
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
    check(name + ' exact runtime and immutable set', sorted(observed) == sorted(values) and bytes(template) == code)
    return code

core_code = runtime('MLDSA44Verifier', m['core'], 'algorithms/mldsa44', [address(m['helper'])])
runtime('ERC7913MLDSA44Verifier', m['verifier'], '', [address(m['core']), address(m['blob']), keccak(core_code), keccak(blob_code), keccak(pk)])
for call, expected_getter in [('core()', address(m['core'])), ('preparedKey()', address(m['blob'])),
                              ('coreCodeHash()', keccak(core_code)), ('preparedKeyCodeHash()', keccak(blob_code)), ('rawKeyHash()', keccak(pk))]:
    check('adapter authority ' + call, getter(m['verifier'], call) == expected_getter)
first = m['observations'][0]['authorization']
examine_runtime({**first, 'deployment': {'ProtectedCounter': {'address': m['counter']}}}, rpc, 'latest', check)

labels = ['initial-lms-action', 'lms-authorizes-mldsa-registration', 'queued-lms-instruction-rejected',
          'wrong-mldsa-key-rejected', 'modified-mldsa-action-rejected', 'mldsa-authorized-state-change',
          'mldsa-replay-rejected', 'mldsa-authorizes-return-to-lms', 'old-lms-authorization-does-not-revive', 'restored-lms-new-epoch-action']
check('independent expected scenario set', [entry['label'] for entry in m['observations']] == labels)
states = [(1, 1, 1), (2, 2, 1), (2, 2, 1), (2, 2, 1), (2, 2, 1), (3, 2, 7), (3, 2, 7), (4, 3, 7), (4, 3, 7), (5, 3, 11)]
successes = {0, 1, 5, 7, 9}
contexts = [(0, 1, 'lms', 1), (1, 1, 'lms', None), (2, 1, 'lms', 88),
            (2, 2, 'mldsa', 7), (2, 2, 'mldsa', 8), (2, 2, 'mldsa', 7),
            (2, 2, 'mldsa', 7), (3, 2, 'mldsa', None), (4, 1, 'lms', 99), (4, 3, 'lms', 11)]
for i, entry in enumerate(m['observations']):
    a, receipt_saved = entry['authorization'], entry['receipt']
    expected_nonce, expected_epoch, scheme, expected_number = contexts[i]
    expected_verifier, expected_key = (m['lmsVerifier'], m['lmsKey']) if scheme == 'lms' else (m['verifier'], m['mldsaKey'])
    call = (rotation_data(m['verifier'], m['mldsaKey']) if i == 1 else rotation_data(m['lmsVerifier'], m['lmsKey'])) if expected_number is None else selector('setNumber(uint256)') + word(expected_number)
    target = m['account'] if expected_number is None else m['counter']
    check(labels[i] + ' independently specified original authority and instruction',
          a['chainId'] == 31337 and a['account'].lower() == m['account'].lower()
          and a['verifier'].lower() == expected_verifier.lower() and a['publicKey'] == expected_key
          and int(a['nonce']) == expected_nonce and int(a['signerEpoch']) == expected_epoch
          and int(a['value']) == 0 and a['target'].lower() == target.lower() and raw(a['data']) == call
          and a['deadline'] == first['deadline'])
    receipt = rpc.call('eth_getTransactionReceipt', [receipt_saved['transactionHash']])
    tx = rpc.call('eth_getTransactionByHash', [receipt_saved['transactionHash']])
    block = rpc.call('eth_getBlockByNumber', [receipt['blockNumber'], False])
    check(labels[i] + ' canonical receipt/status', receipt['blockHash'] == block['hash'] == tx['blockHash']
          and receipt['transactionHash'] == tx['hash'] and receipt['status'] == ('0x1' if i in successes else '0x0')
          and int(receipt['gasUsed'], 16) < int(tx['gas'], 16))
    check(labels[i] + ' exact scoped calldata', tx['to'].lower() == m['account'].lower() and int(tx['value'], 16) == 0
          and raw(tx['input']) == execute_calldata({**a, 'signature': entry['signature']}) and digest_of(a) == raw(entry['digest']))
    expected_sig = i not in (3, 4)
    check(labels[i] + ' independent scoped signature', signature_valid(raw(a['publicKey']), digest_of(a), raw(entry['signature'])) == expected_sig)
    if i == 3:
        check('wrong-key negative is a genuine signature under the other key', signature_valid(raw(m['wrongMldsaKey']), digest_of(a), raw(entry['signature'])))
    if i == 4:
        original = {**a, 'data': hx(selector('setNumber(uint256)') + word(7))}
        check('modified-action signature is genuine for the original number 7 instruction', signature_valid(pk, digest_of(original), raw(entry['signature'])))
    nonce, epoch, number = states[i]
    active_verifier = m['lmsVerifier'] if i in (0, 7, 8, 9) else m['verifier']
    active_key = raw(m['lmsKey']) if i in (0, 7, 8, 9) else pk
    tag, prior = receipt['blockNumber'], hex(int(receipt['blockNumber'], 16) - 1)
    check(labels[i] + ' independently expected state', getter(m['account'], 'nonce()', tag) == word(nonce)
          and getter(m['account'], 'signerEpoch()', tag) == word(epoch)
          and getter(m['account'], 'verifier()', tag) == address(active_verifier) and key_at(tag) == active_key
          and getter(m['counter'], 'number()', tag) == word(number))
    if i in successes:
        check(labels[i] + ' permitted prior authority', getter(m['account'], 'nonce()', prior) == word(a['nonce'])
              and getter(m['account'], 'signerEpoch()', prior) == word(a['signerEpoch'])
              and getter(m['account'], 'verifier()', prior) == address(a['verifier']) and key_at(prior) == raw(a['publicKey'])
              and int(block['timestamp'], 16) <= int(a['deadline']))
    else:
        try:
            rpc.call('eth_call', [{'from': tx['from'], 'to': m['account'], 'data': tx['input'], 'gas': tx['gas']}, prior])
            refused = False
        except RpcError as error:
            refused = revert_data(error) == hx(selector('InvalidNonce()' if i == 6 else 'InvalidSignature()'))
        check(labels[i] + ' exact historical refusal', refused)
    if i in (1, 7):
        destination = (m['verifier'], m['mldsaKey']) if i == 1 else (m['lmsVerifier'], m['lmsKey'])
        check(labels[i] + ' exact approved migration', a['target'].lower() == m['account'].lower()
              and raw(a['data']) == rotation_data(*destination) and int(a['value']) == 0)

for entry, index, verifier, key in [(m['acceptances'][0], 1, m['verifier'], m['mldsaKey']), (m['acceptances'][1], 7, m['lmsVerifier'], m['lmsKey'])]:
    a = m['observations'][index]['authorization']
    domain = keccak(keccak(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
                    + keccak(b'PQVerify Key Acceptance') + keccak(b'1') + word(31337) + address(m['account']))
    struct = keccak(keccak(b'KeyAcceptance(bytes32 authorization,address verifier,bytes32 keyHash)') + digest_of(a) + address(verifier) + keccak(raw(key)))
    digest = keccak(b'\x19\x01' + domain + struct)
    check('independent destination possession and migration scope', digest == raw(entry['digest']) and key == entry['publicKey']
          and signature_valid(raw(key), digest, raw(entry['signature'])))

report = {'scope': 'independent public ML-DSA prepared-key math, runtime, signatures and cross-family account outcomes',
          'checks': checks, 'mismatches': sum(not check['passed'] for check in checks),
          'limits': ['Private KeyGen seed binding and entropy are producer-side trusted-host observations',
                     'RPC/compiler and independent cryptographic libraries are trusted; finite local evidence, no professional audit',
                     'Raw prepared blobs are safe only through the mandatory trusted registration path']}
(ROOT / 'evidence/mldsa-local-examined.json').write_text(json.dumps(report, indent=2) + '\n')
print(f"ML-DSA public examiner: {len(checks)} checks; {report['mismatches']} mismatches")
raise SystemExit(bool(report['mismatches']))
