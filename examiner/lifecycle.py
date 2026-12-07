#!/usr/bin/env python3
"""Read-only independent LMS, ABI, historical state and receipt checks for local fault run."""
import argparse
import json
from pathlib import Path
from urllib.parse import urlparse
from live import Rpc, RpcError, address, digest_of, dynamic, examine_runtime, execute_calldata, hx, keccak, raw, revert_data, selector, word
from rfc8554 import verify_lms

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--rpc', required=True)
parser.add_argument('--evidence', type=Path, default=root / 'evidence/lifecycle.json')
parser.add_argument('--out', type=Path, default=root / 'evidence/lifecycle-examined.json')
args = parser.parse_args()
if urlparse(args.rpc).hostname not in ('127.0.0.1', 'localhost', '::1'):
    raise ValueError('This examiner is for the disposable local chain only')
rpc = Rpc(args.rpc)
manifest = json.loads(args.evidence.read_text())
checks = []


def check(name, condition, observed=None):
    checks.append({'name': name, 'passed': bool(condition), 'observed': observed})


def read(to, signature, block):
    return raw(rpc.call('eth_call', [{'to': to, 'data': hx(selector(signature))}, block]))


def public_key(block):
    data = read(manifest['account'], 'publicKey()', block)
    offset = int.from_bytes(data[:32], 'big')
    size = int.from_bytes(data[offset:offset + 32], 'big')
    return data[offset + 32:offset + 32 + size]


check('local chain', int(rpc.call('eth_chainId', []), 16) == 31337)
observations = manifest['observations']
check('expected scenario set', [o['name'] for o in observations] == [
    'accepted-but-acknowledgement-lost', 'unsubmitted-envelope-retried-unchanged',
    'signature-accepted-downstream-write-reverted', 'operator-reviewed-new-envelope-same-PQ-signature',
    'approved-rotation-wins-pending-race', 'pending-old-action-rejected-after-rotation',
    'replacement-key-controls-next-action', 'owner-explicitly-reinstalls-earlier-key-at-new-epoch',
    'old-future-authorization-does-not-revive'])
if len(observations) != 9:
    raise ValueError('Nine named lifecycle observations required')

# Derive the model here, rather than accepting producer-selected success/status
# or stateAfterBlock metadata as an independent authorization specification.
key_a = observations[0]['authorization']['publicKey']
verifier_a, verifier_b = manifest['verifiers']
rotation_data = raw(observations[4]['authorization']['data'])
if len(rotation_data) != 164 or rotation_data[36:68] != word(64) or rotation_data[68:100] != word(56):
    raise ValueError('Expected canonical rotation with raw 56-byte LMS key')
key_b = hx(rotation_data[100:156])


def rotation_call(verifier, key):
    return selector('rotateSigner(address,bytes)') + address(verifier) + word(64) + dynamic(raw(key))


expectations = [
    ('success', 1, 1, 42, key_a, verifier_a, manifest['counter'], selector('setNumber(uint256)') + word(42)),
    ('success', 2, 1, 43, key_a, verifier_a, manifest['counter'], selector('setNumber(uint256)') + word(43)),
    ('reverted', 2, 1, 43, key_a, verifier_a, manifest['faultTarget'], selector('setNumber(uint256)') + word(44)),
    ('success', 3, 1, 43, key_a, verifier_a, manifest['faultTarget'], selector('setNumber(uint256)') + word(44)),
    ('success', 4, 2, 43, key_b, verifier_b, manifest['account'], rotation_call(verifier_b, key_b)),
    ('reverted', 4, 2, 43, key_b, verifier_b, manifest['counter'], selector('setNumber(uint256)') + word(66)),
    ('success', 5, 2, 55, key_b, verifier_b, manifest['counter'], selector('setNumber(uint256)') + word(55)),
    ('success', 6, 3, 55, key_a, verifier_a, manifest['account'], rotation_call(verifier_a, key_a)),
    ('reverted', 6, 3, 55, key_a, verifier_a, manifest['counter'], selector('setNumber(uint256)') + word(88)),
]


def acceptance_digest(a, verifier, key):
    domain = keccak(keccak(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
                    + keccak(b'PQVerify Key Acceptance') + keccak(b'1') + word(31337) + address(manifest['account']))
    message = keccak(keccak(b'KeyAcceptance(bytes32 authorization,address verifier,bytes32 keyHash)')
                     + digest_of(a) + address(verifier) + keccak(raw(key)))
    return keccak(b'\x19\x01' + domain + message)


acceptances = [s for s in manifest['signatures'] if s['name'] == 'destination-key-acceptance']
if len(acceptances) != 2:
    raise ValueError('Two destination-key proofs required')
for proof, entry, verifier, key in zip(acceptances, [observations[4], observations[7]], [verifier_b, verifier_a], [key_b, key_a]):
    check('independent destination-key acceptance scope', proof['publicKey'] == key
          and raw(proof['digest']) == acceptance_digest(entry['authorization'], verifier, key))
for entry in manifest['signatures']:
    check(entry['name'] + ': independent LMS signature', verify_lms(raw(entry['publicKey']), raw(entry['digest']), raw(entry['signature'])))
first = observations[0]['authorization']
examine_runtime({**first, 'deployment': {'ProtectedCounter': {'address': manifest['counter']}}}, rpc, 'latest', check)
code = rpc.call('eth_getCode', [manifest['verifiers'][0], 'latest'])
check('replacement verifier has same reviewed immutable runtime', code == rpc.call('eth_getCode', [manifest['verifiers'][1], 'latest']))

# Bind the fault-causing target too. Its two immutable IDs are compiler-generated;
# each must contain one of the two known constructor values consistently, and
# getters establish which value belongs to account/operator. All other bytes
# must exactly match the source-checked local compiler artifact.
artifact = json.loads((root / 'out/LifecycleTarget.sol/LifecycleTarget.json').read_text())
metadata = artifact['metadata']
check('fault target source and compiler', set(metadata['sources']) == {'test/utils/LifecycleTarget.sol'}
      and raw(metadata['sources']['test/utils/LifecycleTarget.sol']['keccak256']) == keccak((root / 'test/utils/LifecycleTarget.sol').read_bytes())
      and metadata['compiler']['version'].startswith('0.8.28+')
      and metadata['settings']['evmVersion'] == 'cancun'
      and metadata['settings']['optimizer'] == {'enabled': True, 'runs': 10000})
operator = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266'
check('fault target constructor authority', read(manifest['faultTarget'], 'account()', 'latest') == address(manifest['account'])
      and read(manifest['faultTarget'], 'operator()', 'latest') == address(operator))
deployed = raw(rpc.call('eth_getCode', [manifest['faultTarget'], 'latest']))
expected_runtime = bytearray(raw(artifact['deployedBytecode']['object']))
immutable_values = []
for locations in artifact['deployedBytecode']['immutableReferences'].values():
    values = {deployed[location['start']:location['start'] + location['length']] for location in locations}
    if len(values) != 1 or any(location['length'] != 32 for location in locations):
        raise ValueError('Fault target has inconsistent immutable references')
    value = values.pop()
    immutable_values.append(value)
    for location in locations:
        expected_runtime[location['start']:location['start'] + 32] = value
check('fault target exact source-bound runtime and immutables', len(immutable_values) == 2
      and set(immutable_values) == {address(manifest['account']), address(operator)} and bytes(expected_runtime) == deployed)

for entry, model in zip(observations, expectations):
    name, a = entry['name'], entry['authorization']
    status, nonce, epoch, number, key, verifier, target, calldata = model
    check(name + ': independently specified instruction', a['chainId'] == 31337 and a['account'].lower() == manifest['account'].lower()
          and int(a['value']) == 0 and a['target'].lower() == target.lower() and raw(a['data']) == calldata)
    digest = digest_of(a)
    check(name + ': scoped signature', verify_lms(raw(a['publicKey']), digest, raw(entry['signature'])))
    tx = rpc.call('eth_getTransactionByHash', [entry['transactionHash']])
    receipt = rpc.call('eth_getTransactionReceipt', [entry['transactionHash']])
    tag = hex(int(entry['blockNumber']))
    block = rpc.call('eth_getBlockByNumber', [tag, False])
    check(name + ': raw transaction hash', hx(keccak(raw(entry['serializedTransaction']))) == entry['transactionHash'])
    check(name + ': exact account execution calldata', tx['to'].lower() == manifest['account'].lower()
          and raw(tx['input']) == execute_calldata({**a, 'signature': entry['signature']}) and int(tx['value'], 16) == 0)
    check(name + ': canonical receipt', receipt['transactionHash'] == tx['hash'] == entry['transactionHash']
          and receipt['blockHash'] == tx['blockHash'] == entry['blockHash'] == block['hash']
          and int(receipt['blockNumber'], 16) == int(entry['blockNumber'])
          and receipt['transactionIndex'] == tx['transactionIndex']
          and block['transactions'][int(tx['transactionIndex'], 16)] == tx['hash'])
    check(name + ': expected receipt status and bounded gas', entry['expected'] == status
          and receipt['status'] == ('0x1' if status == 'success' else '0x0')
          and int(receipt['gasUsed'], 16) == int(entry['gasUsed']) < int(tx['gas'], 16))
    check(name + ': historical account and protected state',
          read(manifest['account'], 'nonce()', tag) == word(nonce)
          and read(manifest['account'], 'signerEpoch()', tag) == word(epoch)
          and read(manifest['account'], 'verifier()', tag) == address(verifier)
          and public_key(tag) == raw(key)
          and read(manifest['counter'], 'number()', tag) == word(number))
    if status == 'success':
        previous = hex(int(entry['blockNumber']) - 1)
        check(name + ': permitted account state before block',
              read(manifest['account'], 'nonce()', previous) == word(a['nonce'])
              and read(manifest['account'], 'signerEpoch()', previous) == word(a['signerEpoch'])
              and read(manifest['account'], 'verifier()', previous) == address(a['verifier'])
              and public_key(previous) == raw(a['publicKey'])
              and int(block['timestamp'], 16) <= int(a['deadline']))

failure, retry, rotation, pending, retired = [observations[i] for i in (2, 3, 4, 5, 8)]
check('failed downstream write rolled back, later explicit retry wrote 44',
      read(manifest['faultTarget'], 'number()', hex(int(failure['blockNumber']))) == word(0)
      and read(manifest['faultTarget'], 'number()', hex(int(retry['blockNumber']))) == word(44)
      and read(manifest['faultTarget'], 'failing()', hex(int(failure['blockNumber']))) == word(1)
      and read(manifest['faultTarget'], 'failing()', hex(int(retry['blockNumber']))) == word(0))
failure_call = {**failure['authorization'], 'signature': failure['signature']}
try:
    observed = rpc.call('eth_call', [{'from': operator, 'to': manifest['account'], 'gas': '0xf4240',
                                    'data': hx(execute_calldata(failure_call))}, hex(int(failure['blockNumber']) - 1)])
    check('signature accepted then exact injected downstream failure', False, observed)
except RpcError as error:
    reason = selector('Error(string)') + word(32) + dynamic(b'injected downstream failure')
    expected_error = selector('ExecutionFailed(bytes)') + word(32) + dynamic(reason)
    check('signature accepted then exact injected downstream failure', revert_data(error) == hx(expected_error))
check('reviewed new envelope reuses identical authorization and signature',
      failure['authorization'] == retry['authorization'] and failure['signature'] == retry['signature']
      and failure['transactionHash'] != retry['transactionHash'])
r_receipt = rpc.call('eth_getTransactionReceipt', [rotation['transactionHash']])
p_receipt = rpc.call('eth_getTransactionReceipt', [pending['transactionHash']])
check('rotation executed before old pending operation in same block',
      r_receipt['blockHash'] == p_receipt['blockHash']
      and int(r_receipt['transactionIndex'], 16) < int(p_receipt['transactionIndex'], 16))
current_context = {**retired['authorization'], 'signerEpoch': 3}
check('retired signature has matching nonce/key but fails under current epoch',
      int(retired['authorization']['nonce']) == 6 and int(retired['authorization']['signerEpoch']) == 1
      and retired['authorization']['publicKey'] == key_a
      and retired['authorization']['verifier'].lower() == verifier_a.lower()
      and not verify_lms(raw(current_context['publicKey']), digest_of(current_context), raw(retired['signature'])))

report = {'environment': 'disposable-local-anvil', 'checks': checks,
          'mismatches': sum(not item['passed'] for item in checks),
          'limitations': ['Transport interruption and signer leaf observations are producer-side controlled tests',
                          'Examiner independently checks public signatures, historical state and receipts, using cast only for Keccak',
                          'RPC/compiler/local chain are trusted; no finality, live outage or professional audit claim']}
args.out.write_text(json.dumps(report, indent=2) + '\n')
print(f"Local lifecycle examiner: {len(checks)} checks; {report['mismatches']} mismatches")
raise SystemExit(bool(report['mismatches']))
