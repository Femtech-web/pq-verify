#!/usr/bin/env python3
"""Independent RFC8554 coverage/provenance checks. Python stdlib only; never signs."""
import argparse
import hashlib
import json
from pathlib import Path
from rfc8554 import LMOTS, verify_hss, verify_lms, signature_length

ROOT = Path(__file__).resolve().parents[1]
VERSION = b'pq-verify-rfc8554-coverage-v1'
PINNED_FIXTURE = 'fd77ae52d35bc6b4eb32feb19d39204b5973b2403c4803bf9d5b215f6eee2b0b'


def u32(value):
    return value.to_bytes(4, 'big')


def sha(value):
    return hashlib.sha256(value).digest()


def deterministic(label, count):
    output = b''
    counter = 0
    while len(output) < count:
        output += sha(VERSION + b'/' + label.encode() + u32(counter))
        counter += 1
    return output[:count]


def ots_public(identifier, seed, q, ots_type):
    """RFC8554 Appendix A seed expansion + Algorithm 1; not lms-go code."""
    width, chains, _ = LMOTS[ots_type]
    prefix = identifier + u32(q)
    ends = []
    for chain in range(chains):
        chain_prefix = prefix + chain.to_bytes(2, 'big')
        value = sha(chain_prefix + b'\xff' + seed)
        for step in range((1 << width) - 1):
            value = sha(chain_prefix + bytes([step]) + value)
        ends.append(value)
    return sha(prefix + b'\x80\x80' + b''.join(ends))


def full_public(lms_type, ots_type, label):
    """Compute every leaf using Appendix A; fold full Merkle tree with a stack."""
    identifier = deterministic(label + '/id', 16)
    seed = deterministic(label + '/seed', 32)
    height = (lms_type - 4) * 5
    stack = {}
    for q in range(1 << height):
        node = (1 << height) + q
        value = sha(identifier + u32(node) + b'\x82\x82' + ots_public(identifier, seed, q, ots_type))
        level = 0
        while node > 1 and node & 1:
            value = sha(identifier + u32(node >> 1) + b'\x83\x83' + stack.pop(level) + value)
            level += 1
            node >>= 1
        stack[level] = value
    return u32(lms_type) + u32(ots_type) + identifier + stack[height]


def sparse_public(lms_type, ots_type, q, label):
    identifier = deterministic(label + '/id', 16)
    seed = deterministic(label + '/seed', 32)
    node = (1 << ((lms_type - 4) * 5)) + q
    value = sha(identifier + u32(node) + b'\x82\x82' + ots_public(identifier, seed, q, ots_type))
    level = 0
    while node > 1:
        sibling = deterministic(f'{label}/path{level}', 32)
        children = value + sibling if node & 1 == 0 else sibling + value
        value = sha(identifier + u32(node >> 1) + b'\x83\x83' + children)
        level += 1
        node >>= 1
    return u32(lms_type) + u32(ots_type) + identifier + value


def changed(value, offset):
    result = bytearray(value)
    result[offset] ^= 1
    return bytes(result)


def examine(path):
    raw_file = path.read_bytes()
    observed_hash = hashlib.sha256(raw_file).hexdigest()
    if observed_hash != PINNED_FIXTURE:
        raise ValueError('Missing or substituted parameter coverage fixture')
    document = json.loads(raw_file)
    if document['schemaVersion'] != 1 or document['generator'].encode() != VERSION:
        raise ValueError('Unexpected coverage generator/schema')
    lms, hss = document['lms'], document['hss']
    if len(lms) != 68 or len(hss) != 8:
        raise ValueError('Expected 60 sparse LMS,8 full-tree LMS,8 HSS cases')
    checks = []

    def check(label, condition):
        checks.append({'check': label, 'passed': bool(condition)})

    def verify(label, family, key, message, signature, expected):
        verdict = (verify_hss if family == 'hss' else verify_lms)(key, message, signature)
        check(label, verdict == expected)

    sparse = [item for item in lms if item['origin'] == 'root-consistent-sparse-path']
    full = [item for item in lms if item['origin'] == 'full-tree-lms-go']
    wanted = {(lt, ot, q) for lt in range(5, 10) for ot in range(1, 5)
              for q in (0, 1 << (((lt - 4) * 5) - 1), (1 << ((lt - 4) * 5)) - 1)}
    check('exact sparse parameter/index matrix', {(v['lmsType'], v['otsType'], v['leaf']) for v in sparse} == wanted and len(sparse) == 60)
    check('exact full-tree parameter matrix', {(v['lmsType'], v['otsType']) for v in full} == {(lt, ot) for lt in (5, 6) for ot in range(1, 5)} and len(full) == 8)

    for v in lms:
        label, lt, ot, q = v['label'], v['lmsType'], v['otsType'], v['leaf']
        key, message, signature = [bytes.fromhex(v[name][2:]) for name in ('publicKey', 'message', 'signature')]
        check(label + ': header/length', key[:8] == u32(lt) + u32(ot) and int.from_bytes(signature[:4], 'big') == q
              and len(signature) == 44 + 32 * (LMOTS[ot][1] + (lt - 4) * 5) and len(message) == 32)
        check(label + ': public deterministic message/randomizer', message == deterministic(label + '/message', 32)
              and signature[8:40] == deterministic(label + '/randomizer', 32) and v['seedLabel'] == label)
        computed_key = full_public(lt, ot, label) if v['origin'] == 'full-tree-lms-go' else sparse_public(lt, ot, q, label)
        check(label + ': independently reconstructed ' + ('full-tree root' if v['origin'] == 'full-tree-lms-go' else 'sparse-path root'), key == computed_key)
        verify(label + ': valid', 'lms', key, message, signature, True)
        for suffix, k, m, s in (
            ('changed message', key, changed(message, 0), signature),
            ('wrong root', changed(key, -1), message, signature),
            ('late path mismatch', key, message, changed(signature, -1)),
            ('out of range leaf', key, message, u32(1 << ((lt - 4) * 5)) + signature[4:]),
            ('truncated path', key, message, signature[:-1]),
            ('trailing signature byte', key, message, signature + b'\0'),
            ('unsupported ots key', key[:4] + u32(0) + key[8:], message, signature),
        ):
            verify(label + ': ' + suffix, 'lms', k, m, s, False)

    # Recompute every key in the honest H5 hierarchy independently. The Go
    # generator only composes lms-go LMS certificates; this checker parses HSS
    # framing separately and requires each actual child to be the expected key.
    hierarchy_keys = [full_public(5, level % 4 + 1, f'hss-level{level}') for level in range(8)]
    check('exact HSS levels1 through8', [v['levels'] for v in hss] == list(range(1, 9)))
    for v in hss:
        label, levels = v['label'], v['levels']
        key, message, signature = [bytes.fromhex(v[name][2:]) for name in ('publicKey', 'message', 'signature')]
        check(label + ': full-tree hierarchy root', key == u32(levels) + hierarchy_keys[0] and v['origin'] == 'full-tree-mixed-H5-hierarchy')
        check(label + ': deterministic message', message == deterministic(label + '/message', 32))
        verify(label + ': valid', 'hss', key, message, signature, True)
        offset, child_offset = 4, None
        for parent in range(levels - 1):
            length = signature_length(signature[offset:])
            child_offset = offset + length
            check(label + f': independently rebuilt child {parent + 1}', signature[child_offset:child_offset + 56] == hierarchy_keys[parent + 1]
                  and signature[offset:offset + 4] == u32(0))
            offset = child_offset + 56
        check(label + ': final leaf1', signature[offset:offset + 4] == u32(1))
        for suffix, k, m, s in (
            ('changed message', key, changed(message, 0), signature),
            ('late path mismatch', key, message, changed(signature, -1)),
            ('truncated final path', key, message, signature[:-1]),
            ('trailing signature byte', key, message, signature + b'\0'),
            ('wrong declared certificate count', key, message, u32(levels) + signature[4:]),
            ('zero levels', u32(0) + key[4:], message, signature),
            ('nine levels', u32(9) + key[4:], message, signature),
            ('last level leaf out of range', key, message, signature[:offset] + u32(32) + signature[offset + 4:]),
        ):
            verify(label + ': ' + suffix, 'hss', k, m, s, False)
        if child_offset is not None:
            verify(label + ': altered last certified child key', 'hss', key, message, changed(signature, child_offset + 8), False)

    return {'schemaVersion': 1, 'scope': 'independent RFC8554 parameter and HSS coverage/provenance',
            'fixtureSha256': observed_hash,
            'implementationSha256': {str(p): hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in (Path('examiner/coverage.py'), Path('examiner/rfc8554.py'), Path('signer/cmd/coverage-vectors/main.go'))},
            'lms': {'acceptedParameterPairs': 20, 'coveredParameterPairs': 20, 'sparsePathVectors': 60,
                    'fullTreeVectors': 8, 'fullTreeHeights': [5, 10], 'sparseLeafPositions': ['first', 'middle', 'last']},
            'hss': {'coveredLevels': list(range(1, 9)), 'honestTreeHeight': 5, 'lmotsWidths': [1, 2, 4, 8], 'allLevelParameterCombinationsCovered': False},
            'checks': checks, 'mismatches': sum(not v['passed'] for v in checks),
            'limits': document['limits'] + ['Independent fixture verification/provenance is not an independent Solidity audit or signing/custody proof',
                                           'No honest full H15/H20/H25 key generation is claimed by the new sparse-path fixtures',
                                           'HSS composition is checked through independent Python and Solidity; the pinned lms-go package supplies LMS primitives, not a separate HSS implementation']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vectors', type=Path, default=ROOT / 'test/vectors/coverage.json')
    parser.add_argument('--out', type=Path, default=ROOT / 'evidence/parameter-coverage.json')
    args = parser.parse_args()
    report = examine(args.vectors)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'checks': len(report['checks']), 'mismatches': report['mismatches'], 'lms': report['lms'], 'hss': report['hss']}))
    raise SystemExit(bool(report['mismatches']))


if __name__ == '__main__':
    main()
