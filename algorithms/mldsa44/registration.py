"""Development registration validation. Secret KeyGen seed stays on the trusted host.

Two public-side derivations are compared: pinned Fireblocks mldsa_min and the
separately packaged Giacomo Pope FIPS 204 polynomial implementation. This is the
trusted-client registration model, not an onchain proof of correct expansion.
"""
from hashlib import shake_256
from importlib import metadata
from pathlib import Path
import sys

if metadata.version('dilithium-py') != '1.5.1':
    raise RuntimeError('Expected dilithium-py==1.5.1')
from dilithium_py.ml_dsa import ML_DSA_44 as D

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'prepare'))
from prepare import build as upstream_build

Q, PK_BYTES, BLOB_BYTES = 8380417, 1312, 20545


def independent_blob(pk):
    if len(pk) != PK_BYTES:
        raise ValueError('ML-DSA-44 public key must be exactly 1312 bytes')
    rho, t1 = D._unpack_pk(pk)
    matrix = D._expand_matrix_from_seed(rho)
    polys = [D.R([(c << 13) % Q for c in poly.coeffs]).to_ntt().coeffs for poly in t1._data[0]]
    polys += [poly.coeffs for row in matrix._data for poly in row]
    data = bytearray(b'\0' + shake_256(pk).digest(64))
    for poly in polys:
        for start in range(0, 256, 8):
            # Each mload word holds coeff 0 in its least significant lane.
            data.extend(b''.join(c.to_bytes(4, 'big') for c in reversed(poly[start:start + 8])))
    if len(data) != BLOB_BYTES:
        raise ValueError('Independent expansion has an unexpected size')
    return bytes(data)


def reject_degenerate_floor(pk):
    if len(pk) != PK_BYTES:
        raise ValueError('ML-DSA-44 public key must be exactly 1312 bytes')
    _, t1 = D._unpack_pk(pk)
    big = 0
    for poly in t1._data[0]:
        for coefficient in poly.coeffs:
            lift = (coefficient << 13) % Q
            if lift > Q // 2:
                lift -= Q
            big += abs(lift) > (Q - 1) // 88
    if big < 512:
        raise ValueError('Degenerate-key floor rejected the public key')


def checked_public_blob(pk):
    """Public math consistency only. Does NOT certify genuine key generation."""
    reject_degenerate_floor(pk)
    blob = upstream_build(pk)
    if blob != independent_blob(pk):
        raise ValueError('Independent prepared-key derivations disagree')
    # Every stored NTT coefficient must be canonical, not merely congruent mod q.
    for offset in range(65, BLOB_BYTES, 4):
        if int.from_bytes(blob[offset:offset + 4], 'big') >= Q:
            raise ValueError('Prepared-key coefficient is not canonical')
    return blob


def validate_registration(seed, pk, blob):
    """Required private seed binding + independent byte-for-byte expansion.

    A bare imported public key or proof of possession cannot replace this check.
    The seed must never be published, sent to RPC or embedded in constructor data.
    """
    if len(seed) != 32:
        raise ValueError('Registration requires the retained 32-byte KeyGen seed')
    if len(pk) != PK_BYTES:
        raise ValueError('ML-DSA-44 public key must be exactly 1312 bytes')
    derived, _ = D.key_derive(seed)
    if derived != pk:
        raise ValueError('Public key does not match private KeyGen-seed derivation')
    if len(blob) != BLOB_BYTES or blob != checked_public_blob(pk):
        raise ValueError('Prepared blob differs from the independently validated public key')
    return {'keyGenerationSeedBoundLocally': True, 'independentPreparedBytesMatch': True,
            'canonicalCoefficients': True, 'degenerateFloorPassed': True}
