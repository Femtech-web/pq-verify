#!/usr/bin/env python3
"""Local development-only ML-DSA-44 provision/public/sign interface. No seed output."""
import argparse
import json
import os
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'algorithms/mldsa44'))
from registration import D, checked_public_blob, validate_registration
from pqcrypto.sign.ml_dsa_44 import verify as independent_verify

parser = argparse.ArgumentParser()
parser.add_argument('command', choices=['provision', 'public', 'sign'])
parser.add_argument('--dir', required=True, type=Path)
parser.add_argument('--digest')
args = parser.parse_args()
keyfile = args.dir / 'key.json'
if args.command == 'provision':
    if not args.dir.parent.is_dir():
        raise ValueError('Provision an existing durable private parent directory first')
    args.dir.mkdir(mode=0o700, exist_ok=False)
    parent_fd = os.open(args.dir.parent, os.O_RDONLY)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    seed = os.urandom(32)
    pk, _ = D.key_derive(seed)
    with open(keyfile, 'x', opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
        json.dump({'version': 1, 'scheme': 'ML-DSA-44', 'seed': seed.hex(), 'publicKey': pk.hex()}, file)
        file.flush()
        os.fsync(file.fileno())
    fd = os.open(args.dir, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
if keyfile.stat().st_mode & 0o077:
    raise ValueError('Development key file must have private permissions')
stored = json.loads(keyfile.read_text())
if stored.get('version') != 1 or stored.get('scheme') != 'ML-DSA-44':
    raise ValueError('Unsupported development key record')
seed = bytes.fromhex(stored['seed'])
pk, sk = D.key_derive(seed)
if pk.hex() != stored['publicKey']:
    raise ValueError('Stored public key and private seed disagree')
blob = checked_public_blob(pk)
validation = validate_registration(seed, pk, blob)
if args.command == 'sign':
    if not args.digest or not re.fullmatch(r'0x[0-9a-fA-F]{64}', args.digest):
        raise ValueError('Expected exact 32-byte authorization digest')
    message = bytes.fromhex(args.digest[2:])
    signature = D.sign(sk, message, deterministic=True)
    if not D.verify(pk, message, signature) or not independent_verify(pk, message, signature):
        raise ValueError('Signature self-check failed')
    print(json.dumps({'signature': '0x' + signature.hex()}))
else:
    print(json.dumps({'publicKey': '0x' + pk.hex(), 'preparedBlob': '0x' + blob.hex(),
                      'validation': validation, 'developmentOnly': True}))
