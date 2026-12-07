#!/usr/bin/env python3
"""Fetch hash-pinned NIST ACVP inputs; extract public-only ML-DSA-44 cases."""
import hashlib
import json
from pathlib import Path
import ssl
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
COMMIT = 'c719d09ba78c58c8a2083f0967c23fafb2e088bc'
BASE = f'https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/gen-val/json-files/'
FILES = {
    'ML-DSA-sigVer-FIPS204': '4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a',
    'ML-DSA-sigGen-FIPS204': 'ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6',
    'ML-DSA-sigGen-FIPS204-tr1': 'b2dc5c6a0659c5550385be95a711fbf324e42707dfc9dd7e048c0c322ad5421e',
    'ML-DSA-keyGen-FIPS204': 'd4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c',
}
cache = ROOT / '.cache/nist-mldsa'
cache.mkdir(parents=True, exist_ok=True)
context = ssl.create_default_context(cafile='/etc/ssl/cert.pem')
documents, provenance = {}, []
for name, expected in FILES.items():
    path = cache / (name + '.json')
    url = BASE + name + '/internalProjection.json'
    if not path.exists():
        with urllib.request.urlopen(url, context=context, timeout=45) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('NIST source changed: ' + name)
        path.write_bytes(data)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Cached NIST source hash mismatch: ' + name)
    documents[name] = json.loads(data)
    provenance.append({'url': url, 'sha256': expected, 'bytes': len(data)})

vectors, keygen = [], []
for name, document in documents.items():
    for group in document['testGroups']:
        if group.get('parameterSet') != 'ML-DSA-44':
            continue
        if 'keyGen' in name:
            for case in group['tests']:
                # These seeds are published NIST test data, never live key material.
                keygen.append({'tcId': case['tcId'], 'tgId': group['tgId'], 'publicTestSeed': '0x' + case['seed'].lower(),
                               'publicKey': '0x' + case['pk'].lower()})
            continue
        if group.get('signatureInterface') != 'external':
            continue
        pure = group.get('preHash') == 'pure'
        selected = []
        for case in group['tests']:
            ctx = case.get('context', '')
            # Every official sigVer pure case, every official empty-context
            # sigGen pure positive, and bounded context/prehash negatives.
            include = (pure and ('sigVer' in name or not ctx))
            if pure and ctx and 'sigGen' in name and sum(bool(c.get('context')) for c in selected) < 1:
                include = True
            if not pure and len(selected) < 1:
                include = True
            if not include:
                continue
            selected.append(case)
            vectors.append({'source': name, 'tcId': case['tcId'], 'tgId': group['tgId'],
                            'publicKey': '0x' + case['pk'].lower(), 'message': '0x' + case['message'].lower(),
                            'signature': '0x' + case['signature'].lower(), 'context': '0x' + ctx.lower(),
                            'mode': 'pure' if pure else 'preHash', 'hashAlg': case.get('hashAlg'),
                            'officialVerdictInOwnDomain': case.get('testPassed', True),
                            'expectedAtEmptyContextPureInterface': bool(case.get('testPassed', True) and pure and not ctx)})
if len(keygen) != 25 or sum(v['expectedAtEmptyContextPureInterface'] for v in vectors) != 6:
    raise ValueError('Unexpected selected NIST census; review instead of silently changing fixtures')
destination = ROOT / 'algorithms/mldsa44/test/vectors/nist.json'
destination.parent.mkdir(parents=True, exist_ok=True)
destination.write_text(json.dumps({'provenance': provenance, 'keygen': keygen, 'cases': vectors}, indent=2) + '\n')
print(json.dumps({'keygen': len(keygen), 'signatureCases': len(vectors),
                  'officialMustAcceptAtEmptyContext': sum(v['expectedAtEmptyContextPureInterface'] for v in vectors)}))
