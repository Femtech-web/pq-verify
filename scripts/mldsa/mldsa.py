#!/usr/bin/env python3
"""Disposable ML-DSA local account proof; does not read .env or live signer state."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

root = Path(__file__).resolve().parents[2]
env = dict(os.environ, LOCAL_RPC_URL='http://127.0.0.1:8555')
chain = subprocess.Popen(['anvil', '--host', '127.0.0.1', '--port', '8555', '--chain-id', '31337', '--hardfork', 'cancun', '--silent'],
                         cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if chain.poll() is not None:
            raise RuntimeError('Disposable ML-DSA chain exited; check port 8555')
        try:
            req = urllib.request.Request(env['LOCAL_RPC_URL'], data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}', headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=1) as response:
                if json.load(response)['result'] != '0x7a69':
                    raise RuntimeError('Wrong local chain')
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError('ML-DSA chain unavailable')
    subprocess.run(['node', '--import', 'tsx', 'scripts/mldsa/mldsa-demo.ts'], cwd=root, env=env, check=True)
    subprocess.run([str(root / '.cache/mldsa-venv/bin/python'), 'examiner/mldsa.py', '--rpc', env['LOCAL_RPC_URL']], cwd=root, check=True)
finally:
    chain.terminate()
    chain.wait(timeout=10)
