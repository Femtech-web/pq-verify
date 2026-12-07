#!/usr/bin/env python3
"""Disposable local fault-injection run. Never loads .env or live signer state."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

root = Path(__file__).resolve().parents[2]
env = dict(os.environ, LOCAL_RPC_URL='http://127.0.0.1:8551')
chain = subprocess.Popen(
    ['anvil', '--host', '127.0.0.1', '--port', '8551', '--chain-id', '31337',
     '--hardfork', 'cancun', '--order', 'fees', '--silent'],
    cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if chain.poll() is not None:
            raise RuntimeError('Disposable chain exited; check port 8551')
        try:
            request = urllib.request.Request(env['LOCAL_RPC_URL'], data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}', headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(request, timeout=1) as response:
                if json.load(response)['result'] != '0x7a69':
                    raise RuntimeError('Wrong disposable chain')
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError('Disposable chain unavailable')
    subprocess.run(['node', '--import', 'tsx', 'scripts/lifecycle/lifecycle.ts'], cwd=root, env=env, check=True)
    subprocess.run([sys.executable, 'examiner/lifecycle.py', '--rpc', env['LOCAL_RPC_URL']], cwd=root, check=True)
    subprocess.run([sys.executable, 'examiner/lifecycle_controls.py', '--rpc', env['LOCAL_RPC_URL']], cwd=root, check=True)
finally:
    chain.terminate()
    chain.wait(timeout=10)
