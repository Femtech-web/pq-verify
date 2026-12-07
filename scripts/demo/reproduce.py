#!/usr/bin/env python3
"""Run a disposable local chain, demo and independent examiner; never uses Sepolia keys."""
import os
from pathlib import Path
import subprocess
import time
import urllib.request

root = Path(__file__).resolve().parents[2]
env = dict(os.environ, LOCAL_RPC_URL='http://127.0.0.1:8548')
chain = subprocess.Popen(['anvil', '--host', '127.0.0.1', '--port', '8548', '--chain-id', '31337', '--hardfork', 'cancun', '--silent'], cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if chain.poll() is not None:
            raise RuntimeError('Disposable Anvil process exited; check port 8548')
        try:
            request = urllib.request.Request(env['LOCAL_RPC_URL'], data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}', headers={'Content-Type': 'application/json'})
            urllib.request.urlopen(request, timeout=1).read()
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError('Local chain did not become ready')
    subprocess.run(['npm', 'run', 'demo:local'], cwd=root, env=env, check=True)
    def examine(name, runtime=False):
        command = ['python3', 'examiner/live.py', 'evidence/' + name + '.json', '--rpc-env', 'LOCAL_RPC_URL', '--out', 'evidence/' + name + '-examined.json']
        if runtime:
            command.append('--check-runtime')
        outcome = subprocess.run(command, cwd=root, env=env, check=True, capture_output=True, text=True)
        import json
        report = json.loads(outcome.stdout)
        print(name + ': ' + str(len(report['checks'])) + ' examiner checks, ' + str(report['mismatches']) + ' mismatches')
    examine('local', runtime=True)
    subprocess.run(['node', '--import', 'tsx', 'scripts/demo/rotation.ts'], cwd=root, env=env, check=True)
    examine('local-rotation')
    examine('local-after-rotation', runtime=True)
finally:
    chain.terminate()
    chain.wait(timeout=10)
