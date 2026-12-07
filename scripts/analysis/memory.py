#!/usr/bin/env python3
"""One-command disposable local memory profile and read-only examination."""
import json
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

root = Path(__file__).resolve().parents[2]
url = "http://127.0.0.1:8554"
chain = subprocess.Popen(["anvil", "--host", "127.0.0.1", "--port", "8554", "--chain-id", "31337",
                          "--hardfork", "cancun", "--steps-tracing", "--silent"], cwd=root,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        if chain.poll() is not None:
            raise RuntimeError("Disposable memory chain exited; check port 8554")
        try:
            request = urllib.request.Request(url, data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}', headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=1) as response:
                if json.load(response)["result"] != "0x7a69":
                    raise RuntimeError("Wrong local memory chain")
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("Local memory chain did not start")
    subprocess.run([sys.executable, "scripts/analysis/memory-profile.py", "--rpc", url], cwd=root, check=True)
    subprocess.run([sys.executable, "examiner/memory.py", "--rpc", url], cwd=root, check=True)
finally:
    chain.terminate()
    chain.wait(timeout=10)
