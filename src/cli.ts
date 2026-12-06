import { readFileSync } from 'node:fs';
import { authorizationDigest, inspectLmsKey, supportedParameters, type Authorization } from './index.js';

const [command, input] = process.argv.slice(2);
if (command === 'parameters') console.log(JSON.stringify(supportedParameters, null, 2));
else if (command === 'inspect' && input) console.log(JSON.stringify(inspectLmsKey(input as `0x${string}`), null, 2));
else if (command === 'digest' && input) {
  const json = JSON.parse(readFileSync(input, 'utf8')) as Record<string, unknown>;
  const a = { ...json, chainId: Number(json.chainId), value: BigInt(String(json.value)), nonce: BigInt(String(json.nonce)),
    deadline: BigInt(String(json.deadline)), signerEpoch: BigInt(String(json.signerEpoch)) } as unknown as Authorization;
  console.log(authorizationDigest(a));
} else { console.error('usage: node dist/cli.js parameters | inspect <publicKey> | digest <authorization.json>'); process.exitCode = 1; }
