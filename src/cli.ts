#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { authorizationDigest, inspectLmsKey, supportedParameters, type Authorization } from './index.js';

const usage = `pq-verify — inspect LMS keys and recompute PQAccount authorization digests (experimental, unaudited)

Usage:
  pq-verify parameters                 RFC 8554 identifiers accepted by the Solidity verifier
  pq-verify inspect <publicKeyHex>     Decode a 56-byte LMS public key
  pq-verify digest <authorization.json> Recompute the EIP-712 digest an LMS key must sign

This tool never signs. Signing uses the separate pq-lms development signer.`;

function quantity(json: Record<string, unknown>, name: string): bigint {
  const value = json[name];
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value))
    throw new Error(`${name} must be a decimal string`);
  return BigInt(value);
}

function readAuthorization(path: string): Authorization {
  const json = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
  return {
    chainId: Number(quantity(json, 'chainId')),
    account: json.account as Authorization['account'],
    verifier: json.verifier as Authorization['verifier'],
    publicKey: json.publicKey as Authorization['publicKey'],
    signerEpoch: quantity(json, 'signerEpoch'),
    target: json.target as Authorization['target'],
    value: quantity(json, 'value'),
    data: json.data as Authorization['data'],
    callGas: quantity(json, 'callGas'),
    nonce: quantity(json, 'nonce'),
    deadline: quantity(json, 'deadline'),
  };
}

const [command, input] = process.argv.slice(2);
try {
  if (command === 'parameters') console.log(JSON.stringify(supportedParameters, null, 2));
  else if (command === 'inspect' && input) console.log(JSON.stringify(inspectLmsKey(input as `0x${string}`), null, 2));
  else if (command === 'digest' && input) console.log(authorizationDigest(readAuthorization(input)));
  else if (command === undefined || command === '--help' || command === '-h') console.log(usage);
  else {
    console.error(usage);
    process.exitCode = 2;
  }
} catch (error) {
  console.error(`error: ${(error as Error).message}`);
  process.exitCode = 1;
}
