#!/usr/bin/env node
// Installs a packed pq-verify tarball into fresh projects outside the repository
// and exercises only its public surface: no workspace links or source imports.
//   node scripts/release/check-package.mjs <tarball>                      before publishing
//   node scripts/release/check-package.mjs <tarball> --registry <version> after publishing:
//     the registry artifact must be byte-identical to <tarball>, then is installed by name.
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const archive = resolve(process.argv[2] ?? '');
const registryVersion = process.argv[3] === '--registry' ? process.argv[4] : undefined;
const viemVersions = (process.env.VIEM_VERSIONS ?? '2.25.0,2.58.10').split(',');
const results = [];
const check = (name, condition, detail) => {
  results.push({ name, passed: Boolean(condition), ...(detail ? { detail } : {}) });
  console.log(`${condition ? 'PASS' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`);
  if (!condition) process.exitCode = 1;
};
const run = (command, args, cwd, env = process.env) =>
  execFileSync(command, args, { cwd, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

// 1. Exact tarball contents.
const files = run('tar', ['-tzf', archive], tmpdir())
  .trim()
  .split('\n')
  .map(f => f.replace(/^package\//, ''));
const forbidden = [
  /^\.env/,
  /(^|\/)\.secrets\//,
  /node_modules\//,
  /^src\//,
  /^test\//,
  /^evidence\//,
  /^examples\//,
  /^algorithms\//,
  /^docs\//,
  /^scripts\//,
  /^contracts\/experimental\//,
  /_test\.go$/,
  /coverage-vectors|review-vectors/,
  /\.pyc?$/,
  /\.log$/,
  /(^|\/)key\.json$/,
];
check(
  'tarball excludes secrets, tests, evidence, research and experimental code',
  files.every(f => !forbidden.some(p => p.test(f))),
  files.filter(f => forbidden.some(p => p.test(f))).join(', ') || undefined,
);
for (const required of [
  'package.json',
  'README.md',
  'LICENSE',
  'NOTICE.md',
  'SECURITY.md',
  'CHANGELOG.md',
  'dist/index.js',
  'dist/index.d.ts',
  'dist/cli.js',
  'contracts/adapters/ERC7913LMSVerifier.sol',
  'contracts/adapters/ERC7913HSSVerifier.sol',
  'contracts/crypto/LMS.sol',
  'signer/cmd/pq-lms/main.go',
  'signer/go.sum',
]) {
  check(`tarball contains ${required}`, files.includes(required));
}
const sha256 = createHash('sha256').update(readFileSync(archive)).digest('hex');
console.log(`archive ${archive}\nsha256 ${sha256}\nfiles ${files.length}`);
const expectedVersion = JSON.parse(run('tar', ['-xzOf', archive, 'package/package.json'], tmpdir())).version;
let installSpec = archive;
if (registryVersion) {
  const integrity = run('npm', ['view', `pq-verify@${registryVersion}`, 'dist.integrity'], tmpdir()).trim();
  const local = `sha512-${createHash('sha512').update(readFileSync(archive)).digest('base64')}`;
  check(
    `registry pq-verify@${registryVersion} is byte-identical to the tested tarball`,
    integrity === local,
    integrity,
  );
  check('registry version matches the tarball version', registryVersion === expectedVersion);
  installSpec = `pq-verify@${registryVersion}`;
}

const consumerSource = `
import { authorizationDigest, prepareAuthorization, inspectLmsKey, supportedParameters, verifyOnchain,
  encodeSigner, accountAbi, verifierAbi, ERC7913_MAGIC, AuthorizationStateError, prepareSignerRotation,
  estimateCallGas, rotationCallGas,
  type Authorization, type ApprovedVerifier } from 'pq-verify';
import { signDigest } from 'pq-verify/signer';
import { persistSubmission, inspectSubmission, type SubmissionRecord } from 'pq-verify/submission';
import { createPublicClient, http, type Hex, type PublicClient } from 'viem';
import { sepolia } from 'viem/chains';

const client: PublicClient = createPublicClient({ chain: sepolia, transport: http('http://127.0.0.1:9') });
const a: Authorization = {
  chainId: 11155111, account: '0x1111111111111111111111111111111111111111',
  verifier: '0x2222222222222222222222222222222222222222', publicKey: \`0x0000000600000003\${'12'.repeat(48)}\`,
  signerEpoch: 1n, target: '0x3333333333333333333333333333333333333333', value: 0n, data: '0x', callGas: 100000n, nonce: 0n, deadline: 1n,
};
const digest: Hex = authorizationDigest(a);
const prepared: Promise<Authorization> = prepareAuthorization(client, a.account, a);
const policy: readonly ApprovedVerifier[] = [];
const rotation: Promise<Authorization> = prepareSignerRotation(client, a.account, { verifier: a.verifier, publicKey: a.publicKey, deadline: 1n }, policy, d => d);
const sign: (b: string, d: string, h: Hex) => Hex = signDigest;
const keep: [unknown, unknown, unknown, unknown, unknown, unknown, unknown, unknown, unknown] =
  [prepared, rotation, sign, persistSubmission, inspectSubmission, accountAbi, verifierAbi, encodeSigner, verifyOnchain];
const height: number = inspectLmsKey(a.publicKey).height;
const estimate: Promise<bigint> = estimateCallGas(client, a.account, a);
const rotationGas: bigint = rotationCallGas(a.publicKey, a.publicKey);
const record: SubmissionRecord | undefined = undefined;
export { digest, keep, height, record, estimate, rotationGas, ERC7913_MAGIC, AuthorizationStateError, supportedParameters };
`;

const solidity = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import {ERC7913LMSVerifier} from "pq-verify/contracts/adapters/ERC7913LMSVerifier.sol";
import {ERC7913HSSVerifier} from "pq-verify/contracts/adapters/ERC7913HSSVerifier.sol";
import {IERC7913SignatureVerifier} from "pq-verify/contracts/interfaces/IERC7913SignatureVerifier.sol";
import {PQAccount} from "pq-verify/contracts/accounts/PQAccount.sol";

contract Gate {
    IERC7913SignatureVerifier public immutable verifier;
    bytes public key;
    constructor(IERC7913SignatureVerifier verifier_, bytes memory key_) { verifier = verifier_; key = key_; }
    function accepts(bytes32 digest, bytes calldata signature) external view returns (bool) {
        return verifier.verify(key, digest, signature) == IERC7913SignatureVerifier.verify.selector;
    }
}
`;

async function freePort() {
  return new Promise((done, fail) => {
    const server = createServer();
    server.on('error', fail);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => done(port));
    });
  });
}

for (const [index, viem] of viemVersions.entries()) {
  const project = mkdtempSync(join(tmpdir(), `pq-verify-consumer-${viem}-`));
  console.log(`\nconsumer project ${project} (viem ${viem})`);
  writeFileSync(
    join(project, 'package.json'),
    JSON.stringify({ name: 'outside-consumer', private: true, type: 'module' }, null, 2),
  );
  run(
    'npm',
    ['install', '--no-audit', '--no-fund', installSpec, `viem@${viem}`, 'typescript@5.9.3', '@types/node@22.20.7'],
    project,
  );
  const installed = JSON.parse(readFileSync(join(project, 'node_modules/pq-verify/package.json'), 'utf8'));
  check(
    `[viem ${viem}] installed ${installSpec === archive ? 'tarball' : installSpec} version ${installed.version}`,
    installed.version === expectedVersion,
  );
  check(
    `[viem ${viem}] single viem copy (peer dependency)`,
    !run('npm', ['ls', 'viem', '--all', '--parseable'], project).includes('node_modules/pq-verify/node_modules/viem'),
  );

  const esm = run(
    'node',
    [
      '--input-type=module',
      '-e',
      `
    const root = await import('pq-verify');
    const subpaths = await Promise.all(['pq-verify/authorization', 'pq-verify/migration', 'pq-verify/signer', 'pq-verify/submission'].map(s => import(s)));
    console.log(JSON.stringify({ root: Object.keys(root).sort(), signer: Object.keys(subpaths[2]), submission: Object.keys(subpaths[3]).length }));
  `,
    ],
    project,
  );
  const exported = JSON.parse(esm);
  check(
    `[viem ${viem}] ESM root and subpath imports resolve`,
    exported.root.includes('authorizationDigest') && exported.signer.includes('signDigest'),
  );
  check(`[viem ${viem}] root entry does not expose the Node signer`, !exported.root.includes('signDigest'));
  check(
    `[viem ${viem}] internal files are not importable`,
    (() => {
      try {
        run('node', ['--input-type=module', '-e', "await import('pq-verify/dist/signing.js')"], project);
        return false;
      } catch {
        return true;
      }
    })(),
  );

  const graph = run(
    'node',
    [
      '--input-type=module',
      '-e',
      `
    import { readFileSync } from 'node:fs';
    import { dirname, resolve } from 'node:path';
    const seen = new Set(); const builtins = [];
    const visit = file => { if (seen.has(file)) return; seen.add(file);
      const text = readFileSync(file, 'utf8');
      for (const [, spec] of text.matchAll(/from ['"]([^'"]+)['"]/g)) {
        if (spec.startsWith('node:')) builtins.push(spec);
        else if (spec.startsWith('.')) visit(resolve(dirname(file), spec)); } };
    visit(resolve('node_modules/pq-verify/dist/index.js'));
    console.log(JSON.stringify(builtins));
  `,
    ],
    project,
  );
  check(`[viem ${viem}] root entry import graph has no Node built-ins`, graph.trim() === '[]', graph.trim());

  writeFileSync(join(project, 'consumer.ts'), consumerSource);
  writeFileSync(
    join(project, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        noEmit: true,
        skipLibCheck: false,
        types: ['node'],
      },
      include: ['consumer.ts'],
    }),
  );
  let typecheck = '';
  try {
    run('npx', ['tsc', '-p', '.'], project);
  } catch (error) {
    typecheck = String(error.stdout).slice(0, 800);
  }
  check(
    `[viem ${viem}] strict TypeScript resolves public types (NodeNext, skipLibCheck=false)`,
    !typecheck,
    typecheck || undefined,
  );
  writeFileSync(
    join(project, 'tsconfig.bundler.json'),
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'ESNext',
        moduleResolution: 'Bundler',
        strict: true,
        noEmit: true,
        skipLibCheck: false,
        types: ['node'],
      },
      include: ['consumer.ts'],
    }),
  );
  typecheck = '';
  try {
    run('npx', ['tsc', '-p', 'tsconfig.bundler.json'], project);
  } catch (error) {
    typecheck = String(error.stdout).slice(0, 800);
  }
  check(`[viem ${viem}] TypeScript resolves public types (Bundler resolution)`, !typecheck, typecheck || undefined);

  const bin = run('npx', ['--no-install', 'pq-verify', 'inspect', `0x0000000600000003${'12'.repeat(48)}`], project);
  check(`[viem ${viem}] pq-verify bin runs`, JSON.parse(bin).capacity === 1024);

  if (index > 0) continue;
  // Contracts, Go signer and an end-to-end signature on a disposable chain (once).
  mkdirSync(join(project, 'contracts'));
  writeFileSync(join(project, 'contracts/Gate.sol'), solidity);
  writeFileSync(
    join(project, 'foundry.toml'),
    '[profile.default]\nsrc = "contracts"\nsolc_version = "0.8.28"\nevm_version = "cancun"\n' +
      'optimizer = true\noptimizer_runs = 10000\nlibs = ["node_modules"]\nremappings = ["pq-verify/=node_modules/pq-verify/"]\n',
  );
  run('forge', ['build', '--silent'], project);
  check('Solidity sources compile from node_modules with a pq-verify/ remapping', true);

  const goEnv = { ...process.env, GOFLAGS: '-mod=mod' };
  run(
    'go',
    ['build', '-o', join(project, 'pq-lms'), './cmd/pq-lms'],
    join(project, 'node_modules/pq-verify/signer'),
    goEnv,
  );
  check('shipped Go signer source builds', true);
  const keys = join(project, '.secrets/lms');
  const key = JSON.parse(run(join(project, 'pq-lms'), ['keygen', '--dir', keys], project));

  const port = await freePort();
  const anvil = spawn('anvil', ['--port', String(port), '--hardfork', 'cancun', '--silent'], { stdio: 'ignore' });
  try {
    for (let i = 0; i < 100; i++) {
      try {
        run('cast', ['chain-id', '--rpc-url', `http://127.0.0.1:${port}`], project);
        break;
      } catch {
        await new Promise(r => setTimeout(r, 100));
      }
    }
    writeFileSync(
      join(project, 'e2e.mjs'),
      `
      import { readFileSync } from 'node:fs';
      import { createPublicClient, createWalletClient, http } from 'viem';
      import { foundry } from 'viem/chains';
      import { mnemonicToAccount } from 'viem/accounts';
      import { verifyOnchain, verifierAbi } from 'pq-verify';
      import { signDigest } from 'pq-verify/signer';
      const transport = http('http://127.0.0.1:${port}');
      const publicClient = createPublicClient({ chain: foundry, transport });
      const wallet = createWalletClient({ chain: foundry, transport,
        account: mnemonicToAccount('test test test test test test test test test test test junk') });
      const artifact = JSON.parse(readFileSync('out/ERC7913LMSVerifier.sol/ERC7913LMSVerifier.json', 'utf8'));
      const hash = await wallet.deployContract({ abi: verifierAbi, bytecode: artifact.bytecode.object });
      const { contractAddress } = await publicClient.waitForTransactionReceipt({ hash });
      const digest = '0x' + 'ab'.repeat(32);
      const signature = signDigest('./pq-lms', '${keys}', digest);
      const valid = await verifyOnchain(publicClient, contractAddress, '${key.publicKey}', digest, signature);
      const wrongDigest = await verifyOnchain(publicClient, contractAddress, '${key.publicKey}', '0x' + 'ac'.repeat(32), signature);
      const tampered = signature.slice(0, -2) + (signature.endsWith('00') ? '01' : '00');
      const wrongSignature = await verifyOnchain(publicClient, contractAddress, '${key.publicKey}', digest, tampered);
      console.log(JSON.stringify({ valid, wrongDigest, wrongSignature, bytes: (signature.length - 2) / 2 }));
    `,
    );
    const e2e = JSON.parse(run('node', ['e2e.mjs'], project));
    check('fresh key signs via pq-verify/signer and the deployed verifier accepts it', e2e.valid && e2e.bytes === 2508);
    check('verifier rejects a different digest and a tampered signature', !e2e.wrongDigest && !e2e.wrongSignature);
  } finally {
    anvil.kill('SIGTERM');
  }
}

writeFileSync(
  resolve(`.cache/releases/package-check${registryVersion ? '-registry' : ''}.json`),
  JSON.stringify(
    {
      source: registryVersion ? `npm registry pq-verify@${registryVersion}` : 'local tarball',
      archive: archive.split('/').pop(),
      sha256,
      files: files.length,
      node: process.version,
      viemVersions,
      checks: results,
      failures: results.filter(r => !r.passed).length,
    },
    null,
    2,
  ) + '\n',
);
console.log(`\n${results.filter(r => r.passed).length}/${results.length} package checks passed`);
