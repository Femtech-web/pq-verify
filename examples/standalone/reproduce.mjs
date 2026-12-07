import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createWriteStream, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
process.chdir(root);
const { version } = JSON.parse(readFileSync(resolve(root, '../../package.json'), 'utf8'));
const archive = resolve(root, `../../.cache/releases/pq-verify-${version}.tgz`);
if (!existsSync(archive)) throw new Error('Run `make pack` in the repository root first');
const log = createWriteStream('reproduce.log');
const env = {
  ...process.env,
  GOCACHE: resolve('.gocache'),
  GOMODCACHE: resolve('.gomodcache'),
  npm_config_cache: resolve('.npm-cache'),
};
for (const folder of ['.bin', '.gocache', '.gomodcache', '.npm-cache', '.secrets'])
  mkdirSync(folder, { recursive: true });
console.log(`pq-verify archive sha256 ${createHash('sha256').update(readFileSync(archive)).digest('hex')}`);

async function run(command, args, options = {}) {
  const display = `$ ${command} ${args.map(a => JSON.stringify(a)).join(' ')}\n`;
  process.stdout.write(display);
  log.write(display);
  const child = spawn(command, args, { cwd: root, env, ...options, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', data => {
    process.stdout.write(data);
    log.write(data);
  });
  child.stderr.on('data', data => {
    process.stderr.write(data);
    log.write(data);
  });
  await new Promise((resolve_, reject) => {
    child.on('error', reject);
    child.on('exit', (code, signal) =>
      code === 0 ? resolve_() : reject(new Error(`${command} failed: code=${code}, signal=${signal}`)),
    );
  });
}
await run('npm', ['ci', '--no-audit', '--no-fund']);
// The tarball is installed without saving: lockfiles never pin a locally built archive.
await run('npm', ['install', '--no-save', '--no-audit', '--no-fund', archive]);
await run('npm', ['run', 'typecheck']);
await run('forge', ['build', '--force']);
await run('go', ['build', '-o', resolve('.bin/pq-lms'), './cmd/pq-lms'], {
  cwd: resolve('node_modules/pq-verify/signer'),
});
const keyRoot = resolve('.secrets', randomBytes(8).toString('hex'));
await run(resolve('.bin/pq-lms'), ['keygen', '--dir', `${keyRoot}/trusted`]);
await run(resolve('.bin/pq-lms'), ['keygen', '--dir', `${keyRoot}/untrusted`]);

// Ask the OS for a free local port. No existing RPC endpoint is reused.
const port = await new Promise((resolve_, reject) => {
  const socket = createServer();
  socket.on('error', reject);
  socket.listen(0, '127.0.0.1', () => {
    const address = socket.address();
    socket.close(() => resolve_(address.port));
  });
});
const rpc = `http://127.0.0.1:${port}`;
const anvil = spawn(
  'anvil',
  ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337', '--hardfork', 'cancun', '--silent'],
  { cwd: root, env, stdio: ['ignore', 'ignore', 'pipe'] },
);
let anvilError;
anvil.on('error', error => {
  anvilError = error;
});
anvil.stderr.on('data', data => log.write(data));
try {
  let ready = false;
  for (let i = 0; i < 100; i++) {
    if (anvilError) throw anvilError;
    if (anvil.exitCode !== null) throw new Error(`Anvil exited ${anvil.exitCode}`);
    try {
      const response = await fetch(rpc, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if ((await response.json()).result === '0x7a69') {
        ready = true;
        break;
      }
    } catch {}
    await new Promise(resolve_ => setTimeout(resolve_, 100));
  }
  if (!ready) throw new Error('Disposable Anvil did not become ready');
  await run('npm', ['test'], { env: { ...env, RPC_URL: rpc, KEY_ROOT: keyRoot } });
} finally {
  anvil.kill('SIGTERM');
  await new Promise(resolve_ => (anvil.exitCode !== null ? resolve_() : anvil.once('exit', resolve_)));
  log.end();
}
