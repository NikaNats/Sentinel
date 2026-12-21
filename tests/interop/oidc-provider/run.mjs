// Runs the unmodified QuickStart sample against node-oidc-provider with a TLS Redis.
// Needs: the built sample, redis-server with TLS support, openssl. Everything listens on localhost and is temporary.
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const sample = process.argv[2] ??
  join(here, '../../../samples/Sentinel.Sample.QuickStart/bin/Release/net11.0/Sentinel.Sample.QuickStart.dll');
const work = mkdtempSync(join(tmpdir(), 'sentinel-interop-'));
const children = [];

async function freePort() {
  const server = createServer().listen(0, 'localhost');
  await once(server, 'listening');
  const { port } = server.address();
  server.close();
  await once(server, 'close');
  return port;
}

/** Starts a process and waits until it prints the expected line. */
async function start(name, command, args, ready, env = {}) {
  const child = spawn(command, args, { cwd: work, env: { ...process.env, ...env } });
  children.push(child);
  let output = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${name} did not start:\n${output}`)), 60_000);
    const read = (chunk) => {
      output += chunk;
      if (output.includes(ready)) { clearTimeout(timer); resolve(); }
    };
    child.stdout.on('data', read);
    child.stderr.on('data', read);
    child.on('error', reject);
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`${name} exited with ${code}:\n${output}`)); });
  });
  return () => output;
}

try {
  const cert = join(work, 'localhost.pem');
  const key = join(work, 'localhost.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
    '-keyout', key, '-out', cert], { stdio: 'ignore' });

  const [issuerPort, apiPort, redisPort] = [await freePort(), await freePort(), await freePort()];
  const redisPassword = randomBytes(24).toString('hex');
  const shared = {
    ISSUER: `https://localhost:${issuerPort}`,
    CLIENT_ID: 'interop-client',
    REDIRECT_URI: 'https://localhost/callback',
    API_URL: `https://localhost:${apiPort}/private`,
    AUDIENCE: 'https://api.example/orders',
    NO_PROXY: 'localhost',
    no_proxy: 'localhost',
  };

  await start('redis', 'redis-server', ['--port', '0', '--tls-port', String(redisPort), '--bind', '127.0.0.1',
    '--tls-cert-file', cert, '--tls-key-file', key, '--tls-ca-cert-file', cert, '--tls-auth-clients', 'no',
    '--requirepass', redisPassword, '--save', '', '--appendonly', 'no'], 'Ready to accept connections');
  await start('issuer', process.execPath, [join(here, 'issuer.mjs')], 'issuer ready',
    { ...shared, TLS_CERT: cert, TLS_KEY: key });
  const apiLog = await start('api', 'dotnet', [sample], 'Application started', {
    ...shared,
    SSL_CERT_FILE: cert,
    ASPNETCORE_URLS: `https://localhost:${apiPort}`,
    Kestrel__Certificates__Default__Path: cert,
    Kestrel__Certificates__Default__KeyPath: key,
    Sentinel__Authority: shared.ISSUER,
    Sentinel__Audience: shared.AUDIENCE,
    Sentinel__Redis__EndPoint: `localhost:${redisPort}`,
    Sentinel__Redis__UseSsl: 'true',
    Sentinel__Redis__Password: redisPassword,
    Sentinel__PrivacyPepper: randomBytes(32).toString('base64'),
  });

  const client = spawn(process.execPath, [join(here, 'client.mjs')], {
    env: { ...process.env, ...shared, NODE_EXTRA_CA_CERTS: cert },
    stdio: 'inherit',
  });
  const [code] = await once(client, 'exit');
  if (code !== 0) {
    console.error(`\nAPI log:\n${apiLog()}`);
    process.exitCode = 1;
  } else {
    console.log('\nSentinel accepted and rejected the tokens of node-oidc-provider as expected.');
  }
} finally {
  for (const child of children) {
    child.removeAllListeners('exit');
    child.kill();
  }
  rmSync(work, { recursive: true, force: true });
}
