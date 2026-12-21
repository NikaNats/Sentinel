// Calls several replicas of the API at once: first load, then the same proof sent to every replica.
// The client, the issuer, Redis and all replicas share one machine, so treat the rate as a lower bound.
import assert from 'node:assert/strict';
import { createHash, randomUUID, webcrypto } from 'node:crypto';
import { Agent, request } from 'node:https';
import * as oidc from 'openid-client';
import { config, login } from './login.mjs';

const urls = process.env.API_URLS.split(' ');
const users = Number(process.env.USERS ?? 16);
const seconds = Number(process.env.MEASURE_SECONDS ?? 5);
const warmUp = Number(process.env.WARM_UP_SECONDS ?? 5);
const rounds = Number(process.env.ROUNDS ?? 50);
const agent = new Agent({ keepAlive: true });
// The replicas serve one public URL, as behind a load balancer that passes the Host header on.
const host = 'api.example';
const htu = `https://${host}/private`;
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

function call(url, token, proof) {
  return new Promise((resolve, reject) => {
    request(url, { agent, servername: 'localhost', headers: { host, authorization: `DPoP ${token}`, dpop: proof } }, (response) => {
      response.resume().on('end', () => resolve({ status: response.statusCode, nonce: response.headers['dpop-nonce'] }));
    }).on('error', reject).end();
  });
}

async function createUser() {
  const keys = await oidc.randomDPoPKeyPair('ES256', { extractable: true });
  const token = await login(process.env.AUDIENCE, oidc.getDPoPHandle(config, keys));
  const { kty, crv, x, y } = await webcrypto.subtle.exportKey('jwk', keys.publicKey);
  const header = encode({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } });
  const ath = createHash('sha256').update(token).digest('base64url');
  const user = {
    async prove() {
      const input = `${header}.${encode({
        jti: randomUUID(), htm: 'GET', htu, ath, iat: Math.floor(Date.now() / 1000), nonce: user.nonce,
      })}`;
      const signature = await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, Buffer.from(input));
      return `${input}.${Buffer.from(signature).toString('base64url')}`;
    },
    async call(url) {
      const answer = await call(url, token, await user.prove());
      user.nonce = answer.nonce ?? user.nonce;
      return answer.status;
    },
    send: (url, proof) => call(url, token, proof),
  };
  return user;
}

const pool = [];
for (let i = 0; i < users; i++) pool.push(await createUser());

// Every user moves to the next replica after each request, so the nonce always comes from another one.
const statuses = {};
const latencies = [];
for (const user of pool) assert.equal(await user.call(urls[0]), 401, 'the first request has no nonce');
const started = performance.now() + warmUp * 1000;
await Promise.all(pool.map(async (user, index) => {
  for (let i = index; performance.now() - started < seconds * 1000; i++) {
    const before = performance.now();
    const status = await user.call(urls[i % urls.length]);
    statuses[status] = (statuses[status] ?? 0) + 1;
    if (before >= started) latencies.push(performance.now() - before);
  }
}));
const elapsed = (performance.now() - started) / 1000;
latencies.sort((a, b) => a - b);
const percentile = (p) => latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))].toFixed(1);
console.log(`${urls.length} replicas, ${users} users: ${Math.round(latencies.length / elapsed)} requests/s, `
  + `p50 ${percentile(0.5)} ms, p95 ${percentile(0.95)} ms, p99 ${percentile(0.99)} ms, statuses ${JSON.stringify(statuses)}`);
assert.deepEqual(Object.keys(statuses), ['200'], 'every request with a fresh proof is accepted');

// A stolen proof sent to every replica at the same moment: exactly one request may succeed.
for (let i = 0; i < rounds; i++) {
  const user = pool[i % pool.length];
  // The rejected copies of the previous round also changed the nonce. Recover as a client does: call, then retry.
  if (await user.call(urls[0]) !== 200) assert.equal(await user.call(urls[0]), 200);
  const proof = await user.prove();
  const answers = await Promise.all(Array.from({ length: 8 }, (_, n) => user.send(urls[n % urls.length], proof)));
  const winners = answers.filter((answer) => answer.status === 200);
  assert.equal(winners.length, 1, `one proof was accepted ${winners.length} times`);
  assert.ok(answers.every((answer) => answer.status === 200 || answer.status === 401));
}
console.log(`${rounds} proofs, each sent 8 times at once across the replicas, were accepted exactly once`);
agent.destroy();
