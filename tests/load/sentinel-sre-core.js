// Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
//
// sentinel-sre-core.js - shared SRE Load / Soak / Capacity suite core.
//
// Entry points (thin wrappers over this module):
//   sentinel-sre-suite.js     - stock k6 (webcrypto signing)
//   sentinel-sre-suite-xk6.js - xk6 build with the Go-native DPoP signer
//                               (tests/load/xk6-dpop; see Dockerfile.xk6)
//
// Corrections vs the 2026 Enterprise guide:
//   1. REAL ES256 DPoP proofs. The guide's HMAC-SHA256 "proof" with a
//      hardcoded symmetric demo key can never pass: Sentinel only accepts
//      ES256/PS256/ML-DSA (DpopProofValidator.cs:17) and requires
//      cnf.jkt == proof-key thumbprint (jkt_mismatch, DpopProofValidator.cs:254).
//      Each VU signs with a real P-256 key from the pool minted by
//      tests/scripts/mint-dpop-pool.mjs. k6/experimental/webcrypto ECDSA
//      emits IEEE P1363 raw r||s (the exact JWS ES256 signature format).
//   2. Nonce challenge loop. Sentinel returns DPoP-Nonce on challenges and
//      rotates it on success (Redis nonce store); VUs capture the header and
//      re-sign until accepted (bounded retries).
//   3. Authorization: DPoP <token> (Sentinel's scheme); the "DPoP" header
//      carries the proof. RAR: optional RFC 9396 Authorization-Details.
//
// Modes (TEST_MODE): soak | spike | capacity
// ENV: K6_POOL_FILE, TARGET_URL, TEST_MODE, SOAK_RPS, SOAK_DURATION,
//      K6_BEARER (dev fallback), K6_NONCE=0 disable challenge loop,
//      USE_RAR=1 attach Authorization-Details.
// Stock k6 0.52 still needs the experimental module. xk6 1.x removed it.
const crypto = globalThis.crypto || require('k6/experimental/webcrypto').crypto;
import encoding from 'k6/encoding';
import http from 'k6/http';
import { SharedArray } from 'k6/data';
import { check } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const BASE_URL = __ENV.TARGET_URL || 'https://sentinel-api.sentinel-prod.svc.cluster.local';
const TEST_MODE = __ENV.TEST_MODE || 'soak';
const POOL_FILE = __ENV.K6_POOL_FILE || '/pool/dpop-pool.json';
// Distributed runs: each k6-operator replica runs the SAME script; the rates
// declared here are the AGGREGATE targets, so every replica divides by
// K6_PARALLELISM (the guide's "10 runners x 2,000 RPS = 20,000 RPS" premise
// requires this - otherwise 10 replicas would sum to 200,000 RPS).
const PARALLELISM = Math.max(1, Number(__ENV.K6_PARALLELISM || 1));
const SOAK_RPS = Math.max(1, Number(__ENV.SOAK_RPS || 3500));
const SPIKE_MAX_RPS = Math.max(1, Number(__ENV.SPIKE_MAX_RPS || 20000));
const SPIKE_DURATION = __ENV.SPIKE_DURATION || '3m';
const CAPACITY_MAX_RPS = Math.max(1, Number(__ENV.CAPACITY_MAX_RPS || 15000));
const SOAK_DURATION = __ENV.SOAK_DURATION || '48h';
const USE_NONCE = __ENV.K6_NONCE !== '0';
const USE_RAR = __ENV.USE_RAR === '1';
const MAX_NONCE_RETRIES = 3;
const div = (n) => Math.max(1, Math.floor(n / PARALLELISM));

const TRANSFER_URL = `${BASE_URL}/api/v1/finance/transfer`;

// SRE telemetry
export const dpopGenDuration = new Trend('sentinel_dpop_gen_duration_ms');
const socketErrors = new Counter('sentinel_socket_exhaustion_errors');
const rpsTracker = new Counter('sentinel_completed_requests');
const nonceChallenges = new Counter('sentinel_dpop_nonce_challenges');

// utf8 -> bytes shim (k6 v2.x no longer ships a global TextEncoder).
const encoder = {
  encode: (s) => new Uint8Array(encoding.b64decode(encoding.b64encode(s, 'rawurl'), 'rawurl')),
};

function b64url(value) {
  // string -> bytes, or byte array -> base64url (k6 rawurl)
  if (typeof value === 'string') return encoding.b64encode(value, 'rawurl');
  return encoding.b64encode(new Uint8Array(value), 'rawurl');
}

// ---- Signer selection ------------------------------------------------------
// Default: per-request webcrypto ES256 (works on stock k6).
// The xk6 entry (sentinel-sre-suite-xk6.js) overrides with the Go-native
// signer via setSigner() - orders of magnitude faster than JS crypto, which
// is the load generator bottleneck at ~2-3k proofs/sec/runner.
let signerOverride = null;

export function setSigner(fn) {
  signerOverride = fn;
}

// ---- DPoP pool (minted by tests/scripts/mint-dpop-pool.mjs) ----------------
let poolKeys = [];
try {
  poolKeys = new SharedArray('dpop-pool', () => {
    // k6 open() resolves relative to the SCRIPT directory, so also accept the
    // bare filename (CI/make pass a path relative to the repo root).
    const candidates = [POOL_FILE, POOL_FILE.split(/[\\/]/).pop()];
    let raw = null;
    for (const cand of candidates) {
      try {
        raw = open(cand);
        break;
      } catch (e) {
        /* try next */
      }
    }
    if (raw === null) throw new Error('not found in script dir or repo root');
    const parsed = JSON.parse(raw);
    return parsed.keys || [];
  });
} catch (e) {
  throw new Error(`[SRE-SUITE] cannot read DPoP pool '${POOL_FILE}': ${e.message} - run tests/scripts/mint-dpop-pool.mjs first`);
}
if (poolKeys.length === 0) {
  throw new Error('[SRE-SUITE] DPoP pool is empty; run tests/scripts/mint-dpop-pool.mjs first');
}

// importKey is expensive; cache per VU (webcrypto path only).
const vuKeyCache = {};

// Shared with the chaos suite (tests/load/chaos-load-test.js): resolve the
// per-VU pool entry (P-256 key + Keycloak-issued cnf.jkt-bound token).
export function getPoolEntry(vu) {
  return poolKeys[vu % poolKeys.length];
}

async function keyFor(vu) {
  if (vuKeyCache[vu]) return vuKeyCache[vu];
  const entry = poolKeys[vu % poolKeys.length];
  const cryptoKey = await crypto.subtle.importKey('jwk', entry.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  vuKeyCache[vu] = { entry, cryptoKey };
  return vuKeyCache[vu];
}

async function signProof(entry, cryptoKey, method, url, nonce, ath) {
  const t0 = Date.now();
  const header = { alg: 'ES256', typ: 'dpop+jwt', jwk: { kty: 'EC', crv: entry.jwk.crv, x: entry.jwk.x, y: entry.jwk.y } };
  const payload = { jti: newUuid(), htm: method, htu: url, iat: Math.floor(Date.now() / 1000) };
  if (ath) payload.ath = ath;
  if (nonce) payload.nonce = nonce;
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cryptoKey, encoder.encode(signingInput));
  const proof = `${signingInput}.${b64url(sig)}`;
  dpopGenDuration.add(Date.now() - t0);
  return proof;
}

// The token hash is invariant until token rotation. Never reuse proof material.
let lastToken;
let lastHash;
export async function signProofFor(entry, method, url, nonce, token = entry.token) {
  let ath = '';
  if (token) {
    if (token !== lastToken) {
      lastHash = b64url(await crypto.subtle.digest('SHA-256', encoder.encode(token)));
      lastToken = token;
    }
    ath = lastHash;
  }
  if (signerOverride) {
    const t0 = Date.now();
    const proof = signerOverride(method, url, JSON.stringify(entry.jwk), {
      ath,
      nonce: nonce || '',
      iat: Math.floor(Date.now() / 1000),
      jti: newUuid(),
    });
    dpopGenDuration.add(Date.now() - t0);
    return proof;
  }
  const { cryptoKey } = await keyFor(__VU);
  return signProof(entry, cryptoKey, method, url, nonce, ath);
}

function requestHeaders(token, proof, nonce) {
  const headers = {
    Authorization: `DPoP ${token}`,
    DPoP: proof,
    'Content-Type': 'application/json',
    // The transfer endpoint enforces RequireIdempotency (UUID key, 5-min
    // TTL): without it every request is 400 and no 200 is possible. Keys must
    // be unique per request - reuse replays the cached response (409 while
    // in-flight). Built manually from getRandomValues so this works on the
    // pinned k6 v0.52 (no crypto.randomUUID dependency).
    'Idempotency-Key': newUuid(),
  };
  if (USE_RAR) headers['Authorization-Details'] = JSON.stringify({ type: 'urn:sentinel:transfer', actions: ['execute'] });
  if (nonce) headers['DPoP-Nonce'] = nonce; // informational; the proof itself carries the nonce
  return headers;
}

// UUID v4 from webcrypto randomness (k6 v0.52 compatible).
export function newUuid() {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

async function doTransfer(token, nonce, timeout) {
  const entry = poolKeys[__VU % poolKeys.length];
  const proof = await signProofFor(entry, 'POST', TRANSFER_URL, nonce, token);
  const payload = JSON.stringify({
    transactionId: 'sre-fixture-001',
    amount: 250.5,
    currency: 'USD',
    destinationAccount: 'acc-enterprise-999',
  });
  const res = http.post(TRANSFER_URL, payload, { headers: requestHeaders(token, proof, nonce), timeout });
  return { res, proof };
}

// Fail-fast environment preflight (runs once before VUs start; entry points
// re-export this as setup). Without a reachable target or bearer material,
// every VU would spin iterations that only trip the socket-exhaustion
// threshold - millions of error iterations and a cryptic exit 99. Abort here
// with a diagnostic instead. Reachability only requires a TCP/TLS-level
// answer (any HTTP status passes); only status 0 (dial/DNS/TLS failure) aborts.
export async function setup() {
  const hasBearer = poolKeys.some((k) => k.token) || (__ENV.K6_BEARER || '') !== '';
  if (!hasBearer) {
    throw new Error('[SRE-SUITE] no bearer material: pool entries carry no tokens and K6_BEARER is empty. Mint a token pool or set K6_BEARER / SENTINEL_GATE_TOKEN.');
  }
  const probe = http.get(`${BASE_URL}/healthz`, { timeout: '10s' });
  if (probe.status === 0) {
    throw new Error(`[SRE-SUITE] target unreachable: ${BASE_URL} (error ${probe.error_code}: ${probe.error}). Set TARGET_URL / SENTINEL_LOAD_URL to a reachable staging endpoint.`);
  }
  // Only the isolated fixture opts into a synthetic transfer before load.
  if (__ENV.K6_TRANSFER_PREFLIGHT === '1') {
    const token = poolKeys[__VU % poolKeys.length].token || __ENV.K6_BEARER;
    const res = await transferWithRetry(token, '10s');
    if (res.status !== 200) {
      const code = /error="([a-z_]{1,48})"/.exec(responseHeader(res, 'www-authenticate') || '');
      const problem = /"type"\s*:\s*"\/errors\/([a-z-]{1,60})"/.exec(res.body || '');
      throw new Error(`Transfer preflight HTTP ${res.status}, ${code ? code[1] : '-'}, ${problem ? problem[1] : '-'}`);
    }
  }
}

// Case-insensitive response header lookup (k6 v0.52 preserves the server's
// header casing, e.g. Go-canonicalized "Dpop-Nonce", so direct lowercase
// indexing misses). Shared with the chaos suite.
export function responseHeader(res, name) {
  const want = name.toLowerCase();
  const headers = res.headers || {};
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === want) return headers[key];
  }
  return null;
}

// Each k6 VU has an isolated JS runtime and one bound key. Use the nonce
// returned on success for the next proof, keeping challenge recovery enabled.
let nextNonce = null;
async function transferWithRetry(token, timeout) {
  let { res } = await doTransfer(token, nextNonce, timeout);
  let attempts = 1;
  while (USE_NONCE && attempts < MAX_NONCE_RETRIES && (res.status === 401 || res.status === 400)) {
    // k6 v0.52 preserves server header casing (Go canonical form:
    // "Dpop-Nonce"), so match case-insensitively - res.headers['dpop-nonce']
    // is ALWAYS undefined and the loop would never retry.
    const nonceHeader = responseHeader(res, 'dpop-nonce');
    if (!nonceHeader) break;
    nonceChallenges.add(1);
    const next = await doTransfer(token, nonceHeader, timeout);
    res = next.res;
    attempts += 1;
  }

  nextNonce = USE_NONCE && res.status === 200 ? responseHeader(res, 'dpop-nonce') : null;
  return res;
}

export default async function () {
  const entry = poolKeys[__VU % poolKeys.length];
  const token = entry.token || __ENV.K6_BEARER || '';
  if (!token) {
    socketErrors.add(1);
    return;
  }

  const res = await transferWithRetry(token, '2s');
  rpsTracker.add(1);

  socketErrors.add(0);
  if (res.status === 200 || (res.status === 503 && __ENV.SRE_CI_SMOKE !== '1')) {
    // expected resilient / fail-closed responses
  } else {
    // Anything else is unexpected: persistent 401/400 after nonce retries,
    // 403 policy rejections, 429 quota breaches, 5xx, or transport errors
    // (status 0). Transient 401 use_dpop_nonce challenges never reach here -
    // they are consumed by the retry loop above.
    socketErrors.add(1);
  }

  check(res, {
    'status is 200 or 503 (resilient)': (r) => r.status === 200 || r.status === 503,
    'no server error (5xx)': (r) => r.status < 500,
    'latency < 100ms': (r) => r.timings.duration < 100,
  });
}

function getScenarios() {
  if (TEST_MODE === 'spike') {
    return {
      spike_scenario: {
        executor: 'ramping-arrival-rate',
        startRate: 100,
        timeUnit: '1s',
        preAllocatedVUs: 1000,
        maxVUs: 10000,
        stages: [
          { duration: '10s', target: div(500) },
          { duration: '3s', target: div(SPIKE_MAX_RPS) },
          { duration: SPIKE_DURATION, target: div(SPIKE_MAX_RPS) },
          { duration: '10s', target: div(500) },
        ],
      },
    };
  }
  if (TEST_MODE === 'capacity') {
    return {
      capacity_scenario: {
        executor: 'ramping-arrival-rate',
        startRate: 500,
        timeUnit: '1s',
        preAllocatedVUs: 1000,
        maxVUs: 10000,
        stages: [
          { duration: '2m', target: div(2000) },
          { duration: '2m', target: div(4000) },
          { duration: '2m', target: div(6000) },
          { duration: '2m', target: div(8000) },
          { duration: '2m', target: div(10000) },
          { duration: '2m', target: div(12000) },
          { duration: '2m', target: div(CAPACITY_MAX_RPS) },
        ],
      },
    };
  }
  return {
    soak_scenario: {
      executor: 'constant-arrival-rate',
      rate: div(SOAK_RPS),
      timeUnit: '1s',
      duration: SOAK_DURATION,
      // 128 active runtimes cover 256ms at 500 RPS. Never share the
      // fixture's 600 nonce-bound credentials between concurrent VUs.
      preAllocatedVUs: __ENV.SRE_CI_SMOKE === '1' ? 128 : Math.min(div(SOAK_RPS), 2000),
      maxVUs: __ENV.SRE_CI_SMOKE === '1' ? poolKeys.length : Math.max(div(SOAK_RPS) * 2, 2000),
    },
  };
}

export const options = {
  scenarios: getScenarios(),
  insecureSkipTLSVerify: __ENV.K6_INSECURE === '1', // KinD/dev self-signed certs (never in prod)
  // Also imported by the KinD gate on k6 0.52 (no object spread).
  thresholds: Object.assign({}, __ENV.SRE_CI_SMOKE === '1' ? {
      dropped_iterations: ['count==0'],
      sentinel_completed_requests: ['count>=60000'],
    } : {}, {
    // NOTE: no http_req_failed threshold by design. Expected 401
    // use_dpop_nonce challenges (one per nonce rotation) count as failed
    // requests in k6 and would breach any sub-1% bar by construction (~50%
    // of requests under per-request rotation). Unexpected failures are
    // funneled into sentinel_socket_exhaustion_errors instead (see above).
    'sentinel_socket_exhaustion_errors': ['count==0'],
    'http_req_duration{scenario:soak_scenario}': ['p(99)<35'],
    'http_req_duration{scenario:spike_scenario}': ['p(99)<100'],
  }),
};