// Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
//
// Chaos load generation for the Sentinel Fail-Closed Distributed Resilience Gate.
//
// Authenticates with REAL RFC 9449 DPoP: each VU signs a fresh proof per
// request with its own P-256 key from the pool minted by
// tests/scripts/mint-dpop-pool.mjs --keycloak-url (tokens carry cnf.jkt and
// the gate's Keycloak client binds them, so Sentinel's DpopProofValidator
// accepts the proof-key thumbprint instead of rejecting with jkt_mismatch).
// The signing machinery is shared with the SRE suite (sentinel-sre-core.js).
//
// Usage (all values overridable via environment):
//   K6_POOL_FILE  DPoP pool JSON (required; keys[].token carries cnf.jkt)
//   K6_LOAD_URL   base URL,  default https://sentinel-api.sentinel-prod.svc.cluster.local
//   CHAOS_RATE       requests/sec,  default 5000
//   CHAOS_DURATION   scenario duration, default 60s
//   K6_SCENARIO   chaos scenario tag: redis-kill | pg-partition | dns-latency | cascade
//   K6_NONCE=0    disable the DPoP-Nonce challenge loop (default enabled)
//   K6_HEALTH     probe /healthz additionally, validates 200 survives (default true)
//
// Success thresholds enforced by k6 itself:
//   - zero HTTP 500 across the whole run (the CANNOT-COMPROMISE gate)
//   - the per-status breakdown is exported (--summary-export) so that
//     tests/scripts/validate-fail-closed.sh can assert the scenario invariants
//     (e.g. 503 mandatory during redis-kill, 0 x 200 during pg-partition).
//
// Run:  k6 run --summary-export tests/load/chaos-summary.json tests/load/chaos-load-test.js
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter } from 'k6/metrics';
import { dpopGenDuration, newUuid, getPoolEntry, responseHeader, signProofFor } from './sentinel-sre-core.js';

const BASE_URL = __ENV.K6_LOAD_URL || 'https://sentinel-api.sentinel-prod.svc.cluster.local';
const RATE = Number(__ENV.CHAOS_RATE || 5000);
const DURATION = __ENV.CHAOS_DURATION || '60s';
if (!/^\d+s$/.test(DURATION) || parseInt(DURATION, 10) <= 0 || !Number.isSafeInteger(RATE) || RATE <= 0) {
  throw new Error('Require a positive whole-second duration and integer request rate');
}
const SCENARIO = __ENV.K6_SCENARIO || 'unknown';
const USE_NONCE = __ENV.K6_NONCE !== '0';
const MAX_NONCE_RETRIES = 3;
const WITH_HEALTH = (__ENV.K6_HEALTH || 'true') === 'true';

const completed = new Counter('sentinel_completed_transfers');
const serverErrors = new Counter('sentinel_http_server_500');
const failClosed503 = new Counter('sentinel_http_fail_closed_503');
const authErrors401 = new Counter('sentinel_http_auth_401');
const successes200 = new Counter('sentinel_http_success_200');

// Budget 80 TLS handshakes/s on shared runners before starting the full
// arrival rate. Keep every health check and the original request deadlines.
const warmupSeconds = Math.max(10, Math.ceil(Number(__ENV.CHAOS_VUS || 120) / 80));
export const options = {
  // Preserve the TLS authority and proof URI while connecting directly inside KinD.
  systemTags: ['method', 'name', 'status', 'scenario', 'check', 'expected_response', 'error_code'],
  hosts: __ENV.CHAOS_POD_IP ? { localhost: __ENV.CHAOS_POD_IP } : {},
  scenarios: (__ENV.CHAOS_PREFLIGHT === '1' || __ENV.CHAOS_PROBE === '1') ? {
    baseline: { executor: 'shared-iterations', vus: 1, iterations: 1 },
  } : {
    connect: {
      executor: 'per-vu-iterations',
      vus: Number(__ENV.CHAOS_VUS || 120),
      iterations: 1,
      exec: 'connect',
      maxDuration: `${warmupSeconds + 4}s`,
      gracefulStop: '0s',
    },
    constant_request_rate: {
      startTime: `${warmupSeconds + 5}s`,
      // In k6 1.8.3 constant-arrival-rate catches up from before VU activation.
      // The staged scheduler starts its ticks after activation. Let the pool
      // settle, then step directly to full rate with no gradual ramp.
      executor: 'ramping-arrival-rate',
      startRate: 0,
      timeUnit: '1s',
      // The scenario deadline includes activation. Reserve extra time at full
      // rate and still require the complete transfer count and zero drops.
      stages: [
        { target: 0, duration: '5s' },
        { target: RATE, duration: '0s' },
        { target: RATE, duration: `${parseInt(DURATION, 10) + 1}s` },
      ],
      preAllocatedVUs: Number(__ENV.CHAOS_VUS || 120),
      maxVUs: Number(__ENV.CHAOS_VUS || 120),
    },
  },
  insecureSkipTLSVerify: true, // KinD gate: API cert is signed by the repo CA, not a public root
  thresholds: __ENV.CHAOS_PROBE === '1' ? {
    checks: ['rate == 1'],
  } : __ENV.CHAOS_PREFLIGHT === '1' ? {
    sentinel_http_success_200: ['count == 1'],
  } : {
    checks: ['rate == 1'],
    sentinel_completed_transfers: [`count >= ${RATE * parseInt(DURATION, 10)}`],
    dropped_iterations: [{ threshold: 'count == 0', abortOnFail: true, delayAbortEval: '30s' }],
    // The unbreakable canary: not a single 500 through any chaos window.
    sentinel_http_server_500: [{ threshold: 'count == 0', abortOnFail: true }],
  },
};

const BODY = JSON.stringify({
  transactionId: 'chaos-fixture-001',
  amount: 100,
  currency: 'USD',
  destinationAccount: 'acc-123',
});
let transfer;
export function setTransfer(fn) { transfer = fn; }

let serializedKey;
function nativeTransfer(token, nonce) {
  if (!serializedKey) serializedKey = JSON.stringify(entry.jwk);
  const res = transfer(`${BASE_URL}/api/v1/finance/transfer`, serializedKey,
    token, nonce || '', BODY, SCENARIO, __ENV.CHAOS_PREFLIGHT === '1' ? 20000 : 2000);
  dpopGenDuration.add(res.signMs);
  return res;
}

async function doTransfer(entry, token, nonce) {
  const proof = await signProofFor(entry, 'POST', `${BASE_URL}/api/v1/finance/transfer`, nonce, token);
  const params = {
    headers: {
      'Authorization': `DPoP ${token}`,
      'DPoP': proof,
      'Idempotency-Key': newUuid(),
      'Content-Type': 'application/json',
    },
    tags: { chaos: SCENARIO },
    // Cold EF model initialization runs once before measured traffic.
    timeout: __ENV.CHAOS_PREFLIGHT === '1' ? '20s' : '2s',
  };
  if (nonce) params.headers['DPoP-Nonce'] = nonce;

  const res = http.post(
    `${BASE_URL}/api/v1/finance/transfer`,
    BODY,
    params,
  );
  return res;
}

// Spread TLS handshakes across a dedicated phase before the full-rate window.
export function connect() {
  entry = getPoolEntry(__VU);
  sleep(warmupSeconds * (__VU - 1) / Number(__ENV.CHAOS_VUS || 120));
  const health = http.get(`${BASE_URL}/healthz`, { timeout: '2s' });
  check(health, { 'TLS warmup healthz is 200': (r) => r.status === 200 });
}

let entry;
export default async function () {
  // Per-VU pool entry: P-256 key + Keycloak-issued cnf.jkt-bound token
  // (minted by mint-dpop-pool.mjs --keycloak-url; Sentinel rejects any
  // proof whose key thumbprint does not match the token's cnf.jkt).
  if (!entry) entry = getPoolEntry(__VU);
  const token = entry.token || '';
  let res = transfer ? nativeTransfer(token, null) : await doTransfer(entry, token, null);

  let attempts = 1;
  while (USE_NONCE && attempts < MAX_NONCE_RETRIES && (res.status === 401 || res.status === 400)) {
    const nonceHeader = responseHeader(res, 'dpop-nonce');
    if (!nonceHeader) break;
    res = transfer ? nativeTransfer(token, nonceHeader) : await doTransfer(entry, token, nonceHeader);
    attempts += 1;
  }

  if (__ENV.CHAOS_PREFLIGHT === '1' && res.status !== 200) {
    const code = /error="([a-z_]{1,48})"/.exec(responseHeader(res, 'www-authenticate') || '');
    const problem = /"type"\s*:\s*"\/errors\/([a-z-]{1,60})"/.exec(res.body || '');
    console.error(`Baseline HTTP ${res.status}, ${code ? code[1] : '-'}, ${problem ? problem[1] : '-'}`);
  }
  if (__ENV.CHAOS_PROBE === '1') {
    console.log(`Post-fault probe HTTP ${res.status}`);
    check(res, {
      'denied during dependency failure': (r) =>
        r.status === 401 || (SCENARIO !== 'dns-latency' && r.status === 503),
    });
  }
  completed.add(1);
  successes200.add(res.status === 200 ? 1 : 0);
  if (res.status === 401) authErrors401.add(1);
  if (res.status === 503) failClosed503.add(1);
  serverErrors.add(res.status === 500 ? 1 : 0);

  check(res, {
    'is 200 or 503 or 401 (Resilient / Fail-Closed)':
      (r) => r.status === 200 || r.status === 503 || r.status === 401,
    'is NOT 500 (No Unhandled Crashes)': (r) => r.status !== 500,
  });

  if (WITH_HEALTH && __ITER % Math.max(1, Math.floor(RATE / 100)) === 0) {
    const health = http.get(`${BASE_URL}/healthz`, { timeout: '2s' });
    check(health, { 'healthz is 200': (r) => r.status === 200 });
  }
}
