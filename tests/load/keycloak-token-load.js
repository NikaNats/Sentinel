// Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
//
// keycloak-token-load.js - Scenario D3: direct Keycloak token issuance load.
//
// Bypasses Sentinel entirely and hammers the AS /token endpoint with the
// client_credentials grant to isolate Keycloak (PostgreSQL refresh-token
// writes, Infinispan session cache, GC pauses) from Sentinel API
// performance (docs/SRE_LOAD_TESTING_RUNBOOK.md §4.4).
//
// ENV:
//   KC_TOKEN_URL     full token endpoint
//                    https://keycloak.sentinel-prod.svc.cluster.local/realms/<realm>/protocol/openid-connect/token
//   KC_CLIENT_ID     load-testing confidential client (default sentinel-load-client)
//   KC_CLIENT_SECRET required
//   KC_RATE          target issuance RPS (default 2000)
//   KC_DURATION      (default 15m)
//   KC_DPOP          true for DPoP-bound issuance (k6 with WebCrypto globals)
//
// Expected outcome: 200 + access_token at the configured rate; failures
// indicate Infinispan lock contention / DB pool exhaustion / GC pauses.
import http from 'k6/http';
import encoding from 'k6/encoding';
import { check } from 'k6';

const TOKEN_URL = __ENV.KC_TOKEN_URL;
if (!TOKEN_URL) {
  throw new Error('[KC-LOAD] KC_TOKEN_URL is required');
}
const CLIENT_ID = __ENV.KC_CLIENT_ID || 'sentinel-load-client';
const CLIENT_SECRET = __ENV.KC_CLIENT_SECRET || '';
if (!CLIENT_SECRET) throw new Error('[KC-LOAD] KC_CLIENT_SECRET is required');
const useDpop = __ENV.KC_DPOP === 'true';
let signingKey;
let protectedHeader;
const encode = (value) => encoding.b64encode(JSON.stringify(value), 'rawurl');

async function tokenProof() {
  if (!signingKey) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
    protectedHeader = encode({ alg: 'ES256', typ: 'dpop+jwt', jwk: { kty, crv, x, y } });
    signingKey = pair.privateKey;
  }
  const payload = encode({
    jti: crypto.randomUUID(), htu: TOKEN_URL.split(/[?#]/)[0], htm: 'POST', iat: Math.floor(Date.now() / 1000),
  });
  const input = `${protectedHeader}.${payload}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, signingKey, new TextEncoder().encode(input),
  );
  return `${input}.${encoding.b64encode(signature, 'rawurl')}`;
}
const RATE = Math.max(1, Number(__ENV.KC_RATE || 2000));
const DURATION = __ENV.KC_DURATION || '15m';

export const options = {
  scenarios: {
    token_issuance: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: 100,
      maxVUs: 500,
    },
  },
  thresholds: {
    checks: ['rate==1'],
    dropped_iterations: ['count==0'],
    http_reqs: ['count>0'],
    http_req_failed: ['rate<0.001'],
    http_req_duration: ['p(99)<500'],
  },
};

export default async function () {
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (useDpop) headers.DPoP = await tokenProof();
  const res = http.post(
    TOKEN_URL,
    { grant_type: 'client_credentials', client_id: CLIENT_ID, client_secret: CLIENT_SECRET },
    { headers, timeout: '5s', redirects: 0 },
  );
  let hasToken = false;
  try {
    const body = JSON.parse(res.body);
    hasToken = typeof body.access_token === 'string' && body.access_token.length > 0 &&
      (!useDpop || body.token_type?.toLowerCase() === 'dpop');
  } catch {
    /* non-JSON error body */
  }
  check(res, {
    'token endpoint 200 with access_token': (r) => r.status === 200 && hasToken,
  });
}
