// Logs in with authorization code, PKCE and DPoP through openid-client, then calls the Sentinel API.
import assert from 'node:assert/strict';
import * as oidc from 'openid-client';
import { config, login } from './login.mjs';

const { ISSUER, API_URL, AUDIENCE } = process.env;

let lastApiRequest;
config[oidc.customFetch] = (url, options) => {
  if (String(url).startsWith(API_URL)) lastApiRequest = { url, options };
  return fetch(url, options);
};

/** openid-client throws on a WWW-Authenticate challenge; the status is what matters here. */
async function status(token, DPoP) {
  try {
    const response = await oidc.fetchProtectedResource(config, token, new URL(API_URL), 'GET', undefined, undefined, { DPoP });
    return response.status;
  } catch (error) {
    if (error.status) return error.status;
    throw error;
  }
}

function check(step, actual, expected) {
  console.log(`${actual === expected ? 'ok  ' : 'FAIL'} ${actual}  ${step}`);
  assert.equal(actual, expected, step);
}

const newKey = async () => oidc.getDPoPHandle(config, await oidc.randomDPoPKeyPair('ES256'));
const owner = await newKey();
const token = await login(AUDIENCE, owner);
const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
assert.equal(claims.iss, ISSUER);
assert.ok(claims.cnf.jkt && claims.sid && claims.acr);

check('token with its DPoP key', await status(token, owner), 200);
check('next request with a rotated nonce', await status(token, owner), 200);
const { url, options } = lastApiRequest;
check('the same proof sent again', (await fetch(url, options)).status, 401);
check('bound token sent as Bearer', await status(token), 401);
check("token with another client's key", await status(token, await newKey()), 401);
check('second login for this API', await status(await login(AUDIENCE, owner), owner), 200);
check('token issued for another API', await status(await login('https://other-api.example', owner), owner), 401);
const [header, payload, signature] = token.split('.');
const forged = Buffer.from(JSON.stringify({ ...claims, sub: 'mallory' })).toString('base64url');
assert.notEqual(forged, payload);
check('token with a changed claim', await status(`${header}.${forged}.${signature}`, owner), 401);
check('the original token still works', await status(token, owner), 200);
