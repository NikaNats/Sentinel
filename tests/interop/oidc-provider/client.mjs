// Logs in with authorization code, PKCE and DPoP through openid-client, then calls the Sentinel API.
import assert from 'node:assert/strict';
import * as oidc from 'openid-client';

const { ISSUER, CLIENT_ID, REDIRECT_URI, API_URL, AUDIENCE } = process.env;

const config = await oidc.discovery(new URL(ISSUER), CLIENT_ID, undefined, oidc.None());
let lastApiRequest;
config[oidc.customFetch] = (url, options) => {
  if (String(url).startsWith(API_URL)) lastApiRequest = { url, options };
  return fetch(url, options);
};

/** Follows the provider's own login and consent forms until it redirects back with a code. */
async function authorize(url) {
  const cookies = new Map();
  let request = { url, options: {} };
  for (let step = 0; step < 15; step++) {
    const response = await fetch(request.url, {
      ...request.options,
      redirect: 'manual',
      headers: { ...request.options.headers, cookie: [...cookies].map((pair) => pair.join('=')).join('; ') },
    });
    for (const cookie of response.headers.getSetCookie()) {
      const [name, value] = cookie.split(';', 1)[0].split(/=(.*)/s);
      if (value) cookies.set(name, value); else cookies.delete(name);
    }
    const location = response.headers.get('location');
    if (location) {
      const next = new URL(location, request.url);
      if (next.href.startsWith(REDIRECT_URI)) return next;
      request = { url: next, options: {} };
      continue;
    }
    const page = await response.text();
    const action = page.match(/action="([^"]+)"/)?.[1];
    const prompt = page.match(/name="prompt" value="([^"]+)"/)?.[1];
    assert.ok(response.ok && action && prompt, `Unexpected page (${response.status}) at ${request.url}`);
    request = {
      url: new URL(action, request.url),
      options: { method: 'POST', body: new URLSearchParams({ prompt, login: 'alice', password: 'interop' }) },
    };
  }
  throw new Error('The login did not finish.');
}

async function login(resource, DPoP) {
  const verifier = oidc.randomPKCECodeVerifier();
  const state = oidc.randomState();
  const callback = await authorize(oidc.buildAuthorizationUrl(config, {
    redirect_uri: REDIRECT_URI,
    scope: 'openid read',
    resource,
    state,
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
    code_challenge_method: 'S256',
  }));
  const tokens = await oidc.authorizationCodeGrant(
    config, callback, { pkceCodeVerifier: verifier, expectedState: state }, { resource }, { DPoP });
  assert.equal(tokens.token_type, 'dpop');
  return tokens.access_token;
}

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
