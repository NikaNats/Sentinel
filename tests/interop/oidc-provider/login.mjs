// Signs in at node-oidc-provider with authorization code, PKCE and DPoP through openid-client.
import assert from 'node:assert/strict';
import * as oidc from 'openid-client';

const { ISSUER, CLIENT_ID, REDIRECT_URI } = process.env;

export const config = await oidc.discovery(new URL(ISSUER), CLIENT_ID, undefined, oidc.None());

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

export async function login(resource, DPoP) {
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
