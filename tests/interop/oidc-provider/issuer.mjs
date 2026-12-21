// A certified OpenID Provider implementation that shares no code with Keycloak or Sentinel.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import Provider from 'oidc-provider';

const { ISSUER, CLIENT_ID, REDIRECT_URI, TLS_CERT, TLS_KEY } = process.env;
const signingKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' });

const provider = new Provider(ISSUER, {
  clients: [{
    client_id: CLIENT_ID,
    token_endpoint_auth_method: 'none',
    redirect_uris: [REDIRECT_URI],
    grant_types: ['authorization_code'],
    response_types: ['code'],
    id_token_signed_response_alg: 'ES256',
    dpop_bound_access_tokens: true,
  }],
  jwks: { keys: [{ ...signingKey, use: 'sig', alg: 'ES256', kid: 'interop' }] },
  cookies: { keys: [randomBytes(32).toString('hex')] },
  features: {
    // Prints a login form that accepts any user name. Never enable this outside a test.
    devInteractions: { enabled: true },
    resourceIndicators: {
      enabled: true,
      defaultResource: () => undefined,
      useGrantedResource: () => true,
      getResourceServerInfo: (_ctx, resource) => ({
        scope: 'read',
        audience: resource,
        accessTokenFormat: 'jwt',
        accessTokenTTL: 300,
        jwt: { sign: { alg: 'ES256' } },
      }),
    },
  },
  // Sentinel's default policy needs sid and acr in the access token. This is the whole issuer-side setup.
  extraTokenClaims: (_ctx, token) => ({ sid: token.sessionUid, acr: 'urn:interop:password' }),
});

createServer({ cert: readFileSync(TLS_CERT), key: readFileSync(TLS_KEY) }, provider.callback())
  .listen(new URL(ISSUER).port, 'localhost', () => console.log('issuer ready'));
