// Test helpers: a throwaway RSA service account and a fake Google JWKS endpoint.
import { generateKeyPairSync, createSign } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

export const TEST_PROJECT = 'demo-myf';
export const serviceAccount = {
  type: 'service_account',
  project_id: TEST_PROJECT,
  private_key_id: 'test-key',
  client_email: `test@${TEST_PROJECT}.iam.gserviceaccount.com`,
  private_key: privateKey.export({ type: 'pkcs8', format: 'pem' })
};

export const publicJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'idtoken-kid', alg: 'RS256', use: 'sig' };

const b64u = buf => Buffer.from(buf).toString('base64url');

/** Signs a Firebase-style ID token with the test key (kid matches publicJwk). */
export function makeIdToken(claims = {}, { projectId = TEST_PROJECT, kid = 'idtoken-kid', expOffset = 3600 } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64u(JSON.stringify({ alg: 'RS256', kid, typ: 'JWT' }));
  const payload = b64u(JSON.stringify({
    iss: `https://securetoken.google.com/${projectId}`,
    aud: projectId,
    auth_time: now,
    iat: now,
    exp: now + expOffset,
    ...claims
  }));
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${b64u(signer.sign(privateKey))}`;
}

/** fetch wrapper that serves the JWKS URL locally and passes everything else through. */
export function fetchWithFakeJwks(realFetch = globalThis.fetch) {
  return async (url, init) => {
    if (String(url).startsWith('https://www.googleapis.com/service_accounts/v1/jwk/')) {
      return new Response(JSON.stringify({ keys: [publicJwk] }), {
        headers: { 'content-type': 'application/json', 'cache-control': 'max-age=3600' }
      });
    }
    return realFetch(url, init);
  };
}

export function decodeJwt(token) {
  const [h, p] = token.split('.');
  return { header: JSON.parse(Buffer.from(h, 'base64url')), payload: JSON.parse(Buffer.from(p, 'base64url')) };
}

export { publicKey };
