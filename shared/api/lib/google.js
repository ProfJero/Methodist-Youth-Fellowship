// Google / Firebase server helpers for Cloudflare Pages Functions.
// Uses a Firebase service account (JSON in the FIREBASE_SERVICE_ACCOUNT secret) to:
//   * get OAuth access tokens for the Firestore REST API
//   * mint Firebase custom tokens for member sign-in
//   * verify Firebase ID tokens sent by browsers

import { utf8, base64url, base64urlToBytes, base64ToBytes } from './encoding.js';

export class ConfigError extends Error {}

const DEFAULT_PROJECT_ID = 'methodist-youth-fellowship';

export function getProjectId(env) {
  return env.FIREBASE_PROJECT_ID || DEFAULT_PROJECT_ID;
}

let cachedAccount = null;
export function getServiceAccount(env) {
  const raw = env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new ConfigError('FIREBASE_SERVICE_ACCOUNT is not configured');
  if (cachedAccount && cachedAccount.raw === raw) return cachedAccount.value;
  let sa;
  try {
    sa = JSON.parse(raw);
  } catch {
    throw new ConfigError('FIREBASE_SERVICE_ACCOUNT is not valid JSON');
  }
  if (!sa.client_email || !sa.private_key) throw new ConfigError('Service account JSON is missing client_email/private_key');
  cachedAccount = { raw, value: sa };
  return sa;
}

const keyCache = new Map();
async function importPrivateKey(pem) {
  if (keyCache.has(pem)) return keyCache.get(pem);
  const b64 = pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, '').replace(/\\n/g, '').replace(/\s+/g, '');
  const key = await crypto.subtle.importKey(
    'pkcs8',
    base64ToBytes(b64),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  keyCache.set(pem, key);
  return key;
}

export async function signJwt(payload, privateKeyPem, header = {}) {
  const h = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', ...header }));
  const p = base64url(JSON.stringify(payload));
  const key = await importPrivateKey(privateKeyPem);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, utf8(`${h}.${p}`));
  return `${h}.${p}.${base64url(new Uint8Array(sig))}`;
}

// ---------- OAuth access token ----------
export const SCOPE_DATASTORE = 'https://www.googleapis.com/auth/datastore';
export const SCOPE_IDENTITY = 'https://www.googleapis.com/auth/identitytoolkit';
let tokenCache = new Map(); // scope -> { token, exp, email }

export async function getAccessToken(env, fetchImpl = fetch, scope = SCOPE_DATASTORE) {
  const sa = getServiceAccount(env);
  const now = Math.floor(Date.now() / 1000);
  const cached = tokenCache.get(scope);
  if (cached && cached.email === sa.client_email && cached.exp - 60 > now) return cached.token;
  const assertion = await signJwt(
    {
      iss: sa.client_email,
      scope,
      aud: 'https://oauth2.googleapis.com/token',
      iat: now,
      exp: now + 3600
    },
    sa.private_key,
    sa.private_key_id ? { kid: sa.private_key_id } : {}
  );
  const res = await fetchImpl('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer')}&assertion=${assertion}`
  });
  if (!res.ok) throw new Error(`Google token exchange failed (${res.status})`);
  const data = await res.json();
  tokenCache.set(scope, { token: data.access_token, exp: now + (data.expires_in || 3600), email: sa.client_email });
  return data.access_token;
}

// ---------- Custom tokens ----------
export async function createCustomToken(env, uid, claims = {}) {
  const sa = getServiceAccount(env);
  const now = Math.floor(Date.now() / 1000);
  return signJwt(
    {
      iss: sa.client_email,
      sub: sa.client_email,
      aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
      iat: now,
      exp: now + 3600,
      uid,
      claims
    },
    sa.private_key
  );
}

// ---------- ID token verification ----------
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
let jwksCache = { keys: null, exp: 0 };

async function getJwks(fetchImpl) {
  const now = Date.now();
  if (jwksCache.keys && jwksCache.exp > now) return jwksCache.keys;
  const res = await fetchImpl(JWKS_URL);
  if (!res.ok) throw new Error('Could not fetch Google signing keys');
  const data = await res.json();
  const cc = res.headers.get('cache-control') || '';
  const maxAge = parseInt((cc.match(/max-age=(\d+)/) || [])[1] || '3600', 10);
  jwksCache = { keys: data.keys || [], exp: now + maxAge * 1000 };
  return jwksCache.keys;
}

export class AuthError extends Error {}

/**
 * Verifies a Firebase ID token. Returns the decoded payload or throws AuthError.
 */
export async function verifyIdToken(env, token, fetchImpl = fetch) {
  if (typeof token !== 'string') throw new AuthError('Missing token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new AuthError('Malformed token');
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64urlToBytes(parts[1])));
  } catch {
    throw new AuthError('Malformed token');
  }
  // The local Auth emulator issues unsigned tokens (like the Admin SDK, accept them ONLY when the
  // emulator is explicitly configured; this variable must never be set in production).
  const emulator = Boolean(env.FIREBASE_AUTH_EMULATOR_HOST);
  if (!emulator && (header.alg !== 'RS256' || !header.kid)) throw new AuthError('Unexpected token algorithm');
  const projectId = getProjectId(env);
  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== projectId) throw new AuthError('Token audience mismatch');
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) throw new AuthError('Token issuer mismatch');
  if (typeof payload.sub !== 'string' || !payload.sub) throw new AuthError('Token subject missing');
  if (typeof payload.exp !== 'number' || payload.exp < now - 30) throw new AuthError('Token expired');
  if (typeof payload.iat !== 'number' || payload.iat > now + 300) throw new AuthError('Token issued in the future');
  if (emulator) return { ...payload, uid: payload.sub };

  const keys = await getJwks(fetchImpl);
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) throw new AuthError('Unknown signing key');
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    base64urlToBytes(parts[2]),
    utf8(`${parts[0]}.${parts[1]}`)
  );
  if (!ok) throw new AuthError('Invalid token signature');
  return { ...payload, uid: payload.sub };
}

// Exposed for tests.
export function __resetCaches() {
  tokenCache = new Map();
  jwksCache = { keys: null, exp: 0 };
  cachedAccount = null;
  keyCache.clear();
}
