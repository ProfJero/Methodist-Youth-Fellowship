// Minimal Firebase Authentication admin client (Identity Toolkit REST API) for creating admin
// accounts and setting their passwords from the server. Uses the same service account as Firestore.
import { getAccessToken, getProjectId, SCOPE_IDENTITY } from './google.js';

export class AuthAdminError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

async function call(env, fetchImpl, path, body) {
  const emulator = env.FIREBASE_AUTH_EMULATOR_HOST;
  const base = emulator ? `http://${emulator}/identitytoolkit.googleapis.com` : 'https://identitytoolkit.googleapis.com';
  const token = emulator ? 'owner' : await getAccessToken(env, fetchImpl, SCOPE_IDENTITY);
  const res = await fetchImpl(`${base}/v1/projects/${encodeURIComponent(getProjectId(env))}/${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(body)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const code = String(data?.error?.message || `HTTP_${res.status}`).split(/[ :]/)[0];
    throw new AuthAdminError(code, `Firebase Auth error: ${code}`);
  }
  return data;
}

/** Creates an email/password account. Returns the new uid. Throws AuthAdminError('EMAIL_EXISTS') if taken. */
export async function createAuthUser(env, { email, password, displayName }, fetchImpl = fetch) {
  const data = await call(env, fetchImpl, 'accounts', { email, password, displayName, emailVerified: false, disabled: false });
  return data.localId;
}

export async function setAuthPassword(env, uid, password, fetchImpl = fetch) {
  await call(env, fetchImpl, 'accounts:update', { localId: uid, password });
}

export async function setAuthDisabled(env, uid, disabled, fetchImpl = fetch) {
  await call(env, fetchImpl, 'accounts:update', { localId: uid, disableUser: Boolean(disabled) });
}

const PW_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';

/** Random, easy-to-type password (no 0/O, 1/l/I) with upper, lower and digits. */
export function generatePassword(length = 10) {
  while (true) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    const pw = Array.from(bytes, b => PW_ALPHABET[b % PW_ALPHABET.length]).join('');
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw)) return pw;
  }
}
