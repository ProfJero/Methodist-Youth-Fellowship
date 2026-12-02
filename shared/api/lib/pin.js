// PIN hashing shared by the API (Cloudflare Workers) and the admin portal (browser).
// Format: pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>
// 100k iterations is the maximum Cloudflare Workers allows for PBKDF2.

import { utf8, bytesToBase64, base64ToBytes, safeEqual } from './encoding.js';

export const PIN_ITERATIONS = 100000;

export function isValidPin(pin) {
  return typeof pin === 'string' && /^\d{4}$/.test(pin);
}

async function derive(pin, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', utf8(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    256
  );
  return bytesToBase64(new Uint8Array(bits));
}

export async function hashPin(pin) {
  if (!isValidPin(pin)) throw new Error('PIN must be exactly 4 digits');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derive(pin, salt, PIN_ITERATIONS);
  return `pbkdf2-sha256$${PIN_ITERATIONS}$${bytesToBase64(salt)}$${hash}`;
}

export async function verifyPin(pin, stored) {
  if (!isValidPin(pin) || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2-sha256') return false;
  const iterations = parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 1000 || iterations > PIN_ITERATIONS) return false;
  const hash = await derive(pin, base64ToBytes(parts[2]), iterations);
  return safeEqual(hash, parts[3]);
}
