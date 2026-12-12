// ProfJero Connect data bundles (the public "buy data" service behind profjeroconnect.pages.dev/data).
// These endpoints need no API key: the payer pays the bundle price through Paystack and
// ProfJero delivers the data to the number on the order.
//   GET  /public/data/bundles                      -> { bundles, networks, checkoutEnabled, checkoutMessage }
//   POST /public/data/orders  (Idempotency-Key)    -> { order, accessCode, checkoutUrl }
//   POST /public/data/orders/:id/refresh           -> { order }
import { DEFAULT_SMS_BASE_URL } from './sms.js';

export class DataError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** Ghana mobile prefixes (after the leading 0) for each network. */
export const NETWORK_PREFIXES = {
  MTN: ['24', '25', '53', '54', '55', '59'],
  Telecel: ['20', '50'],
  AirtelTigo: ['26', '27', '56', '57']
};
export const NETWORKS = Object.keys(NETWORK_PREFIXES);
export const FINAL_ORDER_STATES = new Set(['delivered', 'refunded', 'failed']);
export const ORDER_ID = /^[A-Za-z0-9_-]{4,100}$/;

function baseUrl(env) {
  return (env.PROFJERO_DATA_BASE_URL || env.PROFJERO_SMS_BASE_URL || DEFAULT_SMS_BASE_URL).replace(/\/+$/, '');
}

/** "0244123456", "+233 24 412 3456", "233244123456" -> "233244123456" ('' when not a Ghana mobile number). */
export function toDataNumber(input) {
  if (typeof input !== 'string') return '';
  let p = input.trim().replace(/[\s\-().]/g, '');
  if (p.startsWith('+')) p = p.slice(1);
  if (p.startsWith('00')) p = p.slice(2);
  if (/^0\d{9}$/.test(p)) p = `233${p.slice(1)}`;
  else if (/^\d{9}$/.test(p)) p = `233${p}`;
  return /^233[2-5]\d{8}$/.test(p) ? p : '';
}

/** Network a number was first issued on (people can port numbers, so this is only a hint). */
export function networkOf(number) {
  const n = toDataNumber(number);
  if (!n) return null;
  const prefix = n.slice(3, 5);
  return NETWORKS.find(net => NETWORK_PREFIXES[net].includes(prefix)) || null;
}

export function normalizeNetwork(value) {
  const v = String(value || '').toLowerCase().replace(/[^a-z]/g, '');
  if (v === 'mtn') return 'MTN';
  if (v === 'telecel' || v === 'vodafone') return 'Telecel';
  if (v === 'airteltigo' || v === 'at' || v === 'airtel' || v === 'tigo') return 'AirtelTigo';
  return null;
}

export async function dataRequest(env, method, path, { body, idempotencyKey, fetchImpl = fetch } = {}) {
  const headers = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (idempotencyKey) headers['idempotency-key'] = idempotencyKey;
  let res;
  try {
    res = await fetchImpl(`${baseUrl(env)}/public/data${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  } catch {
    throw new DataError(502, 'Could not reach the data service. Please try again.', 'network');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = typeof data?.error?.message === 'string' ? data.error.message.slice(0, 300) : `Data service error (${res.status})`;
    throw new DataError(res.status, msg, data?.error?.code || `http_${res.status}`);
  }
  return data;
}
