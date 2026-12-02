// ProfJero Connect SMS API client (server-side only — the API key must never reach a browser).
//
// Variables (Cloudflare Pages > Settings > Variables and Secrets)
//   PROFJERO_SMS_API_KEY    (secret)  pk_live_… secret key from "API & Integrations"
//   PROFJERO_SMS_SENDER_ID  (var)     approved Sender ID, max 11 characters (e.g. MYF-ASKESE)
//   PROFJERO_SMS_BASE_URL   (var)     optional, defaults to the production API

export const DEFAULT_SMS_BASE_URL = 'https://profjero-sms-api-prod.amoakob947.workers.dev';
export const MAX_SMS_LENGTH = 1600;
export const MAX_SMS_RECIPIENTS = 10000;

export class SmsError extends Error {
  constructor(status, message, code = '') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function smsConfigured(env) {
  return Boolean(env.PROFJERO_SMS_API_KEY && env.PROFJERO_SMS_SENDER_ID);
}

function baseUrl(env) {
  return (env.PROFJERO_SMS_BASE_URL || DEFAULT_SMS_BASE_URL).replace(/\/+$/, '');
}

/** Low-level call. Throws SmsError with the provider's message on failure. */
export async function smsRequest(env, method, path, { body, idempotencyKey, fetchImpl = fetch } = {}) {
  if (!smsConfigured(env)) throw new SmsError(503, 'SMS is not configured yet', 'not_configured');
  const headers = { authorization: `Bearer ${env.PROFJERO_SMS_API_KEY}`, accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (idempotencyKey) headers['idempotency-key'] = idempotencyKey;
  let res;
  try {
    res = await fetchImpl(`${baseUrl(env)}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  } catch (e) {
    throw new SmsError(502, 'Could not reach the SMS service. Please try again.', 'network');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = typeof data?.error?.message === 'string' ? data.error.message : `SMS service error (${res.status})`;
    throw new SmsError(res.status, msg, data?.error?.code || `http_${res.status}`);
  }
  return data;
}

export function sendSms(env, { message, recipients, scheduleAt, idempotencyKey }, fetchImpl) {
  const body = { senderId: env.PROFJERO_SMS_SENDER_ID, message, recipients };
  if (scheduleAt) body.scheduleAt = scheduleAt;
  return smsRequest(env, 'POST', '/v1/sms/send', { body, idempotencyKey, fetchImpl });
}

export function estimateSms(env, { message, recipients }, fetchImpl) {
  return smsRequest(env, 'POST', '/v1/sms/estimate', { body: { message, recipients }, fetchImpl });
}

export function getSmsBalance(env, fetchImpl) {
  return smsRequest(env, 'GET', '/v1/balance', { fetchImpl });
}

export function getSmsBatch(env, id, fetchImpl) {
  return smsRequest(env, 'GET', `/v1/sms/batches/${encodeURIComponent(id)}`, { fetchImpl });
}

export function cancelSmsCampaign(env, id, fetchImpl) {
  return smsRequest(env, 'POST', `/v1/campaigns/${encodeURIComponent(id)}/cancel`, { body: {}, fetchImpl });
}

// ---------- message length / pages (mirrors the provider's billing rules) ----------
const GSM_BASIC = new Set(
  '@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !"#¤%&\'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà'
);
const GSM_EXT = new Set('^{}\\[~]|€\f');

/** Returns { unicode, length, pages } for one message. */
export function smsPages(text) {
  const chars = Array.from(String(text || ''));
  let unicode = false;
  let length = 0;
  for (const c of chars) {
    if (GSM_BASIC.has(c)) length += 1;
    else if (GSM_EXT.has(c)) length += 2;
    else { unicode = true; break; }
  }
  if (unicode) length = chars.length;
  const single = unicode ? 70 : 160;
  const multi = unicode ? 67 : 153;
  const pages = length === 0 ? 0 : length <= single ? 1 : Math.ceil(length / multi);
  return { unicode, length, pages };
}

// ---------- personalisation ----------
export const SMS_FIELDS = ['first_name', 'name', 'branch'];
const PLACEHOLDER = /\{([A-Za-z_][A-Za-z0-9_]*)(\|[^{}]*)?\}/g;

/** Field names used in a message that we cannot fill in. */
export function unknownPlaceholders(message) {
  const bad = new Set();
  for (const m of String(message).matchAll(PLACEHOLDER)) if (!SMS_FIELDS.includes(m[1])) bad.add(m[1]);
  return [...bad];
}

export function usesPlaceholders(message) {
  return /\{[A-Za-z_][A-Za-z0-9_]*(\|[^{}]*)?\}/.test(String(message));
}

/** Locally renders a message for one recipient (used for previews and length checks). */
export function renderSms(message, fields) {
  return String(message).replace(PLACEHOLDER, (_, key, fallback) => {
    const v = fields?.[key];
    return v ? String(v) : (fallback ? fallback.slice(1) : '');
  });
}
