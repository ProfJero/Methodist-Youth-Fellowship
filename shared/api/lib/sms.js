// ProfJero Connect SMS API client (server-side only — the API key must never reach a browser).
//
// Variables (Cloudflare Pages > Settings > Variables and Secrets)
//   PROFJERO_SMS_API_KEY    (secret)  pk_live_… secret key from "API & Integrations"
//   PROFJERO_SMS_SENDER_ID  (var)     optional fallback Sender ID (admins pick from the approved list)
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
  return Boolean(env.PROFJERO_SMS_API_KEY);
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

export function sendSms(env, { senderId, message, recipients, scheduleAt, idempotencyKey }, fetchImpl) {
  const body = { senderId: senderId || env.PROFJERO_SMS_SENDER_ID, message, recipients };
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

/** Approved Sender IDs on the ProfJero account, e.g. ['MYF-ASKESE', 'MYF']. */
export async function getApprovedSenderIds(env, fetchImpl) {
  const data = await smsRequest(env, 'GET', '/v1/sender-ids', { fetchImpl });
  const list = Array.isArray(data?.senderIds) ? data.senderIds : [];
  return [...new Set(list
    .filter(s => s && typeof s.senderId === 'string' && String(s.status || '').toLowerCase() === 'approved')
    .map(s => s.senderId.trim())
    .filter(id => id && id.length <= 11))];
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
export function unknownPlaceholders(message, allowed = SMS_FIELDS) {
  const bad = new Set();
  for (const m of String(message).matchAll(PLACEHOLDER)) if (!allowed.includes(m[1])) bad.add(m[1]);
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

// ---------- automatic message templates (editable by the Super Admin) ----------
// `secret` fields are replaced by **** in the saved message history.
export const SMS_TEMPLATES = {
  memberRegistered: {
    label: 'New member registration',
    description: 'Sent to a member right after they register.',
    fields: ['first_name', 'name', 'branch'],
    required: [],
    optional: true,
    text: 'Hello {first_name}, thank you for registering with MYF ({branch}). Your registration is awaiting approval. We will text you when you can log in. We Work, We Witness, We Worship.'
  },
  memberApproved: {
    label: 'Member approved',
    description: 'Sent when an admin approves a registration.',
    fields: ['first_name', 'name', 'branch', 'login_url'],
    required: [],
    optional: true,
    text: 'Hello {first_name}, your MYF registration has been approved! Log in at {login_url} with your phone number and PIN.'
  },
  resetCode: {
    label: 'PIN reset code',
    description: 'One-time code a member requests with "Forgot your PIN?".',
    fields: ['first_name', 'code'],
    required: ['code'],
    secret: ['code'],
    text: 'Your MYF PIN reset code is {code}. It expires in 10 minutes. If you did not ask for this, ignore this message.'
  },
  resetLimit: {
    label: 'Self-service limit reached',
    description: 'Sent when a member has used all their self-service PIN resets; an admin request is created instead.',
    fields: ['first_name', 'limit'],
    required: [],
    optional: true,
    text: 'Hello {first_name}, you have used all {limit} self-service PIN resets. Your request has been sent to an MYF admin, who will contact you.'
  },
  newPin: {
    label: 'New PIN from an admin',
    description: 'Sent when an admin resets a member\'s PIN by SMS. The PIN is random.',
    fields: ['first_name', 'name', 'pin', 'login_url'],
    required: ['pin'],
    secret: ['pin'],
    text: 'Hello {first_name}, your new MYF login PIN is {pin}. Log in at {login_url} and change it under My Profile. Never share your PIN.'
  },
  adminWelcome: {
    label: 'New admin account',
    description: 'Sent to a new admin with their login details. The password is random.',
    fields: ['first_name', 'name', 'email', 'password', 'role', 'branch', 'login_url'],
    required: ['email', 'password'],
    secret: ['password'],
    text: 'Hello {first_name}, you are now an MYF {role} ({branch}). Admin portal: {login_url} Email: {email} Password: {password} Please change your password under Settings after logging in.'
  },
  adminPassword: {
    label: 'Admin password reset',
    description: 'Sent when the Super Admin resets an admin\'s password. The password is random.',
    fields: ['first_name', 'name', 'email', 'password', 'login_url'],
    required: ['password'],
    secret: ['password'],
    text: 'Hello {first_name}, your MYF admin password has been reset. Email: {email} New password: {password} Log in at {login_url} and change it under Settings.'
  }
};

export const MAX_TEMPLATE_LENGTH = 480;

/** Returns an error message, or '' if the template text is acceptable. */
export function validateTemplate(key, text) {
  const def = SMS_TEMPLATES[key];
  if (!def) return 'Unknown template';
  const t = String(text || '').trim();
  if (!t) return `${def.label}: the message is empty`;
  if (t.length > MAX_TEMPLATE_LENGTH) return `${def.label}: at most ${MAX_TEMPLATE_LENGTH} characters`;
  const unknown = unknownPlaceholders(t, def.fields);
  if (unknown.length) return `${def.label}: unknown field ${unknown.map(f => `{${f}}`).join(', ')}`;
  const used = new Set([...t.matchAll(PLACEHOLDER)].map(m => m[1]));
  const missing = def.required.filter(f => !used.has(f));
  if (missing.length) return `${def.label}: must include ${missing.map(f => `{${f}}`).join(', ')}`;
  return '';
}

/** Renders a template twice: the real text, and a copy with secrets masked for the history. */
export function renderTemplate(key, text, fields) {
  const def = SMS_TEMPLATES[key];
  const masked = { ...fields };
  for (const f of def?.secret || []) masked[f] = '****';
  return { text: renderSms(text, fields), masked: renderSms(text, masked) };
}

// ---------- custom phone numbers typed by an admin ----------
export const MAX_CUSTOM_NUMBERS = 1000;

/** Same rules as the server's phone validation: "+233 24 412 3456" -> "0244123456". */
export function normalizeSmsNumber(input) {
  let p = String(input || '').trim().replace(/[\s\-().]/g, '');
  if (p.startsWith('+233')) p = '0' + p.slice(4);
  else if (p.startsWith('00233')) p = '0' + p.slice(5);
  else if (/^233\d{9}$/.test(p)) p = '0' + p.slice(3);
  else if (/^\d{9}$/.test(p)) p = '0' + p;
  else if (p.startsWith('00')) p = '+' + p.slice(2);
  return /^0\d{9}$/.test(p) || /^\+\d{8,15}$/.test(p) ? p : '';
}

/**
 * Parses numbers typed one per line (or separated by commas/semicolons). A name may follow a
 * number on the same line: "0244123456, Kofi Mensah". Returns { numbers: [{ phone, name }], invalid: [] }.
 */
export function parseNumberList(text) {
  const numbers = [];
  const invalid = [];
  const seen = new Set();
  for (const line of String(text || '').split(/\r?\n/)) {
    let last = null;
    for (const raw of line.split(/[,;\t]/)) {
      const token = raw.trim();
      if (!token) continue;
      if (/^[+\d\s\-().]+$/.test(token) && /\d{6,}/.test(token.replace(/\D/g, ''))) {
        const phone = normalizeSmsNumber(token);
        if (!phone) { invalid.push(token.slice(0, 30)); last = null; continue; }
        if (seen.has(phone)) { last = null; continue; }
        seen.add(phone);
        last = { phone, name: '' };
        numbers.push(last);
      } else if (last && !last.name) {
        last.name = token.replace(/[<>{}]/g, '').slice(0, 60);
      } else {
        invalid.push(token.slice(0, 30));
      }
    }
  }
  return { numbers, invalid };
}
