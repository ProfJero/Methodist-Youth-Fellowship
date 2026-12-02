// HTTP API for the MYF platform, served by Cloudflare Pages Functions at /api/*.
//
// Routes
//   GET  /api/health                 -> which integrations are configured
//   POST /api/register               -> create a pending member (PIN hashed server-side)
//   POST /api/login                  -> verify phone + PIN, return a Firebase custom token
//   POST /api/pin-reset-request      -> ask an admin to reset a forgotten PIN
//   POST /api/change-pin             -> (member) change own PIN
//   POST /api/cloudinary/sign        -> (member/admin) signed Cloudinary upload parameters
//
// Required secrets / variables (Cloudflare Pages > Settings > Variables and Secrets)
//   FIREBASE_SERVICE_ACCOUNT  (secret)  full JSON of a Firebase service account key
//   FIREBASE_PROJECT_ID       (var)     defaults to methodist-youth-fellowship
//   CLOUDINARY_CLOUD_NAME     (var)
//   CLOUDINARY_API_KEY        (var)
//   CLOUDINARY_API_SECRET     (secret)
//   CLOUDINARY_FOLDER         (var)     defaults to "myf"

import { Firestore } from './lib/firestore.js';
import { createCustomToken, verifyIdToken, ConfigError, AuthError } from './lib/google.js';
import { hashPin, verifyPin, isValidPin } from './lib/pin.js';
import { sha256Hex, sha1Hex, randomId } from './lib/encoding.js';
import {
  normalizePhone, isValidPhone, phoneVariants, isValidEmail, cleanText, MEMBER_TYPES, isSafeCustomKey
} from './lib/validate.js';

const MAX_BODY = 16 * 1024;
const LOGIN_MAX_FAILS = 5;
const IP_MAX_FAILS = 25;
const LOCK_MS = 15 * 60 * 1000;

export class HttpError extends Error {
  constructor(status, message, extra = {}) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers
    }
  });
}

async function readJson(request) {
  const len = parseInt(request.headers.get('content-length') || '0', 10);
  if (len > MAX_BODY) throw new HttpError(413, 'Request too large');
  const ct = request.headers.get('content-type') || '';
  if (!ct.includes('application/json')) throw new HttpError(415, 'Expected JSON');
  const text = await request.text();
  if (text.length > MAX_BODY) throw new HttpError(413, 'Request too large');
  try {
    const body = JSON.parse(text || '{}');
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error();
    return body;
  } catch {
    throw new HttpError(400, 'Invalid JSON body');
  }
}

/** Blocks cross-site form/JS posts: browsers always send Origin on cross-origin POSTs. */
function checkOrigin(request, env) {
  const origin = request.headers.get('origin');
  if (!origin) return;
  const allowed = new Set([new URL(request.url).origin]);
  for (const o of (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean)) allowed.add(o);
  if (!allowed.has(origin)) throw new HttpError(403, 'Cross-origin request blocked');
}

function clientIp(request) {
  return request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for')?.split(',')[0].trim() || 'unknown';
}

// ---------- throttling (stored in Firestore, server-only collection) ----------
async function throttleKey(kind, value) {
  return `${kind}_${(await sha256Hex(`${kind}:${value}`)).slice(0, 40)}`;
}

async function getThrottle(db, key) {
  const doc = await db.get(`rateLimits/${key}`);
  return doc || { count: 0, windowStart: 0, lockedUntil: 0 };
}

function isLocked(t, now = Date.now()) {
  return t.lockedUntil && t.lockedUntil > now;
}

async function recordHit(db, key, max, windowMs = LOCK_MS) {
  const now = Date.now();
  const t = await getThrottle(db, key);
  let count = t.count || 0;
  let windowStart = t.windowStart || now;
  if (now - windowStart > windowMs) {
    count = 0;
    windowStart = now;
  }
  count += 1;
  const lockedUntil = count >= max ? now + LOCK_MS : 0;
  await db.set(`rateLimits/${key}`, { count, windowStart, lockedUntil, updatedAt: new Date(now).toISOString() });
  return { count, lockedUntil };
}

async function clearThrottle(db, key) {
  await db.commit([{ type: 'delete', path: `rateLimits/${key}` }]);
}

/** Simple fixed-window limiter for non-auth endpoints. */
async function rateLimit(db, kind, value, max, windowMs) {
  const key = await throttleKey(kind, value);
  const t = await getThrottle(db, key);
  if (isLocked(t)) throw new HttpError(429, 'Too many requests. Please try again later.');
  await recordHit(db, key, max, windowMs);
}

// ---------- auth helpers ----------
async function requireUser(request, env, fetchImpl) {
  const header = request.headers.get('authorization') || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) throw new HttpError(401, 'Sign in required');
  try {
    return await verifyIdToken(env, m[1].trim(), fetchImpl);
  } catch (e) {
    if (e instanceof AuthError) throw new HttpError(401, 'Your session has expired. Please sign in again.');
    throw e;
  }
}

async function requireApprovedMember(db, user) {
  const memberId = user.memberId;
  if (user.role !== 'member' || typeof memberId !== 'string') throw new HttpError(403, 'Members only');
  const member = await db.get(`members/${memberId}`);
  if (!member || member.approvalStatus !== 'approved') throw new HttpError(403, 'Your membership is not active');
  return member;
}

async function getAdmin(db, user) {
  if (user.role === 'member') return null;
  const admin = await db.get(`users/${user.uid}`);
  if (admin && ['super_admin', 'branch_admin'].includes(admin.role)) return admin;
  return null;
}

async function findMembersByPhone(db, phone) {
  const variants = phoneVariants(phone);
  if (!variants.length) return [];
  return db.query('members', [['contact', 'in', variants]], 5);
}

// ---------- handlers ----------
async function handleHealth({ env }) {
  return json({
    ok: true,
    firebase: Boolean(env.FIREBASE_SERVICE_ACCOUNT),
    cloudinary: Boolean(env.CLOUDINARY_CLOUD_NAME && env.CLOUDINARY_API_KEY && env.CLOUDINARY_API_SECRET)
  });
}

async function handleRegister({ request, env, db }) {
  const body = await readJson(request);
  await rateLimit(db, 'register-ip', clientIp(request), 10, 60 * 60 * 1000);

  const fullName = cleanText(body.fullName, 100);
  const contact = normalizePhone(cleanText(body.contact, 30));
  const email = cleanText(body.email, 254).toLowerCase();
  const occupation = cleanText(body.occupation, 100);
  const address = cleanText(body.address, 300);
  const type = MEMBER_TYPES.includes(body.type) ? body.type : null;
  const branchId = cleanText(body.branchId, 128);
  const pin = typeof body.pin === 'string' ? body.pin : '';

  const errors = {};
  if (fullName.length < 2) errors.fullName = 'Please enter your full name';
  if (!isValidPhone(contact)) errors.contact = 'Enter a valid phone number, e.g. 0244123456';
  if (email && !isValidEmail(email)) errors.email = 'Enter a valid email address';
  if (!type) errors.type = 'Choose a membership type';
  if (!branchId || !/^[A-Za-z0-9_-]+$/.test(branchId)) errors.branchId = 'Choose your branch';
  if (!isValidPin(pin)) errors.pin = 'PIN must be exactly 4 digits';
  if (pin && /^(\d)\1{3}$/.test(pin)) errors.pin = 'Choose a PIN that is harder to guess (not 0000, 1111, …)';
  if (Object.keys(errors).length) throw new HttpError(400, 'Please correct the highlighted fields', { errors });

  const branch = await db.get(`branches/${branchId}`);
  if (!branch) throw new HttpError(400, 'Please choose a valid branch', { errors: { branchId: 'Unknown branch' } });

  const existing = await findMembersByPhone(db, contact);
  if (existing.length) {
    throw new HttpError(409, 'This phone number is already registered. Please log in instead.', { errors: { contact: 'Already registered' } });
  }
  if (email) {
    const byEmail = await db.query('members', [['email', '==', email]], 1);
    if (byEmail.length) throw new HttpError(409, 'This email is already registered.', { errors: { email: 'Already registered' } });
  }

  // Custom fields defined by admins.
  const settings = await db.get('settings/customFields');
  const custom = {};
  const defs = Array.isArray(settings?.fields) ? settings.fields : [];
  const input = body.custom && typeof body.custom === 'object' ? body.custom : {};
  for (const f of defs) {
    if (!f || !isSafeCustomKey(f.key)) continue;
    const val = cleanText(input[f.key], 300);
    if (val) custom[f.key] = val;
  }

  const now = new Date().toISOString();
  const id = randomId();
  const member = {
    ...custom,
    fullName,
    contact,
    email,
    occupation,
    type,
    branchId,
    branchName: cleanText(branch.name, 100),
    address,
    photoUrl: '',
    paymentStatus: false,
    feeAmount: 10,
    approvalStatus: 'pending',
    approvedAt: null,
    approvedBy: null,
    createdAt: now,
    updatedAt: now
  };
  await db.commit([
    { type: 'set', path: `members/${id}`, data: member, mustNotExist: true },
    { type: 'set', path: `memberSecrets/${id}`, data: { pinHash: await hashPin(pin), updatedAt: now } },
    {
      type: 'set',
      path: `notifications/${randomId()}`,
      data: {
        title: 'New Member Registration',
        message: `${fullName} has registered and is awaiting approval.`,
        memberId: id,
        type: 'approval_needed',
        read: false,
        createdAt: now
      }
    }
  ]);
  return json({ ok: true, memberId: id, status: 'pending' }, 201);
}

async function handleLogin({ request, env, db }) {
  const body = await readJson(request);
  const phone = normalizePhone(cleanText(body.phone, 30));
  const pin = typeof body.pin === 'string' ? body.pin : '';
  if (!isValidPhone(phone) || !isValidPin(pin)) {
    throw new HttpError(400, 'Enter your phone number and 4-digit PIN');
  }

  const ipKey = await throttleKey('login-ip', clientIp(request));
  const phoneKey = await throttleKey('login-phone', phone);
  const [ipT, phoneT] = await Promise.all([getThrottle(db, ipKey), getThrottle(db, phoneKey)]);
  if (isLocked(ipT) || isLocked(phoneT)) {
    const until = Math.max(ipT.lockedUntil || 0, phoneT.lockedUntil || 0);
    const mins = Math.max(1, Math.ceil((until - Date.now()) / 60000));
    throw new HttpError(429, `Too many failed attempts. Try again in ${mins} minute${mins === 1 ? '' : 's'}.`);
  }

  const candidates = await findMembersByPhone(db, phone);
  let matched = null;
  let legacy = false;
  let noPin = false;
  for (const m of candidates) {
    const secret = await db.get(`memberSecrets/${m.id}`);
    if (secret?.pinHash) {
      if (await verifyPin(pin, secret.pinHash)) { matched = m; break; }
    } else if (typeof m.pin === 'string' && m.pin) {
      // Legacy plaintext PIN from the old app: verify once, then migrate to a hash.
      if (m.pin === pin) { matched = m; legacy = true; break; }
    } else {
      noPin = true;
    }
  }

  if (!matched) {
    const [p] = await Promise.all([
      recordHit(db, phoneKey, LOGIN_MAX_FAILS),
      recordHit(db, ipKey, IP_MAX_FAILS)
    ]);
    if (noPin && candidates.length === 1) {
      throw new HttpError(401, 'No PIN is set for this account yet. Use "Forgot PIN?" to ask an admin to set one.', { code: 'no_pin' });
    }
    const left = LOGIN_MAX_FAILS - p.count;
    throw new HttpError(
      401,
      left > 0
        ? `Phone number or PIN is incorrect. ${left} attempt${left === 1 ? '' : 's'} left.`
        : 'Too many failed attempts. Try again in 15 minutes.',
      { code: 'invalid_credentials' }
    );
  }

  await clearThrottle(db, phoneKey);
  if (legacy) {
    const now = new Date().toISOString();
    await db.commit([
      { type: 'set', path: `memberSecrets/${matched.id}`, data: { pinHash: await hashPin(pin), updatedAt: now } },
      { type: 'update', path: `members/${matched.id}`, data: { updatedAt: now }, deleteFields: ['pin'], mustExist: true }
    ]);
  }

  if (matched.approvalStatus === 'pending' || !matched.approvalStatus) {
    throw new HttpError(403, 'Your registration is awaiting admin approval. You can log in once it is approved.', { code: 'pending' });
  }
  if (matched.approvalStatus === 'rejected') {
    throw new HttpError(403, 'Your registration was not approved. Please contact the fellowship leadership.', {
      code: 'rejected',
      reason: cleanText(matched.rejectionReason, 300)
    });
  }
  if (matched.approvalStatus !== 'approved') throw new HttpError(403, 'Your account is not active.', { code: 'inactive' });

  const token = await createCustomToken(env, `member_${matched.id}`, { role: 'member', memberId: matched.id });
  return json({ ok: true, token, member: { id: matched.id, fullName: matched.fullName } });
}

async function handlePinResetRequest({ request, db }) {
  const body = await readJson(request);
  const name = cleanText(body.name, 100);
  const phone = normalizePhone(cleanText(body.phone, 30));
  const message = cleanText(body.message, 500);
  if (name.length < 2 || !isValidPhone(phone)) throw new HttpError(400, 'Enter your full name and registered phone number');
  await rateLimit(db, 'reset-ip', clientIp(request), 5, 60 * 60 * 1000);

  // Always answer the same way so the endpoint cannot be used to discover who is a member.
  const generic = json({ ok: true, message: 'If this phone number is registered, an admin will review your request shortly.' });
  const [member] = await findMembersByPhone(db, phone);
  if (!member || member.approvalStatus === 'rejected') return generic;

  const pending = await db.query('pinResetRequests', [['memberId', '==', member.id], ['status', '==', 'pending']], 1);
  if (pending.length) return generic;

  const now = new Date().toISOString();
  await db.commit([
    {
      type: 'set',
      path: `pinResetRequests/${randomId()}`,
      data: {
        memberId: member.id,
        memberName: member.fullName || '',
        memberPhone: member.contact || '',
        requestedBy: name,
        requestedPhone: phone,
        additionalMessage: message,
        status: 'pending',
        createdAt: now,
        updatedAt: now
      }
    },
    {
      type: 'set',
      path: `notifications/${randomId()}`,
      data: {
        title: 'PIN Reset Request',
        message: `${member.fullName} (${member.contact}) has requested a PIN reset.`,
        memberId: member.id,
        type: 'pin_reset_request',
        read: false,
        createdAt: now
      }
    }
  ]);
  return generic;
}

async function handleChangePin({ request, env, db, fetchImpl }) {
  const user = await requireUser(request, env, fetchImpl);
  const body = await readJson(request);
  const member = await requireApprovedMember(db, user);
  const { currentPin, newPin } = body;
  if (!isValidPin(newPin)) throw new HttpError(400, 'New PIN must be exactly 4 digits');
  if (/^(\d)\1{3}$/.test(newPin)) throw new HttpError(400, 'Choose a PIN that is harder to guess');

  const key = await throttleKey('change-pin', member.id);
  const t = await getThrottle(db, key);
  if (isLocked(t)) throw new HttpError(429, 'Too many failed attempts. Try again later.');
  const secret = await db.get(`memberSecrets/${member.id}`);
  const ok = secret?.pinHash ? await verifyPin(currentPin, secret.pinHash) : member.pin === currentPin;
  if (!ok) {
    await recordHit(db, key, LOGIN_MAX_FAILS);
    throw new HttpError(400, 'Your current PIN is incorrect');
  }
  await clearThrottle(db, key);
  const now = new Date().toISOString();
  await db.commit([
    { type: 'set', path: `memberSecrets/${member.id}`, data: { pinHash: await hashPin(newPin), updatedAt: now } },
    { type: 'update', path: `members/${member.id}`, data: { updatedAt: now }, deleteFields: ['pin'], mustExist: true }
  ]);
  return json({ ok: true });
}

async function handleCloudinarySign({ request, env, db, fetchImpl }) {
  const { CLOUDINARY_CLOUD_NAME: cloudName, CLOUDINARY_API_KEY: apiKey, CLOUDINARY_API_SECRET: apiSecret } = env;
  if (!cloudName || !apiKey || !apiSecret) throw new HttpError(503, 'Media uploads are not configured yet');
  const user = await requireUser(request, env, fetchImpl);
  const body = await readJson(request);
  const base = (env.CLOUDINARY_FOLDER || 'myf').replace(/[^A-Za-z0-9_/-]/g, '');

  const params = { timestamp: Math.floor(Date.now() / 1000) };
  if (user.role === 'member') {
    const member = await requireApprovedMember(db, user);
    params.folder = `${base}/members`;
    params.public_id = member.id;
    params.overwrite = 'true';
    params.invalidate = 'true';
  } else {
    const admin = await getAdmin(db, user);
    if (!admin) throw new HttpError(403, 'Not allowed');
    const purpose = ['announcements', 'devotionals', 'members', 'general'].includes(body.purpose) ? body.purpose : 'general';
    params.folder = `${base}/${purpose}`;
    if (purpose === 'members' && typeof body.memberId === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(body.memberId)) {
      params.public_id = body.memberId;
      params.overwrite = 'true';
      params.invalidate = 'true';
    }
  }
  params.allowed_formats = 'jpg,jpeg,png,webp,gif,heic';
  const toSign = Object.keys(params).sort().map(k => `${k}=${params[k]}`).join('&');
  const signature = await sha1Hex(toSign + apiSecret);
  return json({
    ok: true,
    cloudName,
    apiKey,
    signature,
    params,
    uploadUrl: `https://api.cloudinary.com/v1_1/${encodeURIComponent(cloudName)}/image/upload`
  });
}

const routes = {
  'GET /api/health': handleHealth,
  'POST /api/register': handleRegister,
  'POST /api/login': handleLogin,
  'POST /api/pin-reset-request': handlePinResetRequest,
  'POST /api/change-pin': handleChangePin,
  'POST /api/cloudinary/sign': handleCloudinarySign
};

export async function handle(request, env = {}, { fetchImpl = fetch } = {}) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const handler = routes[`${request.method} ${path}`];
  try {
    if (!handler) {
      const known = Object.keys(routes).some(r => r.endsWith(` ${path}`));
      throw new HttpError(known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
    }
    if (request.method !== 'GET') checkOrigin(request, env);
    const db = path === '/api/health' ? null : new Firestore(env, fetchImpl);
    return await handler({ request, env, db, fetchImpl });
  } catch (err) {
    if (err instanceof HttpError) return json({ ok: false, error: err.message, ...err.extra }, err.status);
    if (err instanceof ConfigError) {
      console.error('[api] configuration error:', err.message);
      return json({ ok: false, error: 'The server is not fully configured yet. Please contact the administrator.' }, 503);
    }
    console.error('[api] unexpected error:', err && err.stack || err);
    return json({ ok: false, error: 'Something went wrong. Please try again.' }, 500);
  }
}

/** Cloudflare Pages Functions entry point. */
export async function onRequest(context) {
  return handle(context.request, context.env);
}
