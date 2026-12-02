// HTTP API for the MYF platform, served by Cloudflare Pages Functions at /api/*.
//
// Routes
//   GET  /api/health                 -> which integrations are configured
//   POST /api/register               -> create a pending member (PIN hashed server-side)
//   POST /api/login                  -> verify phone + PIN, return a Firebase custom token
//   POST /api/pin-reset-request      -> ask an admin to reset a forgotten PIN
//   POST /api/change-pin             -> (member) change own PIN
//   POST /api/cloudinary/sign        -> (member/admin) signed Cloudinary upload parameters
//   POST /api/pin-reset/sms          -> text a one-time reset code to a registered phone
//   POST /api/pin-reset/verify       -> check the code and set a new PIN
//   GET  /api/admin/sms/status       -> (admin) is SMS configured + wallet balance
//   POST /api/admin/sms/estimate     -> (admin) recipients/units for a bulk message
//   POST /api/admin/sms/send         -> (admin) send or schedule a bulk message to members
//   POST /api/admin/sms/batch        -> (admin) refresh delivery counts for a sent message
//   POST /api/admin/pin-reset-sms    -> (admin) set a new random PIN and text it to the member
//
// Required secrets / variables (Cloudflare Pages > Settings > Variables and Secrets)
//   FIREBASE_SERVICE_ACCOUNT  (secret)  full JSON of a Firebase service account key
//   FIREBASE_PROJECT_ID       (var)     defaults to methodist-youth-fellowship
//   CLOUDINARY_CLOUD_NAME     (var)
//   CLOUDINARY_API_KEY        (var)
//   CLOUDINARY_API_SECRET     (secret)
//   CLOUDINARY_FOLDER         (var)     defaults to "myf"
//   PROFJERO_SMS_API_KEY      (secret)  ProfJero Connect secret key (pk_live_…)
//   PROFJERO_SMS_SENDER_ID    (var)     approved Sender ID, max 11 characters
//   PROFJERO_SMS_BASE_URL     (var)     optional, defaults to the production API
//   MEMBER_SITE_URL           (var)     optional, link included in PIN SMS (e.g. https://askese-myf-register.pages.dev)

import { Firestore } from './lib/firestore.js';
import { createCustomToken, verifyIdToken, ConfigError, AuthError } from './lib/google.js';
import { hashPin, verifyPin, isValidPin } from './lib/pin.js';
import { sha256Hex, sha1Hex, randomId, safeEqual } from './lib/encoding.js';
import {
  smsConfigured, sendSms, estimateSms, getSmsBalance, getSmsBatch, SmsError, smsPages,
  unknownPlaceholders, renderSms, MAX_SMS_LENGTH, MAX_SMS_RECIPIENTS, SMS_FIELDS
} from './lib/sms.js';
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
    cloudinary: Boolean(env.CLOUDINARY_CLOUD_NAME && env.CLOUDINARY_API_KEY && env.CLOUDINARY_API_SECRET),
    sms: smsConfigured(env)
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
      throw new HttpError(401, 'No PIN is set for this account yet. Tap "Forgot your PIN?" to set one.', { code: 'no_pin' });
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

// ---------- SMS (ProfJero Connect) ----------
const RESET_CODE_TTL_MS = 10 * 60 * 1000;
const RESET_CODE_MAX_ATTEMPTS = 5;
const RESET_CODE_RESEND_MS = 60 * 1000;
const WEAK_PINS = new Set(['1234', '4321', '0123', '9876', '1212', '2580']);

function randomDigits(n) {
  const bytes = crypto.getRandomValues(new Uint32Array(n));
  return Array.from(bytes, b => String(b % 10)).join('');
}

export function generatePin() {
  while (true) {
    const pin = randomDigits(4);
    if (!/^(\d)\1{3}$/.test(pin) && !WEAK_PINS.has(pin)) return pin;
  }
}

function firstName(fullName) {
  return cleanText(fullName, 100).split(/\s+/)[0] || '';
}

function smsHttpError(e) {
  if (e instanceof SmsError) {
    if (e.code === 'not_configured') return new HttpError(503, 'SMS is not set up yet. Ask the administrator to add the ProfJero SMS key.', { code: 'sms_unavailable' });
    console.error('[api] SMS provider error:', e.status, e.code, e.message);
    const status = e.status === 402 ? 402 : e.status === 429 ? 429 : e.status === 400 ? 400 : 502;
    const message = e.status === 402
      ? 'Not enough SMS units. Top up the ProfJero wallet and try again.'
      : e.status === 400 ? `SMS rejected: ${e.message}` : 'The SMS could not be sent right now. Please try again later.';
    return new HttpError(status, message, { code: 'sms_failed' });
  }
  return e;
}

async function requireAdmin(request, env, db, fetchImpl) {
  const user = await requireUser(request, env, fetchImpl);
  const admin = await getAdmin(db, user);
  if (!admin) throw new HttpError(403, 'Admins only');
  if (admin.role === 'branch_admin' && !admin.branchId) throw new HttpError(403, 'Your admin account has no branch assigned');
  return { user, admin };
}

function canManageMember(admin, member) {
  return admin.role === 'super_admin' || (member && member.branchId === admin.branchId);
}

async function handlePinResetSms({ request, env, db, fetchImpl }) {
  const body = await readJson(request);
  const phone = normalizePhone(cleanText(body.phone, 30));
  if (!isValidPhone(phone)) throw new HttpError(400, 'Enter your registered phone number');
  if (!smsConfigured(env)) throw new HttpError(503, 'SMS reset is not available right now. Please ask an admin to reset your PIN.', { code: 'sms_unavailable' });
  await rateLimit(db, 'sms-reset-ip', clientIp(request), 5, 60 * 60 * 1000);
  await rateLimit(db, 'sms-reset-phone', phone, 3, 60 * 60 * 1000);

  // Same answer whether or not the number is registered, so members cannot be discovered.
  const generic = json({ ok: true, message: 'If this number is registered, we have sent a 6-digit code to it by SMS. It expires in 10 minutes.' });
  const candidates = await findMembersByPhone(db, phone);
  const member = candidates.find(m => m.approvalStatus !== 'rejected');
  if (!member || !isValidPhone(normalizePhone(member.contact || ''))) return generic;

  const existing = await db.get(`pinResetCodes/${member.id}`);
  if (existing && Date.now() - Date.parse(existing.createdAt || 0) < RESET_CODE_RESEND_MS) return generic;

  const code = randomDigits(6);
  const now = new Date();
  try {
    await sendSms(env, {
      message: `Your MYF PIN reset code is ${code}. It expires in 10 minutes. If you did not ask for this, ignore this message.`,
      recipients: [normalizePhone(member.contact)],
      idempotencyKey: `myf-otp-${member.id}-${randomId(12)}`
    }, fetchImpl);
  } catch (e) {
    throw smsHttpError(e);
  }
  await db.set(`pinResetCodes/${member.id}`, {
    codeHash: await sha256Hex(`${member.id}:${code}`),
    phone: normalizePhone(member.contact),
    attempts: 0,
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + RESET_CODE_TTL_MS).toISOString()
  });
  return generic;
}

async function handlePinResetVerify({ request, db }) {
  const body = await readJson(request);
  const phone = normalizePhone(cleanText(body.phone, 30));
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  const newPin = body.newPin;
  if (!isValidPhone(phone) || !/^\d{6}$/.test(code)) throw new HttpError(400, 'Enter your phone number and the 6-digit code from the SMS');
  if (!isValidPin(newPin)) throw new HttpError(400, 'New PIN must be exactly 4 digits');
  if (/^(\d)\1{3}$/.test(newPin)) throw new HttpError(400, 'Choose a PIN that is harder to guess');
  await rateLimit(db, 'sms-verify-ip', clientIp(request), 20, 60 * 60 * 1000);

  const invalid = new HttpError(400, 'That code is incorrect or has expired. Request a new code and try again.', { code: 'invalid_code' });
  const candidates = await findMembersByPhone(db, phone);
  for (const member of candidates) {
    const entry = await db.get(`pinResetCodes/${member.id}`);
    if (!entry) continue;
    if (Date.parse(entry.expiresAt) < Date.now() || (entry.attempts || 0) >= RESET_CODE_MAX_ATTEMPTS) {
      await db.commit([{ type: 'delete', path: `pinResetCodes/${member.id}` }]);
      continue;
    }
    if (!safeEqual(await sha256Hex(`${member.id}:${code}`), entry.codeHash)) {
      const attempts = (entry.attempts || 0) + 1;
      await db.commit([attempts >= RESET_CODE_MAX_ATTEMPTS
        ? { type: 'delete', path: `pinResetCodes/${member.id}` }
        : { type: 'update', path: `pinResetCodes/${member.id}`, data: { attempts }, mustExist: true }]);
      throw invalid;
    }
    const now = new Date().toISOString();
    const writes = [
      { type: 'delete', path: `pinResetCodes/${member.id}` },
      { type: 'set', path: `memberSecrets/${member.id}`, data: { pinHash: await hashPin(newPin), updatedAt: now, updatedBy: 'sms-reset' } },
      { type: 'update', path: `members/${member.id}`, data: { updatedAt: now, pinResetAt: now, pinResetBy: 'SMS code' }, deleteFields: ['pin'], mustExist: true }
    ];
    const open = await db.query('pinResetRequests', [['memberId', '==', member.id], ['status', '==', 'pending']], 10);
    for (const r of open) {
      writes.push({ type: 'update', path: `pinResetRequests/${r.id}`, data: { status: 'completed', processedBy: 'Member (SMS code)', processedAt: now, updatedAt: now }, mustExist: true });
    }
    await db.commit(writes);
    await clearThrottle(db, await throttleKey('login-phone', phone));
    return json({ ok: true, approved: member.approvalStatus === 'approved' });
  }
  throw invalid;
}

async function handleAdminPinResetSms({ request, env, db, fetchImpl }) {
  const { admin, user } = await requireAdmin(request, env, db, fetchImpl);
  const body = await readJson(request);
  const memberId = typeof body.memberId === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(body.memberId) ? body.memberId : '';
  const requestId = typeof body.requestId === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(body.requestId) ? body.requestId : '';
  if (!memberId) throw new HttpError(400, 'Missing member');
  const member = await db.get(`members/${memberId}`);
  if (!member) throw new HttpError(404, 'Member not found');
  if (!canManageMember(admin, member)) throw new HttpError(403, 'This member is not in your branch');
  const phone = normalizePhone(member.contact || '');
  if (!isValidPhone(phone)) throw new HttpError(400, 'This member has no valid phone number on record');
  await rateLimit(db, 'admin-pin-sms', user.uid, 60, 60 * 60 * 1000);

  const pin = generatePin();
  const link = env.MEMBER_SITE_URL ? ` at ${String(env.MEMBER_SITE_URL).replace(/\/+$/, '')}/login.html` : '';
  const greeting = firstName(member.fullName) ? `Hello ${firstName(member.fullName)}, your` : 'Your';
  let result;
  try {
    // Text first: if the SMS fails, the member's existing PIN keeps working.
    result = await sendSms(env, {
      message: `${greeting} new MYF login PIN is ${pin}. Log in${link} and change it under My Profile. Never share your PIN.`,
      recipients: [phone],
      idempotencyKey: `myf-pin-${memberId}-${randomId(12)}`
    }, fetchImpl);
  } catch (e) {
    throw smsHttpError(e);
  }
  const now = new Date().toISOString();
  const by = cleanText(admin.email || user.email || 'Admin', 254);
  const writes = [
    { type: 'set', path: `memberSecrets/${memberId}`, data: { pinHash: await hashPin(pin), updatedAt: now, updatedBy: by } },
    { type: 'update', path: `members/${memberId}`, data: { updatedAt: now, pinResetAt: now, pinResetBy: by, pinSentBySms: now }, deleteFields: ['pin'], mustExist: true }
  ];
  if (requestId) {
    writes.push({ type: 'update', path: `pinResetRequests/${requestId}`, data: { status: 'completed', processedBy: by, processedAt: now, updatedAt: now, deliveredBy: 'sms' }, mustExist: true });
  }
  await db.commit(writes);
  return json({ ok: true, phone: `${phone.slice(0, 3)}****${phone.slice(-3)}`, batchId: result?.batch?.id || null });
}

function cleanSmsMessage(v) {
  if (typeof v !== 'string') return '';
  return v.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0009\u000B-\u001F\u007F]/g, '').trim();
}

async function resolveAudience(db, admin, audience) {
  const a = audience && typeof audience === 'object' ? audience : {};
  const scopeBranch = admin.role === 'branch_admin' ? admin.branchId : null;
  let members = [];
  let label = 'All approved members';
  if (a.type === 'members') {
    const ids = [...new Set((Array.isArray(a.memberIds) ? a.memberIds : []).filter(id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)))];
    if (!ids.length) throw new HttpError(400, 'Select at least one member');
    if (ids.length > 1000) throw new HttpError(400, 'Select at most 1,000 members, or send to a whole branch instead');
    for (let i = 0; i < ids.length; i += 50) {
      const docs = await Promise.all(ids.slice(i, i + 50).map(id => db.get(`members/${id}`)));
      members.push(...docs.filter(Boolean));
    }
    members = members.filter(m => m.approvalStatus === 'approved' && (!scopeBranch || m.branchId === scopeBranch));
    label = `${ids.length} selected member${ids.length === 1 ? '' : 's'}`;
  } else {
    const filters = [['approvalStatus', '==', 'approved']];
    const branchId = scopeBranch || (a.type === 'branch' && typeof a.branchId === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(a.branchId) ? a.branchId : null);
    if (a.type === 'branch' && !branchId) throw new HttpError(400, 'Choose a branch');
    if (branchId) filters.push(['branchId', '==', branchId]);
    if (MEMBER_TYPES.includes(a.memberType)) filters.push(['type', '==', a.memberType]);
    members = await db.query('members', filters, MAX_SMS_RECIPIENTS + 1);
    if (branchId) {
      const b = await db.get(`branches/${branchId}`);
      label = `Approved members of ${b?.name || 'branch'}`;
    }
    if (MEMBER_TYPES.includes(a.memberType)) label += ` (${a.memberType})`;
  }
  const seen = new Set();
  const recipients = [];
  let skipped = 0;
  for (const m of members) {
    const phone = normalizePhone(m.contact || '');
    if (!isValidPhone(phone)) { skipped++; continue; }
    if (seen.has(phone)) continue;
    seen.add(phone);
    const name = cleanText(m.fullName, 100) || 'Member';
    recipients.push({ phone, fields: { first_name: firstName(name) || 'Member', name, branch: cleanText(m.branchName, 100) || 'MYF' } });
  }
  if (recipients.length > MAX_SMS_RECIPIENTS) throw new HttpError(400, `At most ${MAX_SMS_RECIPIENTS.toLocaleString()} recipients per message`);
  return { recipients, skipped, label };
}

async function prepareBulkSms(request, env, db, fetchImpl) {
  const ctx = await requireAdmin(request, env, db, fetchImpl);
  const body = await readJson(request);
  const message = cleanSmsMessage(body.message);
  if (!message) throw new HttpError(400, 'Write a message first');
  if (message.length > MAX_SMS_LENGTH) throw new HttpError(400, `Messages can be at most ${MAX_SMS_LENGTH} characters`);
  const unknown = unknownPlaceholders(message);
  if (unknown.length) {
    throw new HttpError(400, `Unknown field${unknown.length === 1 ? '' : 's'}: ${unknown.map(f => `{${f}}`).join(', ')}. You can use ${SMS_FIELDS.map(f => `{${f}}`).join(', ')}.`);
  }
  if (!smsConfigured(env)) throw new HttpError(503, 'SMS is not set up yet. Add the ProfJero SMS key in Cloudflare.', { code: 'sms_unavailable' });
  const audience = await resolveAudience(db, ctx.admin, body.audience);
  if (!audience.recipients.length) throw new HttpError(400, 'No approved members with a valid phone number match this audience');
  return { ...ctx, body, message, audience };
}

async function handleAdminSmsEstimate({ request, env, db, fetchImpl }) {
  const { message, audience } = await prepareBulkSms(request, env, db, fetchImpl);
  let estimate;
  try {
    estimate = await estimateSms(env, { message, recipients: audience.recipients }, fetchImpl);
  } catch (e) {
    throw smsHttpError(e);
  }
  const sample = renderSms(message, audience.recipients[0].fields);
  return json({
    ok: true,
    label: audience.label,
    recipients: audience.recipients.length,
    skipped: audience.skipped,
    units: estimate.units,
    availableUnits: estimate.availableUnits,
    sufficient: estimate.sufficient,
    sample,
    pages: smsPages(sample).pages
  });
}

async function handleAdminSmsSend({ request, env, db, fetchImpl }) {
  const { message, audience, body, admin, user } = await prepareBulkSms(request, env, db, fetchImpl);
  const requestId = typeof body.requestId === 'string' && /^[A-Za-z0-9_-]{8,80}$/.test(body.requestId) ? body.requestId : '';
  if (!requestId) throw new HttpError(400, 'Missing request id');
  let scheduleAt = null;
  if (body.scheduleAt) {
    const t = Date.parse(body.scheduleAt);
    if (!Number.isFinite(t)) throw new HttpError(400, 'Invalid schedule time');
    if (t < Date.now() + 60 * 1000) throw new HttpError(400, 'Schedule time must be at least a minute in the future');
    if (t > Date.now() + 180 * 24 * 60 * 60 * 1000) throw new HttpError(400, 'Schedule time must be within 6 months');
    scheduleAt = new Date(t).toISOString();
  }
  const existing = await db.get(`smsBatches/${requestId}`);
  if (existing) return json({ ok: true, duplicate: true, batch: existing });
  await rateLimit(db, 'admin-bulk-sms', user.uid, 30, 60 * 60 * 1000);

  let result;
  try {
    result = await sendSms(env, { message, recipients: audience.recipients, scheduleAt, idempotencyKey: `myf-bulk-${requestId}` }, fetchImpl);
  } catch (e) {
    throw smsHttpError(e);
  }
  const now = new Date().toISOString();
  const record = {
    message,
    audience: audience.label,
    recipients: audience.recipients.length,
    skipped: audience.skipped,
    scheduled: Boolean(result?.scheduled),
    scheduleAt,
    providerBatchId: result?.batch?.id || null,
    campaignId: result?.campaign?.id || null,
    status: result?.batch?.status || result?.campaign?.status || 'submitted',
    unitsReserved: result?.batch?.totalUnitsReserved ?? result?.campaign?.estimate?.units ?? null,
    unitsCharged: result?.batch?.totalUnitsCharged ?? 0,
    deliveredCount: 0,
    failedCount: 0,
    sentBy: cleanText(admin.email || user.email || 'Admin', 254),
    sentByUid: user.uid,
    branchId: admin.role === 'branch_admin' ? admin.branchId : null,
    createdAt: now,
    updatedAt: now
  };
  await db.set(`smsBatches/${requestId}`, record);
  return json({ ok: true, batch: { id: requestId, ...record } }, 201);
}

async function handleAdminSmsBatch({ request, env, db, fetchImpl }) {
  const { admin } = await requireAdmin(request, env, db, fetchImpl);
  const body = await readJson(request);
  const id = typeof body.id === 'string' && /^[A-Za-z0-9_-]{8,80}$/.test(body.id) ? body.id : '';
  const record = id ? await db.get(`smsBatches/${id}`) : null;
  if (!record) throw new HttpError(404, 'Message not found');
  if (admin.role === 'branch_admin' && record.branchId !== admin.branchId) throw new HttpError(404, 'Message not found');
  if (!record.providerBatchId) return json({ ok: true, batch: record });
  let data;
  try {
    data = await getSmsBatch(env, record.providerBatchId, fetchImpl);
  } catch (e) {
    throw smsHttpError(e);
  }
  const b = data?.batch || {};
  const records = Array.isArray(data?.records) ? data.records : [];
  const update = {
    status: cleanText(b.status, 40) || record.status,
    unitsCharged: Number(b.totalUnitsCharged) || 0,
    deliveredCount: records.length ? records.filter(r => r.status === 'delivered').length : Number(b.deliveredCount) || 0,
    submittedCount: Number(b.submittedCount) || 0,
    failedCount: Number(b.failedCount) || 0,
    updatedAt: new Date().toISOString()
  };
  await db.update(`smsBatches/${id}`, update);
  return json({ ok: true, batch: { ...record, ...update, id } });
}

async function handleAdminSmsStatus({ request, env, db, fetchImpl }) {
  await requireAdmin(request, env, db, fetchImpl);
  if (!smsConfigured(env)) return json({ ok: true, configured: false });
  try {
    const bal = await getSmsBalance(env, fetchImpl);
    return json({ ok: true, configured: true, senderId: env.PROFJERO_SMS_SENDER_ID, availableUnits: bal.availableUnits, lowBalance: Boolean(bal.lowBalance) });
  } catch (e) {
    console.error('[api] SMS balance error:', e.status, e.message);
    return json({ ok: true, configured: true, senderId: env.PROFJERO_SMS_SENDER_ID, availableUnits: null, balanceError: 'Could not read the SMS balance' });
  }
}

const routes = {
  'GET /api/health': handleHealth,
  'POST /api/register': handleRegister,
  'POST /api/login': handleLogin,
  'POST /api/pin-reset-request': handlePinResetRequest,
  'POST /api/change-pin': handleChangePin,
  'POST /api/cloudinary/sign': handleCloudinarySign,
  'POST /api/pin-reset/sms': handlePinResetSms,
  'POST /api/pin-reset/verify': handlePinResetVerify,
  'GET /api/admin/sms/status': handleAdminSmsStatus,
  'POST /api/admin/sms/estimate': handleAdminSmsEstimate,
  'POST /api/admin/sms/send': handleAdminSmsSend,
  'POST /api/admin/sms/batch': handleAdminSmsBatch,
  'POST /api/admin/pin-reset-sms': handleAdminPinResetSms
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
