// API integration tests against the Firestore emulator. Run with: npm run test:api
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { handle, __resetSenderCache, __resetPricingCache, __resetBundleCache, runBackgroundJobs, syncSchedule } from '../../shared/api/router.js';
import { Firestore } from '../../shared/api/lib/firestore.js';
import { verifyPin } from '../../shared/api/lib/pin.js';
import { __resetCaches } from '../../shared/api/lib/google.js';
import { serviceAccount, TEST_PROJECT, makeIdToken, fetchWithFakeJwks, decodeJwt } from '../helpers/keys.js';
import { startFakeSms } from '../helpers/fake-sms.js';

const HOST = process.env.FIRESTORE_EMULATOR_HOST || '127.0.0.1:8080';
const baseEnv = {
  FIRESTORE_EMULATOR_HOST: HOST,
  FIREBASE_PROJECT_ID: TEST_PROJECT,
  FIREBASE_SERVICE_ACCOUNT: JSON.stringify(serviceAccount)
};
const fetchImpl = fetchWithFakeJwks();
const db = new Firestore(baseEnv);

let ipCounter = 0;
function call(path, body, { method = 'POST', env = baseEnv, headers = {}, ip } = {}) {
  const init = {
    method,
    headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip || `10.0.0.${++ipCounter % 250}`, ...headers }
  };
  if (method !== 'GET') init.body = typeof body === 'string' ? body : JSON.stringify(body || {});
  return handle(new Request(`https://myf.example${path}`, init), env, { fetchImpl });
}
async function callJson(...args) {
  const res = await call(...args);
  return { status: res.status, body: await res.json(), headers: res.headers };
}

let sms, smsEnv;
before(async () => { sms = await startFakeSms(); smsEnv = { ...baseEnv, ...sms.env }; });
after(() => sms?.close());

beforeEach(async () => {
  sms?.reset();
  __resetSenderCache();
  __resetPricingCache();
  __resetBundleCache();
  __resetCaches();
  await fetch(`http://${HOST}/emulator/v1/projects/${TEST_PROJECT}/databases/(default)/documents`, { method: 'DELETE' });
  await db.set('branches/b1', { name: 'Ebenezer Society' });
  await db.set('settings/customFields', { fields: [{ key: 'home_district', label: 'Home District', type: 'text' }, { key: 'approvalStatus', label: 'evil', type: 'text' }] });
});

const validReg = (over = {}) => ({
  fullName: 'Ama Mensah', contact: '0244123456', email: 'ama@example.com', type: 'regular',
  branchId: 'b1', occupation: 'Nurse', address: 'Asamankese', pin: '4821',
  custom: { home_district: 'West Akim', approvalStatus: 'approved' }, ...over
});

async function register(over) {
  const r = await callJson('/api/register', validReg(over));
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return r.body.memberId;
}

test('health reports configuration without leaking secrets', async () => {
  const r = await callJson('/api/health', null, { method: 'GET' });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { ok: true, firebase: true, cloudinary: false, sms: false });
  assert.equal(r.headers.get('cache-control'), 'no-store');
});

test('unknown routes and wrong methods', async () => {
  assert.equal((await call('/api/nope', {})).status, 404);
  assert.equal((await call('/api/login', null, { method: 'GET' })).status, 405);
});

test('cross-origin POSTs are blocked', async () => {
  const r = await call('/api/login', { phone: '0244123456', pin: '1234' }, { headers: { origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
  const ok = await call('/api/login', { phone: '0244123456', pin: '1234' }, { headers: { origin: 'https://myf.example' } });
  assert.notEqual(ok.status, 403);
});

test('rejects non-JSON and oversized bodies', async () => {
  assert.equal((await call('/api/login', 'x', { headers: { 'content-type': 'text/plain' } })).status, 415);
  assert.equal((await call('/api/login', '{bad json')).status, 400);
  assert.equal((await call('/api/register', JSON.stringify({ fullName: 'x'.repeat(20000) }))).status, 413);
});

test('register validates input', async () => {
  const r = await callJson('/api/register', validReg({ fullName: 'A', contact: '123', pin: '12', type: 'boss', branchId: '' }));
  assert.equal(r.status, 400);
  for (const f of ['fullName', 'contact', 'pin', 'type', 'branchId']) assert.ok(r.body.errors[f], f);
  const weak = await callJson('/api/register', validReg({ pin: '1111' }));
  assert.equal(weak.status, 400);
  const badBranch = await callJson('/api/register', validReg({ branchId: 'nope' }));
  assert.equal(badBranch.status, 400);
});

test('register stores a pending member with a hashed PIN and no plain text', async () => {
  const id = await register({ contact: '+233 24 412 3456', email: 'AMA@Example.com' });
  const m = await db.get(`members/${id}`);
  assert.equal(m.approvalStatus, 'pending');
  assert.equal(m.contact, '0244123456', 'phone normalised');
  assert.equal(m.email, 'ama@example.com');
  assert.equal(m.branchName, 'Ebenezer Society');
  assert.equal(m.home_district, 'West Akim');
  assert.equal(m.pin, undefined, 'no plain-text PIN on the member document');
  assert.equal(m.paymentStatus, false);
  const secret = await db.get(`memberSecrets/${id}`);
  assert.ok(await verifyPin('4821', secret.pinHash));
  const notes = await db.query('notifications', [['memberId', '==', id]]);
  assert.equal(notes.length, 1);
});

test('register cannot be used to self-approve or inject protected fields', async () => {
  const id = await register({ approvalStatus: 'approved', paymentStatus: true, role: 'super_admin' });
  const m = await db.get(`members/${id}`);
  assert.equal(m.approvalStatus, 'pending');
  assert.equal(m.paymentStatus, false);
  assert.equal(m.role, undefined);
});

test('duplicate phone numbers (any format) and emails are rejected', async () => {
  await register();
  assert.equal((await callJson('/api/register', validReg({ contact: '233244123456', email: '' }))).status, 409);
  assert.equal((await callJson('/api/register', validReg({ contact: '0200000001', email: 'ama@example.com' }))).status, 409);
});

test('login: pending members are told to wait; approved members get a custom token', async () => {
  const id = await register();
  let r = await callJson('/api/login', { phone: '0244123456', pin: '4821' });
  assert.equal(r.status, 403);
  assert.equal(r.body.code, 'pending');
  assert.equal(r.body.token, undefined);

  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  r = await callJson('/api/login', { phone: '+233244123456', pin: '4821' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const { payload } = decodeJwt(r.body.token);
  assert.equal(payload.uid, `member_${id}`);
  assert.deepEqual(payload.claims, { role: 'member', memberId: id });
  assert.equal(r.body.member.fullName, 'Ama Mensah');
  assert.equal(r.body.member.contact, undefined, 'login response does not echo personal data');
});

test('login: rejected members get the reason, not a token', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'rejected', rejectionReason: 'Not a member of this circuit' });
  const r = await callJson('/api/login', { phone: '0244123456', pin: '4821' });
  assert.equal(r.status, 403);
  assert.equal(r.body.code, 'rejected');
  assert.equal(r.body.reason, 'Not a member of this circuit');
});

test('login: wrong PIN and unknown phone look identical; lockout after 5 failures', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  const unknown = await callJson('/api/login', { phone: '0209999999', pin: '4821' }, { ip: '1.1.1.1' });
  assert.equal(unknown.status, 401);
  assert.equal(unknown.body.code, 'invalid_credentials');

  for (let i = 1; i <= 5; i++) {
    const r = await callJson('/api/login', { phone: '0244123456', pin: '0000' }, { ip: '2.2.2.2' });
    assert.equal(r.status, 401);
  }
  const locked = await callJson('/api/login', { phone: '0244123456', pin: '4821' }, { ip: '3.3.3.3' });
  assert.equal(locked.status, 429, 'correct PIN is refused while the account is locked');
  assert.match(locked.body.error, /Try again in \d+ minute/);
});

test('login: legacy plain-text PINs still work once and are migrated to a hash', async () => {
  await db.set('members/legacy1', { fullName: 'Old Timer', contact: '0551234567', approvalStatus: 'approved', pin: '2468' });
  const r = await callJson('/api/login', { phone: '0551234567', pin: '2468' });
  assert.equal(r.status, 200);
  const m = await db.get('members/legacy1');
  assert.equal(m.pin, undefined, 'plain-text PIN removed');
  const secret = await db.get('memberSecrets/legacy1');
  assert.ok(await verifyPin('2468', secret.pinHash));
  assert.equal((await callJson('/api/login', { phone: '0551234567', pin: '2468' })).status, 200, 'hashed PIN works afterwards');
});

test('login: legacy members without any PIN must ask an admin (no self-service PIN setting)', async () => {
  await db.set('members/nopin', { fullName: 'No Pin', contact: '0261234567', approvalStatus: 'approved' });
  const r = await callJson('/api/login', { phone: '0261234567', pin: '1357' });
  assert.equal(r.status, 401);
  assert.equal(r.body.code, 'no_pin');
  assert.equal(await db.get('memberSecrets/nopin'), null);
});

test('PIN reset requests: same answer for members and strangers, no duplicates', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  const a = await callJson('/api/pin-reset-request', { name: 'Ama', phone: '0244123456' });
  const b = await callJson('/api/pin-reset-request', { name: 'Ama', phone: '0244123456' });
  const c = await callJson('/api/pin-reset-request', { name: 'Nobody', phone: '0209999999' });
  for (const r of [a, b, c]) assert.equal(r.status, 200);
  assert.equal(a.body.message, c.body.message);
  const reqs = await db.query('pinResetRequests', [['memberId', '==', id]]);
  assert.equal(reqs.length, 1);
  assert.equal(reqs[0].status, 'pending');
});

test('PIN reset requests are rate limited per IP', async () => {
  let last;
  for (let i = 0; i < 6; i++) last = await callJson('/api/pin-reset-request', { name: 'Spam', phone: '0209999999' }, { ip: '9.9.9.9' });
  assert.equal(last.status, 429);
});

test('change PIN requires a valid member session and the current PIN', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  const token = makeIdToken({ sub: `member_${id}`, role: 'member', memberId: id });
  const auth = { headers: { authorization: `Bearer ${token}` } };

  assert.equal((await call('/api/change-pin', { currentPin: '4821', newPin: '9753' })).status, 401);
  const forged = makeIdToken({ sub: 'member_x', role: 'member', memberId: id }, { projectId: 'someone-else' });
  assert.equal((await call('/api/change-pin', { currentPin: '4821', newPin: '9753' }, { headers: { authorization: `Bearer ${forged}` } })).status, 401);
  assert.equal((await callJson('/api/change-pin', { currentPin: '1111', newPin: '9753' }, auth)).status, 400);
  assert.equal((await callJson('/api/change-pin', { currentPin: '4821', newPin: '9753' }, auth)).status, 200);
  assert.equal((await callJson('/api/login', { phone: '0244123456', pin: '4821' })).status, 401);
  assert.equal((await callJson('/api/login', { phone: '0244123456', pin: '9753' })).status, 200);
});

test('Cloudinary signing: disabled until configured, then scoped per role', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  const memberAuth = { headers: { authorization: `Bearer ${makeIdToken({ sub: `member_${id}`, role: 'member', memberId: id })}` } };
  assert.equal((await call('/api/cloudinary/sign', {}, memberAuth)).status, 503);

  const env = { ...baseEnv, CLOUDINARY_CLOUD_NAME: 'demo', CLOUDINARY_API_KEY: '123', CLOUDINARY_API_SECRET: 'shh' };
  assert.equal((await call('/api/cloudinary/sign', {}, { env })).status, 401, 'requires sign-in');

  const r = await callJson('/api/cloudinary/sign', { purpose: 'announcements' }, { ...memberAuth, env });
  assert.equal(r.status, 200);
  assert.equal(r.body.params.folder, 'myf/members', 'members can only upload their own avatar');
  assert.equal(r.body.params.public_id, id);
  assert.equal(r.body.apiKey, '123');
  assert.equal(JSON.stringify(r.body).includes('shh'), false, 'secret never returned');
  const toSign = Object.keys(r.body.params).sort().map(k => `${k}=${r.body.params[k]}`).join('&');
  assert.equal(r.body.signature, createHash('sha1').update(toSign + 'shh').digest('hex'));

  const stranger = { headers: { authorization: `Bearer ${makeIdToken({ sub: 'random' })}` } };
  assert.equal((await call('/api/cloudinary/sign', {}, { ...stranger, env })).status, 403);

  await db.set('users/admin1', { role: 'branch_admin' });
  const admin = { headers: { authorization: `Bearer ${makeIdToken({ sub: 'admin1', email: 'a@x.com' })}` } };
  const a = await callJson('/api/cloudinary/sign', { purpose: 'announcements' }, { ...admin, env });
  assert.equal(a.status, 200);
  assert.equal(a.body.params.folder, 'myf/announcements');

  await db.update(`members/${id}`, { approvalStatus: 'rejected' });
  assert.equal((await call('/api/cloudinary/sign', {}, { ...memberAuth, env })).status, 403, 'revoked members lose upload access');
});

test('missing server configuration returns a clear 503, not a crash', async () => {
  const r = await callJson('/api/login', { phone: '0244123456', pin: '4821' }, { env: { FIREBASE_PROJECT_ID: TEST_PROJECT } });
  assert.equal(r.status, 503);
  assert.match(r.body.error, /not fully configured/);
});

// ---------- SMS (ProfJero Connect) ----------
const bearer = claims => ({ authorization: `Bearer ${makeIdToken(claims)}` });

test('SMS PIN reset: code is texted, verified once, and sets a new PIN', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });

  const off = await callJson('/api/pin-reset/sms', { phone: '0244123456' });
  assert.equal(off.status, 503, 'clear error when SMS is not configured');
  assert.equal(off.body.code, 'sms_unavailable');

  const unknown = await callJson('/api/pin-reset/sms', { phone: '0209999999' }, { env: smsEnv });
  const r = await callJson('/api/pin-reset/sms', { phone: '+233 24 412 3456' }, { env: smsEnv });
  assert.equal(r.status, 200);
  assert.equal(unknown.body.message, r.body.message, 'same answer for unknown numbers');
  assert.equal(sms.state.sent.length, 1, 'only the registered number gets an SMS');
  const msg = sms.lastTo('0244123456');
  assert.equal(msg.senderId, 'MYF-ASKESE');
  const code = msg.text.match(/\b(\d{6})\b/)[1];

  const stored = await db.get(`pinResetCodes/${id}`);
  assert.ok(stored && !JSON.stringify(stored).includes(code), 'code is stored hashed');

  // Immediate resend is suppressed (no SMS flooding).
  await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  assert.equal(sms.state.sent.length, 1);

  const wrong = await callJson('/api/pin-reset/verify', { phone: '0244123456', code: code === '000000' ? '111111' : '000000', newPin: '3197' }, { env: smsEnv });
  assert.equal(wrong.status, 400);
  assert.equal((await db.get(`pinResetCodes/${id}`)).attempts, 1);
  assert.equal((await callJson('/api/pin-reset/verify', { phone: '0244123456', code, newPin: '1111' })).status, 400, 'weak PIN refused');

  const ok = await callJson('/api/pin-reset/verify', { phone: '0244123456', code, newPin: '3197' });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(await verifyPin('3197', (await db.get(`memberSecrets/${id}`)).pinHash));
  assert.equal(await db.get(`pinResetCodes/${id}`), null, 'code is single-use');
  assert.equal((await callJson('/api/pin-reset/verify', { phone: '0244123456', code, newPin: '3197' })).status, 400);
  assert.equal((await callJson('/api/login', { phone: '0244123456', pin: '3197' })).status, 200);
});

test('SMS PIN reset: codes expire and die after 5 wrong guesses; per-phone limit', async () => {
  const id = await register();
  await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  const code = sms.lastTo('0244123456').text.match(/\b(\d{6})\b/)[1];
  const bad = code === '999999' ? '888888' : '999999';
  for (let i = 0; i < 5; i++) assert.equal((await call('/api/pin-reset/verify', { phone: '0244123456', code: bad, newPin: '3197' })).status, 400);
  assert.equal((await call('/api/pin-reset/verify', { phone: '0244123456', code, newPin: '3197' })).status, 400, 'right code no longer works');

  await db.set(`pinResetCodes/${id}`, { codeHash: 'x', attempts: 0, createdAt: '2020-01-01T00:00:00Z', expiresAt: '2020-01-01T00:10:00Z' });
  assert.equal((await call('/api/pin-reset/verify', { phone: '0244123456', code: '123456', newPin: '3197' })).status, 400);
  assert.equal(await db.get(`pinResetCodes/${id}`), null, 'expired code cleaned up');

  // 3 requests per phone per hour (the first one above counted).
  await db.commit([{ type: 'delete', path: `pinResetCodes/${id}` }]);
  await call('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  await db.commit([{ type: 'delete', path: `pinResetCodes/${id}` }]);
  await call('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  assert.equal((await call('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv })).status, 429);
});

test('SMS PIN reset: provider failure keeps the old PIN', async () => {
  const id = await register();
  sms.state.failNext = 402;
  const r = await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  assert.equal(r.status, 402);
  assert.equal(await db.get(`pinResetCodes/${id}`), null);
});

test('admin SMS endpoints require an admin', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  const member = { headers: bearer({ sub: `member_${id}`, role: 'member', memberId: id }) };
  const stranger = { headers: bearer({ sub: 'random' }) };
  for (const [path, body] of [['/api/admin/sms/estimate', { message: 'Hi' }], ['/api/admin/sms/send', { message: 'Hi', requestId: 'abcdefgh1' }], ['/api/admin/pin-reset-sms', { memberId: id }]]) {
    assert.equal((await call(path, body, { env: smsEnv })).status, 401, path);
    assert.equal((await call(path, body, { ...member, env: smsEnv })).status, 403, path);
    assert.equal((await call(path, body, { ...stranger, env: smsEnv })).status, 403, path);
  }
  assert.equal((await call('/api/admin/sms/status', null, { method: 'GET', ...member, env: smsEnv })).status, 403);
  assert.equal(sms.state.sent.length, 0);
});

test('admin bulk SMS: personalised, approved members only, branch-scoped, idempotent', async () => {
  await db.set('branches/b2', { name: 'Wesley Society' });
  const mk = (id, data) => db.set(`members/${id}`, { type: 'regular', branchId: 'b1', branchName: 'Ebenezer Society', approvalStatus: 'approved', ...data });
  await mk('m1', { fullName: 'Ama Mensah', contact: '0244000001' });
  await mk('m2', { fullName: 'Kofi Asare', contact: '+233244000002', type: 'distant' });
  await mk('m3', { fullName: 'Yaw Wesley', contact: '0244000003', branchId: 'b2', branchName: 'Wesley Society' });
  await mk('m4', { fullName: 'Pending Pat', contact: '0244000004', approvalStatus: 'pending' });
  await mk('m5', { fullName: 'No Phone', contact: '12' });
  await mk('m6', { fullName: 'Ama Duplicate', contact: '0244000001' });
  await db.set('users/super', { role: 'super_admin', email: 'boss@x.com' });
  await db.set('users/badmin', { role: 'branch_admin', email: 'b2@x.com', branchId: 'b2' });
  const superAuth = { headers: bearer({ sub: 'super', email: 'boss@x.com' }), env: smsEnv };
  const branchAuth = { headers: bearer({ sub: 'badmin', email: 'b2@x.com' }), env: smsEnv };

  const status = await callJson('/api/admin/sms/status', null, { method: 'GET', ...superAuth });
  assert.deepEqual([status.body.configured, status.body.defaultSenderId, status.body.availableUnits], [true, 'MYF-ASKESE', 1000]);
  assert.deepEqual(status.body.senderIds, ['MYF-ASKESE', 'MYF-YOUTH'], 'only approved Sender IDs are offered');
  assert.ok(!JSON.stringify(status.body).includes('pk_live'), 'API key never returned');

  const bad = await callJson('/api/admin/sms/estimate', { message: 'Hi {surname}' }, superAuth);
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /\{surname\}/);

  const est = await callJson('/api/admin/sms/estimate', { message: 'Hi {first_name} of {branch}!', audience: { type: 'all' } }, superAuth);
  assert.equal(est.status, 200, JSON.stringify(est.body));
  assert.equal(est.body.recipients, 3, 'approved, valid, de-duplicated numbers only');
  assert.equal(est.body.skipped, 1);
  assert.equal(est.body.units, 3);
  assert.equal(sms.state.sent.length, 0, 'estimate sends nothing');

  const send = await callJson('/api/admin/sms/send', { message: 'Hi {first_name} of {branch}!', audience: { type: 'all' }, requestId: 'req-000001' }, superAuth);
  assert.equal(send.status, 201, JSON.stringify(send.body));
  assert.deepEqual(sms.state.sent.map(s => s.text).sort(), ['Hi Ama of Ebenezer Society!', 'Hi Kofi of Ebenezer Society!', 'Hi Yaw of Wesley Society!']);
  assert.equal((await db.get('smsBatches/req-000001')).recipients, 3);

  const again = await callJson('/api/admin/sms/send', { message: 'Hi {first_name} of {branch}!', audience: { type: 'all' }, requestId: 'req-000001' }, superAuth);
  assert.equal(again.body.duplicate, true);
  assert.equal(sms.state.sent.length, 3, 'double-click does not double-send');

  const refreshed = await callJson('/api/admin/sms/batch', { id: 'req-000001' }, superAuth);
  assert.equal(refreshed.body.batch.deliveredCount, 3);

  // Branch admins only ever reach their own branch, whatever they ask for.
  sms.reset();
  await callJson('/api/admin/sms/send', { message: 'Branch news', audience: { type: 'all' }, requestId: 'req-000002' }, branchAuth);
  await callJson('/api/admin/sms/send', { message: 'Sneaky', audience: { type: 'members', memberIds: ['m1', 'm3'] }, requestId: 'req-000003' }, branchAuth);
  assert.deepEqual(sms.state.sent.map(s => s.to), ['0244000003', '0244000003']);
  assert.equal((await db.get('smsBatches/req-000002')).branchId, 'b2');
  assert.equal((await call('/api/admin/sms/batch', { id: 'req-000001' }, branchAuth)).status, 404);

  // Filters, scheduling, insufficient balance.
  sms.reset();
  const distant = await callJson('/api/admin/sms/estimate', { message: 'x', audience: { type: 'branch', branchId: 'b1', memberType: 'distant' } }, superAuth);
  assert.equal(distant.body.recipients, 1);
  const sched = await callJson('/api/admin/sms/send', { message: 'Later', audience: { type: 'all' }, requestId: 'req-000004', scheduleAt: new Date(Date.now() + 3600e3).toISOString() }, superAuth);
  assert.equal(sched.status, 201);
  assert.equal(sched.body.batch.scheduled, true);
  assert.equal(sms.state.sent.length, 0);
  assert.equal((await call('/api/admin/sms/send', { message: 'Past', requestId: 'req-000005', scheduleAt: '2020-01-01T00:00:00Z' }, superAuth)).status, 400);
  sms.state.balance = 1;
  const poor = await callJson('/api/admin/sms/send', { message: 'Hello', audience: { type: 'all' }, requestId: 'req-000006' }, superAuth);
  assert.equal(poor.status, 402);
  assert.match(poor.body.error, /Top up/);
  assert.equal(await db.get('smsBatches/req-000006'), null);
});

test('admin PIN reset by SMS: admin never sees the PIN; branch scope enforced', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  await db.set('pinResetRequests/r1', { memberId: id, status: 'pending' });
  await db.set('users/super', { role: 'super_admin', email: 'boss@x.com' });
  await db.set('users/other', { role: 'branch_admin', email: 'o@x.com', branchId: 'b9' });

  const denied = await call('/api/admin/pin-reset-sms', { memberId: id }, { headers: bearer({ sub: 'other' }), env: smsEnv });
  assert.equal(denied.status, 403);

  sms.state.failNext = 500;
  assert.equal((await call('/api/admin/pin-reset-sms', { memberId: id }, { headers: bearer({ sub: 'super' }), env: { ...smsEnv, MEMBER_SITE_URL: 'https://members.example' } })).status, 502);
  assert.equal((await callJson('/api/login', { phone: '0244123456', pin: '4821' })).status, 200, 'old PIN still works if the SMS failed');

  const r = await callJson('/api/admin/pin-reset-sms', { memberId: id, requestId: 'r1' }, { headers: bearer({ sub: 'super' }), env: { ...smsEnv, MEMBER_SITE_URL: 'https://members.example' } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(!/\b\d{4}\b/.test(JSON.stringify({ ...r.body, phone: '' })), 'PIN is not returned to the admin');
  const text = sms.lastTo('0244123456').text;
  assert.match(text, /^Hello Ama, your new MYF login PIN is \d{4}\. Log in at https:\/\/members\.example\/login\.html/);
  const pin = text.match(/PIN is (\d{4})/)[1];
  assert.ok(await verifyPin(pin, (await db.get(`memberSecrets/${id}`)).pinHash));
  assert.equal((await db.get('pinResetRequests/r1')).status, 'completed');
  assert.equal((await callJson('/api/login', { phone: '0244123456', pin })).status, 200);
});

// ---------- Sender IDs, templates, registration SMS, reset limit, admin accounts ----------
const AUTH_HOST = process.env.FIREBASE_AUTH_EMULATOR_HOST || '127.0.0.1:9099';
async function superAdminSetup(env = smsEnv) {
  await db.set('users/super', { role: 'super_admin', email: 'boss@x.com' });
  await db.set('users/badmin', { role: 'branch_admin', email: 'b1@x.com', branchId: 'b1' });
  return {
    superAuth: { headers: bearer({ sub: 'super', email: 'boss@x.com' }), env },
    branchAuth: { headers: bearer({ sub: 'badmin', email: 'b1@x.com' }), env }
  };
}
async function allHistory() {
  const res = await fetch(`http://${HOST}/v1/projects/${TEST_PROJECT}/databases/(default)/documents/smsBatches?pageSize=300`, { headers: { authorization: 'Bearer owner' } });
  return ((await res.json()).documents || []).map(d => JSON.stringify(d.fields));
}

test('bulk SMS: admins pick any approved Sender ID; others are refused', async () => {
  await db.set('members/m1', { fullName: 'Ama Mensah', contact: '0244000001', branchId: 'b1', branchName: 'Ebenezer Society', approvalStatus: 'approved', type: 'regular' });
  const { superAuth } = await superAdminSetup();
  const ok = await callJson('/api/admin/sms/send', { message: 'Hi', senderId: 'MYF-YOUTH', requestId: 'req-sender-1' }, superAuth);
  assert.equal(ok.status, 201, JSON.stringify(ok.body));
  assert.equal(sms.state.sent[0].senderId, 'MYF-YOUTH');
  assert.equal((await db.get('smsBatches/req-sender-1')).senderId, 'MYF-YOUTH');
  for (const bad of ['MYF-PENDING', 'EVILBANK']) {
    const r = await callJson('/api/admin/sms/send', { message: 'Hi', senderId: bad, requestId: `req-sender-${bad}` }, superAuth);
    assert.equal(r.status, 400, bad);
    assert.match(r.body.error, /not an approved Sender ID/);
  }
  const est = await callJson('/api/admin/sms/estimate', { message: 'Hi' }, superAuth);
  assert.equal(est.body.senderId, 'MYF-ASKESE', 'default Sender ID');
  assert.equal(sms.state.sent.length, 1);
});

test('SMS templates: any admin can view, only the Super Admin can change, and they are validated', async () => {
  const { superAuth, branchAuth } = await superAdminSetup();
  assert.equal((await call('/api/admin/sms/settings', null, { method: 'GET', env: smsEnv })).status, 401);
  const view = await callJson('/api/admin/sms/settings', null, { method: 'GET', ...branchAuth });
  assert.equal(view.status, 200);
  assert.match(view.body.templates.newPin.text, /\{pin\}/);
  assert.deepEqual(view.body.templates.adminWelcome.required, ['email', 'password']);

  const templates = { newPin: { text: 'Hi {first_name}, PIN {pin}' } };
  assert.equal((await call('/api/admin/sms/settings', { templates }, branchAuth)).status, 403);
  const missing = await callJson('/api/admin/sms/settings', { templates: { newPin: { text: 'Your PIN was reset' } } }, superAuth);
  assert.equal(missing.status, 400);
  assert.match(missing.body.error, /must include \{pin\}/);
  const unknown = await callJson('/api/admin/sms/settings', { templates: { adminWelcome: { text: '{email} {password} {salary}' } } }, superAuth);
  assert.match(unknown.body.error, /unknown field \{salary\}/);
  assert.equal((await call('/api/admin/sms/settings', { defaultSenderId: 'MYF-PENDING' }, superAuth)).status, 400);

  const saved = await callJson('/api/admin/sms/settings', { templates: { ...templates, memberRegistered: { text: 'Welcome {first_name}!', enabled: false } }, defaultSenderId: 'MYF-YOUTH' }, superAuth);
  assert.equal(saved.status, 200, JSON.stringify(saved.body));
  const after = await callJson('/api/admin/sms/settings', null, { method: 'GET', ...superAuth });
  assert.equal(after.body.templates.newPin.text, 'Hi {first_name}, PIN {pin}');
  assert.equal(after.body.templates.memberRegistered.enabled, false);
  assert.equal(after.body.defaultSenderId, 'MYF-YOUTH');

  // Saved template + default sender are used for automatic texts.
  const id = await register();
  assert.equal(sms.state.sent.length, 0, 'registration text was switched off (and this env has no SMS)');
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  await callJson('/api/admin/pin-reset-sms', { memberId: id }, superAuth);
  const text = sms.lastTo('0244123456');
  assert.match(text.text, /^Hi Ama, PIN \d{4}$/);
  assert.equal(text.senderId, 'MYF-YOUTH');
});

test('registration sends a welcome SMS (logged), and SMS trouble never blocks registration', async () => {
  const r = await callJson('/api/register', validReg(), { env: smsEnv });
  assert.equal(r.status, 201);
  assert.equal(r.body.smsSent, true);
  const msg = sms.lastTo('0244123456');
  assert.match(msg.text, /^Hello Ama, thank you for registering with MYF \(Ebenezer Society\)/);
  const hist = await db.query('smsBatches', [['kind', '==', 'memberRegistered']], 5);
  assert.equal(hist.length, 1);
  assert.equal(hist[0].branchId, 'b1');
  assert.match(hist[0].audience, /Ama Mensah \(024\*\*\*\*456\)/);

  sms.state.failNext = 402;
  const r2 = await callJson('/api/register', validReg({ contact: '0244999999', email: 'b@example.com' }), { env: smsEnv });
  assert.equal(r2.status, 201, 'registration succeeds even when the SMS fails');
  assert.equal(r2.body.smsSent, false);
});

test('approval SMS: sent once, only for approved members, within the admin\'s branch', async () => {
  const id = await register();
  await db.set('users/other', { role: 'branch_admin', email: 'o@x.com', branchId: 'b9' });
  const { superAuth } = await superAdminSetup();
  const pending = await callJson('/api/admin/member-approved', { memberIds: [id] }, superAuth);
  assert.equal(pending.body.sent, 0, 'not approved yet');
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  assert.equal((await callJson('/api/admin/member-approved', { memberIds: [id] }, { headers: bearer({ sub: 'other' }), env: smsEnv })).body.sent, 0, 'other branch');
  const ok = await callJson('/api/admin/member-approved', { memberIds: [id] }, superAuth);
  assert.equal(ok.body.sent, 1);
  assert.match(sms.lastTo('0244123456').text, /has been approved/);
  assert.equal((await callJson('/api/admin/member-approved', { memberIds: [id] }, superAuth)).body.sent, 0, 'only once');
});

test('self-service PIN reset is limited to 3; after that an admin request is created instead', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  await db.set(`pinResetUsage/${id}`, { count: 2 });

  // Third (last) self-service reset works.
  await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  const code = sms.lastTo('0244123456').text.match(/\b(\d{6})\b/)[1];
  const ok = await callJson('/api/pin-reset/verify', { phone: '0244123456', code, newPin: '3197' });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.resetsLeft, 0);
  assert.equal((await db.get(`pinResetUsage/${id}`)).count, 3);

  // Fourth: no code; the member is told by SMS and admins get a request.
  sms.reset();
  const r = await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  assert.equal(r.status, 200);
  assert.equal(sms.state.sent.length, 1);
  assert.match(sms.state.sent[0].text, /used all 3 self-service PIN resets/);
  assert.ok(!/\b\d{6}\b/.test(sms.state.sent[0].text), 'no code sent');
  assert.equal(await db.get(`pinResetCodes/${id}`), null);
  const reqs = await db.query('pinResetRequests', [['memberId', '==', id]], 5);
  assert.equal(reqs.length, 1);
  assert.equal(reqs[0].requestedVia, 'self-service-limit');
  assert.equal(reqs[0].status, 'pending');

  // Asking again does not create duplicates or more texts.
  await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  assert.equal(sms.state.sent.length, 1);
  assert.equal((await db.query('pinResetRequests', [['memberId', '==', id]], 5)).length, 1);

  // A code issued earlier cannot be used once the limit is reached.
  await db.set(`pinResetCodes/${id}`, { codeHash: createHash('sha256').update(`${id}:123456`).digest('hex'), attempts: 0, createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 6e5).toISOString() });
  const blocked = await callJson('/api/pin-reset/verify', { phone: '0244123456', code: '123456', newPin: '8642' });
  assert.equal(blocked.status, 403);
  assert.equal(blocked.body.code, 'reset_limit');
  assert.equal((await callJson('/api/login', { phone: '0244123456', pin: '3197' })).status, 200, 'PIN unchanged');

  // Members' own PIN changes do not reset the counter (server-only collection).
  const token = makeIdToken({ sub: `member_${id}`, role: 'member', memberId: id });
  await call('/api/change-pin', { currentPin: '3197', newPin: '9753' }, { headers: { authorization: `Bearer ${token}` } });
  assert.equal((await db.get(`pinResetUsage/${id}`)).count, 3);
});

test('message history never contains PIN codes, PINs or passwords', async () => {
  const id = await register();
  await db.update(`members/${id}`, { approvalStatus: 'approved' });
  const { superAuth } = await superAdminSetup();
  await callJson('/api/pin-reset/sms', { phone: '0244123456' }, { env: smsEnv });
  const code = sms.lastTo('0244123456').text.match(/\b(\d{6})\b/)[1];
  await callJson('/api/admin/pin-reset-sms', { memberId: id }, superAuth);
  const pin = sms.lastTo('0244123456').text.match(/PIN is (\d{4})/)[1];
  const history = await allHistory();
  assert.equal(history.length, 2);
  for (const h of history) {
    assert.ok(!h.includes(code) && !h.includes(`PIN is ${pin}`), h);
    assert.ok(h.includes('****'), 'secret shown masked');
  }
  // Refreshing delivery status copies counts only, never the provider's text.
  const rows = await db.query('smsBatches', [['kind', '==', 'newPin']], 1);
  const refreshed = await callJson('/api/admin/sms/batch', { id: rows[0].id }, superAuth);
  assert.ok(!JSON.stringify(refreshed.body).includes(`PIN is ${pin}`));
});

test('admin accounts: created by the Super Admin with a random password sent by SMS', async () => {
  const env = { ...smsEnv, FIREBASE_AUTH_EMULATOR_HOST: AUTH_HOST };
  await fetch(`http://${AUTH_HOST}/emulator/v1/projects/${TEST_PROJECT}/accounts`, { method: 'DELETE' });
  const { superAuth, branchAuth } = await superAdminSetup(env);
  const signIn = (email, password) => fetch(`http://${AUTH_HOST}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password, returnSecureToken: true })
  }).then(r => r.status);
  const body = { fullName: 'Yaw Darko', email: 'Yaw@Example.com', phone: '0551234567', role: 'branch_admin', branchId: 'b1' };

  assert.equal((await call('/api/admin/admins/create', body, branchAuth)).status, 403, 'branch admins cannot create admins');
  assert.equal((await call('/api/admin/admins/create', body, { env })).status, 401);
  const invalid = await callJson('/api/admin/admins/create', { ...body, email: 'nope', phone: '12', branchId: '' }, superAuth);
  assert.equal(invalid.status, 400);
  assert.deepEqual(Object.keys(invalid.body.errors).sort(), ['branchId', 'email', 'phone']);

  const r = await callJson('/api/admin/admins/create', body, superAuth);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.delivered, 'sms');
  assert.equal(r.body.password, undefined, 'the Super Admin never sees the password');
  const text = sms.lastTo('0551234567').text;
  assert.match(text, /^Hello Yaw, you are now an MYF Branch Admin \(Ebenezer Society\)\. Admin portal: https:\/\/myf\.example Email: yaw@example\.com Password: /);
  const password = text.match(/Password: (\S+)/)[1];
  assert.match(password, /^[A-Za-z0-9]{10}$/);
  assert.equal(await signIn('yaw@example.com', password), 200);
  const user = await db.get(`users/${r.body.uid}`);
  assert.deepEqual([user.role, user.branchId, user.phone, user.email], ['branch_admin', 'b1', '0551234567', 'yaw@example.com']);
  assert.ok((await allHistory()).every(h => !h.includes(password)), 'password masked in history');

  assert.equal((await call('/api/admin/admins/create', body, superAuth)).status, 409, 'duplicate email');

  // Second admin gets a different random password.
  const r2 = await callJson('/api/admin/admins/create', { ...body, email: 'esi@example.com', phone: '0551234568', role: 'super_admin', branchId: '' }, superAuth);
  assert.equal(r2.status, 201);
  assert.notEqual(sms.lastTo('0551234568').text.match(/Password: (\S+)/)[1], password);
  assert.equal((await db.get(`users/${r2.body.uid}`)).branchId, null);

  // Without SMS the password is shown once to the Super Admin instead.
  const noSms = { ...superAuth, env: { ...baseEnv, FIREBASE_AUTH_EMULATOR_HOST: AUTH_HOST } };
  const r3 = await callJson('/api/admin/admins/create', { ...body, email: 'kwame@example.com' }, noSms);
  assert.equal(r3.body.delivered, 'screen');
  assert.equal(await signIn('kwame@example.com', r3.body.password), 200);

  // Password reset by SMS; a failed SMS leaves the old password working.
  sms.state.failNext = 500;
  assert.equal((await call('/api/admin/admins/reset-password', { uid: r.body.uid }, superAuth)).status, 502);
  assert.equal(await signIn('yaw@example.com', password), 200);
  const reset = await callJson('/api/admin/admins/reset-password', { uid: r.body.uid }, superAuth);
  assert.equal(reset.status, 200);
  assert.equal(reset.body.password, undefined);
  const newPassword = sms.lastTo('0551234567').text.match(/New password: (\S+)/)[1];
  assert.equal(await signIn('yaw@example.com', password), 400, 'old password stops working');
  assert.equal(await signIn('yaw@example.com', newPassword), 200);
  assert.equal((await call('/api/admin/admins/reset-password', { uid: 'super' }, superAuth)).status, 400, 'not for yourself');

  // Removing an admin also disables the login.
  assert.equal((await call('/api/admin/admins/remove', { uid: 'super' }, superAuth)).status, 400);
  assert.equal((await call('/api/admin/admins/remove', { uid: r.body.uid }, branchAuth)).status, 403);
  assert.equal((await call('/api/admin/admins/remove', { uid: r.body.uid }, superAuth)).status, 200);
  assert.equal(await db.get(`users/${r.body.uid}`), null);
  assert.equal(await signIn('yaw@example.com', newPassword), 400);
});

// ---------- other numbers, buying units, scheduled & repeating messages ----------
test('bulk SMS to other (non-member) numbers, alone or with members; bad numbers refused', async () => {
  await db.set('members/m1', { fullName: 'Ama Mensah', contact: '0244000001', branchId: 'b1', branchName: 'Ebenezer Society', approvalStatus: 'approved', type: 'regular' });
  const { superAuth, branchAuth } = await superAdminSetup();
  const only = await callJson('/api/admin/sms/send', {
    message: 'Hello {first_name}!', requestId: 'req-num-1',
    audience: { type: 'numbers', numbers: [{ phone: '+233 20 111 2222', name: 'Kwame Nkansah' }, { phone: '0201112222' }, '0551234567'] }
  }, superAuth);
  assert.equal(only.status, 201, JSON.stringify(only.body));
  assert.deepEqual(sms.state.sent.map(x => [x.to, x.text]), [['0201112222', 'Hello Kwame!'], ['0551234567', 'Hello Friend!']], 'normalised, de-duplicated, personalised');
  assert.equal((await db.get('smsBatches/req-num-1')).audience, '2 other numbers');

  sms.reset();
  const mixed = await callJson('/api/admin/sms/send', { message: 'News', requestId: 'req-num-2', audience: { type: 'all', numbers: ['0244000001', '0209999999'] } }, branchAuth);
  assert.equal(mixed.status, 201, JSON.stringify(mixed.body));
  assert.deepEqual(sms.state.sent.map(x => x.to).sort(), ['0209999999', '0244000001'], 'a member typed again is not texted twice');
  assert.match((await db.get('smsBatches/req-num-2')).audience, /\+ 1 other number$/);

  for (const numbers of [['12345'], ['not a number'], []]) {
    const r = await callJson('/api/admin/sms/estimate', { message: 'x', audience: { type: 'numbers', numbers } }, superAuth);
    assert.equal(r.status, 400, JSON.stringify(numbers));
  }
  const tooMany = await call('/api/admin/sms/estimate', { message: 'x', audience: { type: 'numbers', numbers: Array.from({ length: 1001 }, (_, i) => `024${String(i).padStart(7, '0')}`) } }, superAuth);
  assert.equal(tooMany.status, 400);
});

test('buy SMS: packages and custom amounts, checkout link, status re-check, scoped history', async () => {
  const { superAuth, branchAuth } = await superAdminSetup({ ...smsEnv, ADMIN_SITE_URL: 'https://admin.example' });
  assert.equal((await call('/api/admin/sms/pricing', null, { method: 'GET', env: smsEnv })).status, 401);
  const pricing = await callJson('/api/admin/sms/pricing', null, { method: 'GET', ...superAuth });
  assert.equal(pricing.status, 200);
  assert.deepEqual(pricing.body.packages.map(p => p.name), ['Starter', 'Basic'], 'inactive packages hidden, ordered');
  assert.equal(pricing.body.minUnits, 50);

  const buy = await callJson('/api/admin/sms/buy', { packageId: 'pkgStarter', requestId: 'buy-000001', method: 'mobile_money' }, superAuth);
  assert.equal(buy.status, 201, JSON.stringify(buy.body));
  assert.match(buy.body.checkoutUrl, /^https:\/\/checkout\.example\.test\//);
  assert.deepEqual(sms.state.paymentRequests[0], { packageId: 'pkgStarter', email: 'boss@x.com', method: 'mobile_money', callbackUrl: 'https://admin.example/?tab=sms&payment=return' });
  const ref = buy.body.payment.reference;
  assert.equal((await db.get(`smsPayments/${ref}`)).status, 'pending');

  const again = await callJson('/api/admin/sms/buy', { packageId: 'pkgStarter', requestId: 'buy-000001' }, superAuth);
  assert.equal(again.body.payment.reference, ref, 'double-click starts one payment');
  assert.equal(sms.state.payments.size, 1);

  for (const [body, re] of [[{ packageId: 'pkgOld' }, /no longer available/], [{ units: 10 }, /between 50/], [{ units: 60.5 }, /whole number/], [{ units: 100, email: 'bad' }, /email/]]) {
    const r = await callJson('/api/admin/sms/buy', { ...body, requestId: `buy-bad-${Math.random().toString(36).slice(2, 10)}` }, superAuth);
    assert.equal(r.status, 400, JSON.stringify(body));
    assert.match(r.body.error, re);
  }
  const custom = await callJson('/api/admin/sms/buy', { units: 250, email: 'treasurer@example.com', requestId: 'buy-000002' }, branchAuth);
  assert.equal(custom.status, 201);
  assert.equal(custom.body.payment.amountGhs, 15);

  sms.pay(ref);
  const st = await callJson('/api/admin/sms/payment', { reference: ref }, superAuth);
  assert.equal(st.body.payment.status, 'success');
  assert.equal(st.body.payment.checkoutUrl, null);
  assert.equal((await call('/api/admin/sms/payment', { reference: ref }, branchAuth)).status, 404, 'branch admins only see their own');

  const all = await callJson('/api/admin/sms/payments', null, { method: 'GET', ...superAuth });
  assert.equal(all.body.payments.length, 2);
  const mine = await callJson('/api/admin/sms/payments', null, { method: 'GET', ...branchAuth });
  assert.deepEqual(mine.body.payments.map(p => p.units), [250]);
  assert.ok(!JSON.stringify(all.body).includes('pk_live'));
});

test('scheduled repeating SMS: books upcoming sends, edits re-book, pause/resume, delete cancels', async () => {
  await db.set('members/m1', { fullName: 'Ama Mensah', contact: '0244000001', branchId: 'b1', branchName: 'Ebenezer Society', approvalStatus: 'approved', type: 'regular' });
  await db.set('branches/b2', { name: 'Wesley Society' });
  await db.set('members/m2', { fullName: 'Yaw Wesley', contact: '0244000003', branchId: 'b2', branchName: 'Wesley Society', approvalStatus: 'approved', type: 'regular' });
  const { superAuth, branchAuth } = await superAdminSetup();
  const day = 86400000;
  const start = new Date(Date.now() + 2 * day);
  start.setUTCSeconds(0, 0);

  const bad = await callJson('/api/admin/sms/schedules/save', { name: 'X', message: 'Hi', repeat: 'none', startAt: '2020-01-01T08:00:00Z' }, superAuth);
  assert.equal(bad.status, 400);
  assert.equal((await callJson('/api/admin/sms/schedules/save', { name: 'X', message: 'Hi', repeat: 'hourly', startAt: start.toISOString() }, superAuth)).status, 400);

  const weekly = await callJson('/api/admin/sms/schedules/save', {
    name: 'Youth Week reminder', message: 'Hi {first_name}, Youth Week continues!', repeat: 'weekly', startAt: start.toISOString(),
    senderId: 'MYF-YOUTH', audience: { type: 'all', numbers: ['0209999999'] }
  }, superAuth);
  assert.equal(weekly.status, 201, JSON.stringify(weekly.body));
  const s = weekly.body.schedule;
  assert.equal(s.bookings.length, 5, 'next 5 weeks booked with the provider');
  assert.equal(s.nextAt, start.toISOString());
  assert.equal(sms.state.sent.length, 0, 'nothing sent now');
  assert.equal(sms.state.campaigns.size, 5);
  const first = [...sms.state.campaigns.values()][0];
  assert.deepEqual([first.nextRunAt, first.senderId, first.recipients.sort()], [start.toISOString(), 'MYF-YOUTH', ['0209999999', '0244000001', '0244000003']]);
  assert.ok(!('scope' in s) && !('regen' in s));
  assert.equal((await db.get(`smsBatches/sch-${s.id}-v1-${start.getTime()}`)).status, 'scheduled', 'shows in history');

  // Syncing again books nothing new (no duplicates).
  await syncSchedule({ env: smsEnv, db, fetchImpl }, await db.get(`smsSchedules/${s.id}`));
  assert.equal(sms.state.campaigns.size, 5);

  // A yearly greeting books only the next occurrence, however far away.
  const xmas = await callJson('/api/admin/sms/schedules/save', { name: 'Christmas', message: 'Merry Christmas {first_name}!', repeat: 'yearly', startAt: new Date(Date.now() + 200 * day).toISOString() }, superAuth);
  assert.equal(xmas.body.schedule.bookings.length, 1);

  // Edit: old bookings are cancelled and new ones made.
  const edited = await callJson('/api/admin/sms/schedules/save', { id: s.id, name: 'Youth Week reminder', message: 'Updated', repeat: 'daily', startAt: start.toISOString(), endAt: new Date(start.getTime() + 2 * day).toISOString() }, superAuth);
  assert.equal(edited.status, 200, JSON.stringify(edited.body));
  assert.equal(edited.body.schedule.bookings.length, 3, 'daily until the end date');
  assert.equal([...sms.state.campaigns.values()].filter(c => c.status === 'cancelled').length, 5);
  assert.equal((await db.get(`smsBatches/sch-${s.id}-v1-${start.getTime()}`)).status, 'cancelled');

  // Pause cancels bookings; resume books again.
  const paused = await callJson('/api/admin/sms/schedules/toggle', { id: s.id, active: false }, superAuth);
  assert.equal(paused.body.schedule.bookings.length, 0);
  assert.equal([...sms.state.campaigns.values()].filter(c => c.status === 'scheduled').length, 1, 'only Christmas left');
  const resumed = await callJson('/api/admin/sms/schedules/toggle', { id: s.id, active: true }, superAuth);
  assert.equal(resumed.body.schedule.bookings.length, 3);

  // Branch admins: only their own branch's schedules and members.
  const own = await callJson('/api/admin/sms/schedules/save', { name: 'Branch', message: 'Hi', repeat: 'monthly', startAt: start.toISOString(), audience: { type: 'all' } }, branchAuth);
  assert.equal(own.status, 201);
  const ownCamp = [...sms.state.campaigns.values()].find(c => c.message === 'Hi');
  assert.deepEqual(ownCamp.recipients, ['0244000001']);
  const list = await callJson('/api/admin/sms/schedules', null, { method: 'GET', ...branchAuth });
  assert.deepEqual(list.body.schedules.map(x => x.name), ['Branch']);
  assert.equal((await call('/api/admin/sms/schedules/delete', { id: s.id }, branchAuth)).status, 404);
  assert.equal((await callJson('/api/admin/sms/schedules', null, { method: 'GET', ...superAuth })).body.schedules.length, 3);

  // Time passes: sent bookings are counted and the next ones are booked.
  const later = Date.now() + start.getTime() - Date.now() + 1.5 * day;
  const synced = await syncSchedule({ env: smsEnv, db, fetchImpl }, await db.get(`smsSchedules/${s.id}`), later);
  assert.equal(synced.sentCount, 2);
  assert.equal(synced.bookings.length, 1);

  const del = await callJson('/api/admin/sms/schedules/delete', { id: s.id }, superAuth);
  assert.equal(del.status, 200);
  assert.equal(await db.get(`smsSchedules/${s.id}`), null);
});

test('background job: older content gets a publish time, active schedules are topped up', async () => {
  await db.set('announcements/old', { title: 'Old', createdAt: '2026-01-02T10:00:00.000Z' });
  await db.set('announcements/draft', { title: 'Draft', createdAt: '2026-01-02T10:00:00.000Z', published: false });
  await db.set('announcements/new', { title: 'New', publishAt: new Date('2026-03-01T00:00:00Z') });
  await db.set('devotionals/d1', { verse: 'v', date: '2026-02-03T00:00:00.000Z' });
  await runBackgroundJobs(smsEnv, fetchImpl);
  assert.equal(Date.parse((await db.get('announcements/old')).publishAt), Date.parse('2026-01-02T10:00:00Z'));
  assert.equal((await db.get('announcements/draft')).publishAt, null);
  assert.equal(Date.parse((await db.get('announcements/new')).publishAt), Date.parse('2026-03-01T00:00:00Z'), 'untouched');
  const d = await db.get('devotionals/d1');
  assert.equal(d.day, '2026-02-03');
  assert.ok((await db.get('smsSettings/jobs')).contentMigratedV1);
});

test('data bundles: public catalogue, member orders, network checks, status refresh', async () => {
  await db.set('members/m1', { fullName: 'Ama Mensah', contact: '0244000001', email: 'ama@example.com', branchId: 'b1', approvalStatus: 'approved', type: 'regular' });
  await db.set('members/m2', { fullName: 'Kofi Pending', contact: '0244000002', branchId: 'b1', approvalStatus: 'pending', type: 'regular' });
  await db.set('members/m3', { fullName: 'Esi Other', contact: '0244000003', branchId: 'b1', approvalStatus: 'approved', type: 'regular' });
  const env = { ...baseEnv, PROFJERO_SMS_BASE_URL: sms.url }; // no API key needed for data
  const auth = id => ({ env, headers: { authorization: `Bearer ${makeIdToken({ sub: `member_${id}`, role: 'member', memberId: id })}` } });

  const cat = await callJson('/api/data/bundles', {}, { env });
  assert.equal(cat.status, 200, JSON.stringify(cat.body));
  assert.deepEqual(cat.body.bundles.map(b => b.id), ['bMtn1', 'bMtn2', 'bAt1', 'bTel10'], 'bad ids dropped, ordered');
  assert.deepEqual(cat.body.networks, ['MTN', 'Telecel', 'AirtelTigo']);
  assert.deepEqual(cat.body.bundles[2], { id: 'bAt1', network: 'AirtelTigo', size: '1GB', label: 'AIRTELTIGO 1GB Data', priceGhs: 4.8 });

  assert.equal((await call('/api/data/buy', { bundleId: 'bMtn1', recipient: '0244000001', requestId: 'data-0000001' }, { env })).status, 401);
  assert.equal((await call('/api/data/buy', { bundleId: 'bMtn1', recipient: '0244000001', requestId: 'data-0000001' }, auth('m2'))).status, 403, 'pending members cannot buy');
  const adminToken = { env, headers: { authorization: `Bearer ${makeIdToken({ sub: 'admin1' })}` } };
  assert.equal((await call('/api/data/buy', { bundleId: 'bMtn1', recipient: '0244000001', requestId: 'data-0000001' }, adminToken)).status, 403);

  const bad = [
    [{ bundleId: 'bMtn1', recipient: '12345', requestId: 'data-bad0001' }, /valid Ghana mobile/],
    [{ bundleId: 'nope', recipient: '0244000001', requestId: 'data-bad0002' }, /no longer available/],
    [{ bundleId: 'bTel10', recipient: '0244000001', requestId: 'data-bad0003' }, /looks like a MTN number/],
    [{ bundleId: 'bMtn1', recipient: '0244000001' }, /request id/]
  ];
  for (const [body, re] of bad) {
    const r = await callJson('/api/data/buy', body, auth('m1'));
    assert.equal(r.status, 400, JSON.stringify(body));
    assert.match(r.body.error, re);
  }
  assert.equal(sms.state.dataRequests.length, 0, 'nothing reached the provider');

  const buy = await callJson('/api/data/buy', { bundleId: 'bMtn2', recipient: '+233 24 400 0001', requestId: 'data-0000001', method: 'card' }, auth('m1'));
  assert.equal(buy.status, 201, JSON.stringify(buy.body));
  assert.deepEqual(sms.state.dataRequests[0], { bundleId: 'bMtn2', recipientNumber: '233244000001', method: 'card', email: 'ama@example.com' });
  assert.equal(buy.body.accessCode, 'ac_dord_test1');
  assert.match(buy.body.checkoutUrl, /^https:\/\/checkout\.example\.test\//);
  assert.equal(buy.body.order.amountGhs, 9.6);
  assert.equal(buy.body.order.orderStatus, 'pending_payment');
  const id = buy.body.order.id;
  const stored = await db.get(`dataOrders/${id}`);
  assert.equal(stored.memberId, 'm1');
  assert.equal(stored.recipientNumber, '233244000001');

  const again = await callJson('/api/data/buy', { bundleId: 'bMtn2', recipient: '0244000001', requestId: 'data-0000001', method: 'card' }, auth('m1'));
  assert.equal(again.body.order.id, id, 'double-click starts one order');
  assert.equal(sms.state.dataOrders.size, 1);

  const ported = await callJson('/api/data/buy', { bundleId: 'bTel10', recipient: '0244000001', requestId: 'data-0000002', ported: true }, auth('m1'));
  assert.equal(ported.status, 201, 'ported numbers are allowed when ticked');
  assert.equal(sms.state.dataRequests[1].method, 'mobile_money');

  assert.equal((await call('/api/data/order', { orderId: id }, auth('m3'))).status, 404, 'members only see their own orders');
  sms.dataStatus(id, 'processing');
  let st = await callJson('/api/data/order', { orderId: id }, auth('m1'));
  assert.equal(st.body.order.paymentStatus, 'paid');
  assert.equal(st.body.order.checkoutUrl, null);
  sms.dataStatus(id, 'delivered');
  st = await callJson('/api/data/order', { orderId: id }, auth('m1'));
  assert.equal(st.body.order.orderStatus, 'delivered');
  assert.equal((await db.get(`dataOrders/${id}`)).orderStatus, 'delivered');

  const mine = await callJson('/api/data/orders', {}, auth('m1'));
  assert.deepEqual(mine.body.orders.map(o => o.bundleId).sort(), ['bMtn2', 'bTel10']);
  assert.equal((await callJson('/api/data/orders', {}, auth('m3'))).body.orders.length, 0);

  sms.state.dataCheckoutEnabled = false;
  __resetBundleCache();
  const paused = await callJson('/api/data/buy', { bundleId: 'bMtn1', recipient: '0244000001', requestId: 'data-0000003' }, auth('m1'));
  assert.equal(paused.status, 503);
  assert.match(paused.body.error, /Paused for maintenance/);
});
