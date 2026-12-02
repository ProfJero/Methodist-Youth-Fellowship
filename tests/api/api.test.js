// API integration tests against the Firestore emulator. Run with: npm run test:api
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { handle } from '../../shared/api/router.js';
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
  assert.deepEqual([status.body.configured, status.body.senderId, status.body.availableUnits], [true, 'MYF-ASKESE', 1000]);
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
