import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createVerify } from 'node:crypto';

import { hashPin, verifyPin, isValidPin } from '../../shared/api/lib/pin.js';
import { normalizePhone, isValidPhone, phoneVariants, isValidEmail, cleanText, isSafeCustomKey } from '../../shared/api/lib/validate.js';
import { safeEqual, base64url, base64urlToBytes } from '../../shared/api/lib/encoding.js';
import { createCustomToken, verifyIdToken, AuthError, __resetCaches } from '../../shared/api/lib/google.js';
import { toFields, fromFields } from '../../shared/api/lib/firestore.js';
import { serviceAccount, TEST_PROJECT, makeIdToken, fetchWithFakeJwks, decodeJwt, publicKey } from '../helpers/keys.js';

const env = { FIREBASE_SERVICE_ACCOUNT: JSON.stringify(serviceAccount), FIREBASE_PROJECT_ID: TEST_PROJECT };

test('PIN hashing round-trips and never stores the PIN', async () => {
  const h = await hashPin('4829');
  assert.match(h, /^pbkdf2-sha256\$100000\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/);
  assert.ok(!h.includes('4829'));
  assert.equal(await verifyPin('4829', h), true);
  assert.equal(await verifyPin('4828', h), false);
  assert.notEqual(await hashPin('4829'), h, 'salted: same PIN hashes differently');
});

test('PIN validation rejects bad input', async () => {
  for (const bad of ['123', '12345', 'abcd', '12 4', '', null, undefined, 1234]) assert.equal(isValidPin(bad), false);
  await assert.rejects(hashPin('12a4'));
  assert.equal(await verifyPin('1234', 'plaintext'), false);
  assert.equal(await verifyPin('1234', 'pbkdf2-sha256$99999999$AA==$AA=='), false, 'refuses huge iteration counts');
});

test('admin portal ships an identical copy of the PIN library', () => {
  for (const f of ['pin.js', 'encoding.js', 'sms.js', 'schedule.js']) {
    assert.equal(
      readFileSync(new URL(`../../admin/js/${f}`, import.meta.url), 'utf8'),
      readFileSync(new URL(`../../shared/api/lib/${f}`, import.meta.url), 'utf8'),
      `admin/js/${f} is out of sync with shared/api/lib/${f}`
    );
  }
});

test('phone normalisation covers Ghana formats', () => {
  assert.equal(normalizePhone('+233 24 412 3456'), '0244123456');
  assert.equal(normalizePhone('233244123456'), '0244123456');
  assert.equal(normalizePhone('00233244123456'), '0244123456');
  assert.equal(normalizePhone('024-412-3456'), '0244123456');
  assert.equal(normalizePhone('244123456'), '0244123456');
  assert.ok(isValidPhone('0244123456'));
  assert.ok(isValidPhone('+447700900123'));
  assert.ok(!isValidPhone('12345'));
  const v = phoneVariants('+233244123456');
  for (const x of ['0244123456', '+233244123456', '233244123456']) assert.ok(v.includes(x));
});

test('validation helpers', () => {
  assert.ok(isValidEmail('ama@example.com'));
  assert.ok(!isValidEmail('ama@'));
  assert.ok(!isValidEmail('<script>@x.com'));
  assert.equal(cleanText('  hi\u0000there  ', 100), 'hithere');
  assert.equal(cleanText('x'.repeat(500), 10).length, 10);
  assert.ok(isSafeCustomKey('home_district'));
  for (const k of ['approvalStatus', 'pin', 'a.b', '__proto__x$', '']) assert.ok(!isSafeCustomKey(k), k);
});

test('encoding helpers', () => {
  assert.ok(safeEqual('abc', 'abc'));
  assert.ok(!safeEqual('abc', 'abd'));
  assert.ok(!safeEqual('abc', 'ab'));
  assert.deepEqual([...base64urlToBytes(base64url(new Uint8Array([0, 250, 255])))], [0, 250, 255]);
});

test('custom tokens are RS256-signed by the service account with member claims', async () => {
  __resetCaches();
  const token = await createCustomToken(env, 'member_abc', { role: 'member', memberId: 'abc' });
  const { header, payload } = decodeJwt(token);
  assert.equal(header.alg, 'RS256');
  assert.equal(payload.iss, serviceAccount.client_email);
  assert.equal(payload.aud, 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit');
  assert.equal(payload.uid, 'member_abc');
  assert.deepEqual(payload.claims, { role: 'member', memberId: 'abc' });
  assert.ok(payload.exp - payload.iat <= 3600);
  const [h, p, s] = token.split('.');
  const verifier = createVerify('RSA-SHA256');
  verifier.update(`${h}.${p}`);
  assert.ok(verifier.verify(publicKey, Buffer.from(s, 'base64url')));
});

test('ID token verification accepts valid tokens and rejects tampering', async () => {
  __resetCaches();
  const f = fetchWithFakeJwks(async () => { throw new Error('no network'); });
  const good = makeIdToken({ sub: 'uid1', role: 'member', memberId: 'm1' });
  const decoded = await verifyIdToken(env, good, f);
  assert.equal(decoded.uid, 'uid1');
  assert.equal(decoded.memberId, 'm1');

  const [h, p, s] = good.split('.');
  const forged = JSON.parse(Buffer.from(p, 'base64url'));
  forged.memberId = 'someone-else';
  const tampered = `${h}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${s}`;
  await assert.rejects(verifyIdToken(env, tampered, f), AuthError);

  await assert.rejects(verifyIdToken(env, makeIdToken({ sub: 'u' }, { projectId: 'other-project' }), f), AuthError);
  await assert.rejects(verifyIdToken(env, makeIdToken({ sub: 'u' }, { expOffset: -600 }), f), AuthError);
  await assert.rejects(verifyIdToken(env, makeIdToken({ sub: 'u' }, { kid: 'unknown' }), f), AuthError);
  const none = `${Buffer.from(JSON.stringify({ alg: 'none', kid: 'idtoken-kid' })).toString('base64url')}.${p}.`;
  await assert.rejects(verifyIdToken(env, none, f), AuthError);
  await assert.rejects(verifyIdToken(env, 'garbage', f), AuthError);
});

test('Firestore value encoding round-trips', () => {
  const obj = { s: 'x', n: 3, d: 1.5, b: true, z: null, a: [1, 'two'], m: { k: 'v' } };
  assert.deepEqual(fromFields(toFields(obj)), obj);
});

test('SMS page counting follows the provider billing rules', async () => {
  const { smsPages, unknownPlaceholders, renderSms } = await import('../../shared/api/lib/sms.js');
  assert.deepEqual(smsPages(''), { unicode: false, length: 0, pages: 0 });
  assert.equal(smsPages('a'.repeat(160)).pages, 1);
  assert.equal(smsPages('a'.repeat(161)).pages, 2);
  assert.equal(smsPages('a'.repeat(306)).pages, 2);
  assert.equal(smsPages('a'.repeat(307)).pages, 3);
  assert.equal(smsPages('[]').length, 4, 'extension characters count double');
  assert.equal(smsPages('GH₵ 20').unicode, true, 'cedi sign switches to Unicode');
  assert.equal(smsPages('🙏'.repeat(70)).pages, 1);
  assert.equal(smsPages('é'.repeat(71) + '“').pages, 2);
  assert.deepEqual(unknownPlaceholders('Hi {first_name}, {surname|x} {branch} {balance}'), ['surname', 'balance']);
  assert.equal(renderSms('Hi {first_name|friend} of {branch}', { branch: 'Wesley' }), 'Hi friend of Wesley');
});

test('member site ships an identical copy of the rich-text cleaner', () => {
  assert.equal(
    readFileSync(new URL('../../members/assets/richtext.js', import.meta.url), 'utf8'),
    readFileSync(new URL('../../admin/js/richtext.js', import.meta.url), 'utf8')
  );
});

test('admin portal ships an identical copy of the install prompt', () => {
  assert.equal(
    readFileSync(new URL('../../members/assets/install.js', import.meta.url), 'utf8'),
    readFileSync(new URL('../../admin/js/install.js', import.meta.url), 'utf8')
  );
});

test('repeating schedules: next occurrences', async () => {
  const { upcomingOccurrences, occurrenceAt, dayKey, dayStart, addDays } = await import('../../shared/api/lib/schedule.js');
  const iso = ts => ts.map(t => new Date(t).toISOString());
  const start = Date.parse('2026-01-31T08:00:00Z');
  assert.deepEqual(iso(upcomingOccurrences({ startMs: start, repeat: 'monthly' }, { after: Date.parse('2026-01-01T00:00:00Z'), max: 4 })),
    ['2026-01-31T08:00:00.000Z', '2026-02-28T08:00:00.000Z', '2026-03-31T08:00:00.000Z', '2026-04-30T08:00:00.000Z'], '31st clamps to month end');
  assert.equal(new Date(occurrenceAt(Date.parse('2028-02-29T07:00:00Z'), 'yearly', 1)).toISOString(), '2029-02-28T07:00:00.000Z');
  // Christmas every year: from mid-2027, the next one is Dec 2027, even outside a short horizon.
  const xmas = Date.parse('2026-12-25T07:00:00Z');
  assert.deepEqual(iso(upcomingOccurrences({ startMs: xmas, repeat: 'yearly' }, { after: Date.parse('2027-06-01T00:00:00Z'), until: Date.parse('2027-07-01T00:00:00Z') })), ['2027-12-25T07:00:00.000Z']);
  assert.deepEqual(iso(upcomingOccurrences({ startMs: xmas, repeat: 'weekly' }, { after: xmas, until: xmas + 15 * 86400000, max: 10 })), ['2027-01-01T07:00:00.000Z', '2027-01-08T07:00:00.000Z']);
  assert.deepEqual(upcomingOccurrences({ startMs: xmas, repeat: 'daily', endMs: xmas + 86400000 }, { after: xmas + 86400000 }), [], 'ended');
  assert.deepEqual(upcomingOccurrences({ startMs: xmas, repeat: 'none' }, { after: xmas + 1 }), []);
  assert.equal(upcomingOccurrences({ startMs: Date.parse('2020-01-01T00:00:00Z'), repeat: 'daily' }, { after: Date.parse('2026-05-05T12:00:00Z'), max: 1 })[0], Date.parse('2026-05-06T00:00:00Z'), 'fast-forwards far past starts');
  assert.equal(dayKey(Date.parse('2026-12-04T23:59:00Z')), '2026-12-04');
  assert.equal(dayStart('2026-02-30'), NaN);
  assert.equal(addDays('2026-12-31', 1), '2027-01-01');
});

test('other phone numbers typed by an admin', async () => {
  const { parseNumberList } = await import('../../shared/api/lib/sms.js');
  const r = parseNumberList('0244 123 456, Kofi Mensah\n+233201112222; 0201112222\n00447700900123\n12345, Bad\nhello\n244555666');
  assert.deepEqual(r.numbers, [
    { phone: '0244123456', name: 'Kofi Mensah' }, { phone: '0201112222', name: '' }, { phone: '+447700900123', name: '' }, { phone: '0244555666', name: '' }
  ]);
  assert.deepEqual(r.invalid, ['12345', 'Bad', 'hello']);
});

test('data bundles: Ghana number normalising and network detection', async () => {
  const { toDataNumber, networkOf, normalizeNetwork } = await import('../../shared/api/lib/data.js');
  assert.equal(toDataNumber('024 412 3456'), '233244123456');
  assert.equal(toDataNumber('+233 (20) 123-4567'), '233201234567');
  assert.equal(toDataNumber('00233554123456'), '233554123456');
  assert.equal(toDataNumber('244123456'), '233244123456');
  for (const bad of ['', '12345', '0144123456', '+447700900123', null]) assert.equal(toDataNumber(bad), '', String(bad));
  assert.equal(networkOf('0244123456'), 'MTN');
  assert.equal(networkOf('0501234567'), 'Telecel');
  assert.equal(networkOf('0271234567'), 'AirtelTigo');
  assert.equal(networkOf('0301234567'), null);
  assert.equal(normalizeNetwork('AIRTELTIGO'), 'AirtelTigo');
  assert.equal(normalizeNetwork('TELECEL'), 'Telecel');
  assert.equal(normalizeNetwork('Glo'), null);
});
