// Browser tests for the member site and the admin portal. Run with: npm run test:e2e
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { startServer, newPage, resetEmulators, seed, db, fillPin, createAdmin, sms } from './harness.js';
import { verifyPin } from '../../shared/api/lib/pin.js';

const { chromium } = createRequire(import.meta.url)('playwright');
const SHOTS = process.env.E2E_SCREENSHOTS || '';
if (SHOTS) mkdirSync(SHOTS, { recursive: true });
const shot = (page, name, full = true) => SHOTS ? page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: full }) : null;

let browser, members, admin;
before(async () => {
  browser = await chromium.launch();
  members = await startServer('members');
  admin = await startServer('admin');
});
after(async () => {
  await browser?.close();
  members?.workerd?.child.stop();
  admin?.workerd?.child.stop();
  members?.server.close();
  admin?.server.close();
  sms.close();
});
beforeEach(async () => { sms.reset(); await resetEmulators(); await seed(); });

async function loginAs(page, phone, pin, next = '') {
  await page.goto(`${members.url}/login.html${next}`);
  await page.fill('#phone', phone);
  await fillPin(page, 'pin', pin);
  await page.click('#loginBtn');
}

test('visitors can read announcements and the devotion on the home page', async () => {
  const page = await newPage(browser);
  await page.goto(`${members.url}/index.html`);
  await page.waitForSelector('text=Youth Rally on Saturday');
  await page.waitForSelector('text=I can do all things through Christ.');
  assert.ok(await page.isVisible('text=Become a member'));
  assert.ok(await page.isVisible('#quoteText'));
  const html = await page.content();
  assert.ok(!html.includes('Kofi Boateng'), 'no member data on the public page');
  await shot(page, 'home-desktop');
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('visitors see a locked community page and no member data is fetched', async () => {
  const page = await newPage(browser);
  const firestoreCalls = [];
  page.on('request', r => { if (r.url().includes('8080') && r.postData()?.includes('members')) firestoreCalls.push(r.url()); });
  await page.goto(`${members.url}/directory.html`);
  await page.waitForSelector('text=Members only');
  const html = await page.content();
  for (const name of ['Kofi Boateng', 'Esi Owusu', '0201112222']) assert.ok(!html.includes(name), name);
  assert.equal(firestoreCalls.length, 0);
  await shot(page, 'directory-locked');
  await page.context().close();
});

test('even a hand-crafted Firestore query from a visitor is denied', async () => {
  const page = await newPage(browser);
  await page.goto(`${members.url}/index.html`);
  await page.waitForSelector('text=Youth Rally on Saturday');
  const result = await page.evaluate(async () => {
    const { db } = await import('/assets/core.js');
    const fs = await import('https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js');
    try {
      const snap = await fs.getDocs(fs.collection(db, 'members'));
      return `leaked ${snap.size}`;
    } catch (e) { return e.code; }
  });
  assert.equal(result, 'permission-denied');
  await page.context().close();
});

test('registration creates a pending member; login waits for approval', async () => {
  const page = await newPage(browser);
  await page.goto(`${members.url}/register.html`);
  await page.waitForSelector('#branchId option[value="b2"]', { state: 'attached' });
  await page.click('#submitBtn');
  assert.ok(await page.isVisible('[data-field="fullName"].invalid'), 'client-side validation');

  await page.fill('#fullName', 'Abena Asante');
  await page.fill('#contact', '024 555 1234');
  await page.fill('#email', 'abena@example.com');
  await page.selectOption('#branchId', 'b2');
  await page.fill('#occupation', 'Student');
  await page.fill('#custom_home_district', 'West Akim');
  await fillPin(page, 'pin', '4826');
  await fillPin(page, 'cpin', '4826');
  await shot(page, 'register-filled');
  await page.click('#submitBtn');
  await page.waitForSelector('text=awaiting admin approval');
  await page.waitForSelector('text=We have also sent you a confirmation text');
  assert.match(sms.lastTo('0245551234').text, /^Hello Abena, thank you for registering with MYF \(Wesley Society\)/);

  const [m] = await db.query('members', [['contact', '==', '0245551234']]);
  assert.equal(m.fullName, 'Abena Asante');
  assert.equal(m.approvalStatus, 'pending');
  assert.equal(m.home_district, 'West Akim');
  assert.equal(m.pin, undefined);

  await loginAs(page, '0245551234', '4826');
  await page.waitForSelector('text=Awaiting approval');
  assert.ok(page.url().includes('login.html'));
  await page.context().close();
});

test('approved member: directory, profile modal, XSS-safe rendering, chat, logout', async () => {
  const page = await newPage(browser);
  await loginAs(page, '0201112222', '0000');
  await page.waitForSelector('text=Phone number or PIN is incorrect');

  await loginAs(page, '0201112222', '2580');
  await page.waitForURL(/directory\.html/);
  await page.waitForSelector('.member-card');
  const names = await page.$$eval('.member-name', els => els.map(e => e.textContent.trim()));
  assert.ok(names.some(n => n.startsWith('Esi Owusu')));
  assert.ok(!names.some(n => n.includes('Pending Person')), 'pending registrations are hidden');
  assert.equal(await page.evaluate(() => window.__xss), undefined, 'stored XSS payload did not execute');
  assert.ok(names.some(n => n.includes('<img src=x')), 'payload rendered as text');

  await page.fill('#search', 'bank');
  await page.waitForFunction(() => document.querySelectorAll('.member-card').length === 1);
  await shot(page, 'directory-member');
  await page.click('.member-card');
  await page.waitForSelector('.modal >> text=Member profile');
  await page.click('#profileChat');
  await page.waitForSelector('#chatPanel.open');
  await page.fill('#chatInput', 'Hello Esi, see you at the rally!');
  await page.press('#chatInput', 'Enter');
  await page.waitForSelector('.msg.sent >> text=Hello Esi');
  await shot(page, 'chat-open', false);

  // The UI shows the message optimistically; wait for the write to reach the database.
  let stored = 0;
  for (let i = 0; i < 40 && stored !== 1; i++) {
    const res = await fetch(`http://${process.env.FIRESTORE_EMULATOR_HOST || '127.0.0.1:8080'}/v1/projects/methodist-youth-fellowship/databases/(default)/documents/chats/esi_kofi/messages`, { headers: { authorization: 'Bearer owner' } });
    stored = (await res.json()).documents?.length || 0;
    if (stored !== 1) await new Promise(r => setTimeout(r, 250));
  }
  assert.equal(stored, 1);

  await page.click('#closeChat');
  await page.click('.main-nav [data-logout]');
  await page.waitForURL(/index\.html/);
  await page.goto(`${members.url}/directory.html`);
  await page.waitForSelector('text=Members only');
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('member can edit profile and change PIN', async () => {
  const page = await newPage(browser);
  await loginAs(page, '0203334444', '1357', '?next=profile.html');
  await page.waitForURL(/profile\.html/);
  await page.waitForSelector('#profileForm');
  await page.fill('#occupation', 'Accountant');
  await page.fill('#custom_home_district', 'Asamankese');
  await page.click('#saveBtn');
  await page.waitForSelector('text=Profile saved');
  const esi = await db.get('members/esi');
  assert.equal(esi.occupation, 'Accountant');
  assert.equal(esi.home_district, 'Asamankese');
  await shot(page, 'profile');

  await page.click('#changePinBtn');
  await fillPin(page, 'cur', '1357');
  await fillPin(page, 'new', '8642');
  await fillPin(page, 'cnf', '8642');
  await page.click('#pinSave');
  await page.waitForSelector(':text("Your PIN has been changed"), #pinErr:not([hidden])');
  assert.equal(await page.$('#pinErr:not([hidden])'), null, await page.textContent('#pinErr').catch(() => ''));
  const secret = await db.get('memberSecrets/esi');
  assert.ok(await verifyPin('8642', secret.pinHash));
  await page.context().close();
});

test('mobile layout: bottom tab bar and no horizontal scrolling', async () => {
  const page = await newPage(browser, { mobile: true });
  for (const p of ['index.html', 'register.html', 'login.html', 'directory.html']) {
    await page.goto(`${members.url}/${p}`);
    await page.waitForSelector('.tabbar a');
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 0, `${p} overflows by ${overflow}px`);
  }
  await page.goto(`${members.url}/index.html`);
  await page.waitForSelector('text=Youth Rally on Saturday');
  await shot(page, 'home-mobile');
  await page.context().close();
});

test('admin: random accounts are refused; super admin resets a PIN without ever storing it in plain text', async () => {
  await createAdmin('random@example.com', 'password123', null);
  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });

  const page = await newPage(browser);
  page.on('dialog', d => d.accept());
  await page.goto(`${admin.url}/index.html`);
  await page.fill('#loginEmail', 'random@example.com');
  await page.fill('#loginPassword', 'password123');
  await page.click('#loginBtn');
  await page.waitForSelector('text=does not have admin access');
  assert.ok(await page.isVisible('#loginContainer'));

  await page.reload();
  await page.fill('#loginEmail', 'boss@example.com');
  await page.fill('#loginPassword', 'password123');
  await page.click('#loginBtn');
  await page.waitForSelector('#dashboardContainer', { state: 'visible' });
  await shot(page, 'admin-dashboard', false);

  // The legacy plain-text PIN is migrated automatically when the super admin loads members.
  for (let i = 0; i < 40; i++) {
    const legacy = await db.get('members/legacy');
    if (legacy.pin === undefined) break;
    await new Promise(r => setTimeout(r, 250));
  }
  assert.equal((await db.get('members/legacy')).pin, undefined);
  assert.ok(await verifyPin('7531', (await db.get('memberSecrets/legacy')).pinHash));

  // Reset Kofi's PIN from the members table; the new PIN is shown once and only its hash is stored.
  await page.click('.nav-item[data-tab="members"]');
  await page.click('.reset-pin[data-id="kofi"]');
  await page.click('.pin-choice-btn[data-choice="screen"]');
  const newPin = (await page.textContent('.pin-number', { timeout: 10000 })).trim();
  assert.match(newPin, /^\d{4}$/);
  await shot(page, 'admin-pin-reset', false);
  const kofi = await db.get('members/kofi');
  assert.equal(kofi.pin, undefined);
  assert.ok(await verifyPin(newPin, (await db.get('memberSecrets/kofi')).pinHash));
  const notes = await db.query('notifications', [['memberId', '==', 'kofi']]);
  assert.ok(notes.every(n => !String(n.message).includes(newPin)), 'PIN never written to notifications');

  // ...and Kofi can log in with it on the member site.
  const memberPage = await newPage(browser);
  await loginAs(memberPage, '0201112222', newPin);
  await memberPage.waitForURL(/directory\.html/);
  await memberPage.context().close();
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('member resets a forgotten PIN with an SMS code and is logged straight in', async () => {
  const page = await newPage(browser);
  await page.goto(`${members.url}/login.html`);
  await page.fill('#phone', '0203334444');
  await page.click('#forgotBtn');
  await page.waitForSelector('#smsStep1');
  assert.equal(await page.inputValue('#smsPhone'), '0203334444');
  await page.click('#smsSendBtn');
  await page.waitForSelector('#smsStep2', { state: 'visible' });
  const code = sms.lastTo('0203334444').text.match(/\b(\d{6})\b/)[1];
  await shot(page, 'sms-reset-code', false);

  await page.fill('#smsCode', code === '000000' ? '111111' : '000000');
  await fillPin(page, 'smsnew', '7319');
  await fillPin(page, 'smscnf', '7319');
  await page.click('#smsVerifyBtn');
  await page.waitForSelector('#smsErr2 >> text=incorrect or has expired');

  await page.fill('#smsCode', code);
  await fillPin(page, 'smsnew', '7319');
  await fillPin(page, 'smscnf', '7319');
  await page.click('#smsVerifyBtn');
  await page.waitForURL(/directory\.html/);
  assert.ok(await verifyPin('7319', (await db.get('memberSecrets/esi')).pinHash));
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('admin: bulk SMS to members, and PIN reset sent by SMS', async () => {
  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });
  const page = await newPage(browser);
  page.on('dialog', d => d.accept());
  await page.goto(`${admin.url}/index.html`);
  await page.fill('#loginEmail', 'boss@example.com');
  await page.fill('#loginPassword', 'password123');
  await page.click('#loginBtn');
  await page.waitForSelector('#dashboardContainer', { state: 'visible' });

  await page.click('.nav-item[data-tab="sms"]');
  await page.waitForSelector('#smsBalance');
  assert.equal((await page.textContent('#smsBalance')).trim(), '1,000');
  await page.fill('#smsMessage', 'Hello ');
  await page.click('.sms-chip[data-field="first_name"]');
  await page.type('#smsMessage', ', rally is on Saturday at 4pm.');
  await page.waitForSelector('#smsMessagePreview >> text=rally is on Saturday');
  await page.click('#smsEstimateBtn');
  await page.waitForSelector('#smsEstimate >> text=4 recipients');
  await shot(page, 'admin-sms', false);
  await page.click('#smsSendBtn');
  await page.waitForSelector('text=SMS sent to 4 recipient(s)');
  await page.click('#smsTabs [data-view="history"]');
  await page.waitForSelector('.sms-history-msg >> text=rally is on Saturday');
  await page.click('#smsTabs [data-view="send"]');
  await page.waitForSelector('#smsForm');
  const texts = sms.state.sent.map(s => s.text).sort();
  assert.equal(texts.length, 4, 'approved members only');
  assert.ok(texts.includes('Hello Kofi, rally is on Saturday at 4pm.'));
  assert.ok(!sms.state.sent.some(s => s.to === '0207778888'), 'pending member not texted');

  // Selected members only.
  await page.selectOption('#smsAudience', 'members');
  await page.fill('#smsPickSearch', 'Esi');
  await page.check('.sms-pick input[value="esi"]');
  await page.fill('#smsMessage', 'Esi, please call the secretary.');
  await page.selectOption('#smsSender', 'MYF-YOUTH');
  await page.click('#smsSendBtn');
  await page.waitForSelector('text=SMS sent to 1 recipient(s)');
  await page.click('#smsTabs [data-view="history"]');
  await page.waitForSelector('.sms-history-msg >> text=please call the secretary');
  assert.deepEqual(sms.state.sent.slice(4).map(s => s.to), ['0203334444']);
  assert.equal(sms.state.sent[4].senderId, 'MYF-YOUTH', 'chosen Sender ID used');
  assert.equal(sms.state.sent[0].senderId, 'MYF-ASKESE', 'default Sender ID');
  await page.click('#smsTabs [data-view="send"]');
  await page.waitForSelector('#smsSender');
  assert.deepEqual(await page.$$eval('#smsSender option', o => o.map(x => x.value)), ['MYF-ASKESE', 'MYF-YOUTH'], 'only approved Sender IDs listed');

  // PIN reset by SMS: the admin never sees the PIN.
  await page.click('.nav-item[data-tab="members"]');
  await page.click('.reset-pin[data-id="kofi"]');
  await page.click('.pin-choice-btn[data-choice="sms"]');
  await page.waitForSelector('text=New PIN sent to Kofi Boateng by SMS');
  assert.equal(await page.$('.pin-number'), null);
  const pin = sms.lastTo('0201112222').text.match(/PIN is (\d{4})/)[1];
  const memberPage = await newPage(browser);
  await loginAs(memberPage, '0201112222', pin);
  await memberPage.waitForURL(/directory\.html/);
  await memberPage.context().close();
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

async function adminLogin(email = 'boss@example.com', password = 'password123', opts = {}) {
  const page = await newPage(browser, opts);
  page.on('dialog', d => d.accept());
  await page.goto(`${admin.url}/index.html`);
  await page.fill('#loginEmail', email);
  await page.fill('#loginPassword', password);
  await page.click('#loginBtn');
  await page.waitForSelector('#dashboardContainer', { state: 'visible' });
  return page;
}

async function assertFullyVisible(page, selector) {
  const box = await page.locator(selector).boundingBox();
  const vp = page.viewportSize();
  assert.ok(box, `${selector} not rendered`);
  assert.ok(box.y >= 0 && box.y + box.height <= vp.height && box.x >= 0 && box.x + box.width <= vp.width,
    `${selector} is cut off: ${JSON.stringify(box)} in ${vp.width}x${vp.height}`);
}

test('admin "Register New Member" modal: Save and Cancel always visible; PIN texted to the member', async () => {
  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });
  for (const size of [{ width: 1280, height: 600 }, { width: 1366, height: 768 }]) {
    const page = await adminLogin();
    await page.setViewportSize(size);
    await page.click('.nav-item[data-tab="members"]');
    await page.click('#addMemberBtn');
    await page.waitForSelector('#memberForm');
    await assertFullyVisible(page, '#memberForm button[type="submit"]');
    await assertFullyVisible(page, '#memberForm .modal-close-btn');
    if (size.height === 600) await shot(page, 'admin-member-modal', false);
    await page.click('#memberForm .modal-close-btn');
    assert.equal(await page.$('#memberForm'), null, 'Cancel closes the modal');
    await page.context().close();
  }

  const phone = await adminLogin('boss@example.com', 'password123', { mobile: true });
  await phone.evaluate(() => document.querySelector('.nav-item[data-tab="members"]').click());
  await phone.evaluate(() => document.getElementById('addMemberBtn').click());
  await phone.waitForSelector('#memberForm');
  await assertFullyVisible(phone, '#memberForm button[type="submit"]');
  await assertFullyVisible(phone, '#memberForm .modal-close-btn');
  await shot(phone, 'admin-member-modal-mobile', false);
  await phone.fill('#memName', 'Akosua Admin-Added');
  await phone.fill('#memContact', '0277000111');
  await phone.selectOption('#memBranch', 'b1');
  await phone.selectOption('#approvalStatus', 'approved');
  await phone.click('#memberForm button[type="submit"]');
  for (let i = 0; i < 60 && sms.state.sent.filter(x => x.to === '0277000111').length < 2; i++) await phone.waitForTimeout(250);
  const texts = sms.state.sent.filter(x => x.to === '0277000111').map(x => x.text);
  assert.equal(texts.length, 2, JSON.stringify(texts));
  const pin = texts.find(t => /PIN is \d{4}/.test(t)).match(/PIN is (\d{4})/)[1];
  assert.ok(texts.some(t => /has been approved/.test(t)), 'approval text');
  assert.equal(await phone.$('.pin-number'), null, 'PIN not shown to the admin');
  const [m] = await db.query('members', [['contact', '==', '0277000111']]);
  assert.ok(await verifyPin(pin, (await db.get(`memberSecrets/${m.id}`)).pinHash));
  assert.deepEqual(phone.errors, []);
  await phone.context().close();
});

test('Super Admin adds an admin: random password by SMS, new admin can log in; templates editable; history masked', async () => {
  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });
  const page = await adminLogin();

  // Customise the "New admin account" template first.
  await page.click('.nav-item[data-tab="sms"]');
  await page.click('#smsTabs [data-view="automatic"]');
  await page.waitForSelector('.sms-tpl[data-key="adminWelcome"] .tpl-text');
  await page.fill('.sms-tpl[data-key="adminWelcome"] .tpl-text', 'Welcome {first_name}! Login {email} / {password} at {login_url}');
  await page.fill('.sms-tpl[data-key="newPin"] .tpl-text', 'No PIN here');
  await page.waitForSelector('.sms-tpl[data-key="newPin"] .tpl-error >> text=must include {pin}');
  await page.click('.sms-tpl[data-key="newPin"] .tpl-default');
  await page.selectOption('#tplSender', 'MYF-YOUTH');
  await shot(page, 'admin-sms-templates');
  await page.click('#tplSaveBtn');
  await page.waitForSelector('text=Automatic messages saved');

  await page.click('.nav-item[data-tab="admins"]');
  await page.click('#addAdminBtn');
  await page.waitForSelector('#adminForm');
  await page.click('#admSave');
  await page.waitForSelector('#admError:not([hidden])');
  await page.fill('#admName', 'Yaw Darko');
  await page.fill('#admEmail', 'yaw@example.com');
  await page.fill('#admPhone', '0551234567');
  await page.selectOption('#admBranch', 'b2');
  await assertFullyVisible(page, '#admSave');
  await page.click('#admSave');
  await page.waitForSelector('text=Login details sent by SMS');
  assert.equal(await page.$('.admin-password'), null, 'Super Admin never sees the password');
  const msg = sms.lastTo('0551234567');
  assert.equal(msg.senderId, 'MYF-YOUTH');
  const [, email, password] = msg.text.match(/^Welcome Yaw! Login (\S+) \/ (\S+) at http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(email, 'yaw@example.com');
  await page.waitForSelector('td >> text=0551234567');

  // History shows the message with the password hidden.
  await page.click('.nav-item[data-tab="sms"]');
  await page.click('#smsTabs [data-view="history"]');
  await page.waitForSelector('.sms-history-msg >> text=Login yaw@example.com / ****');
  assert.ok(!(await page.content()).includes(password));
  await page.context().close();

  // The new branch admin logs in with the texted password.
  const yaw = await adminLogin('yaw@example.com', password);
  assert.match(await yaw.textContent('#userBranchDisplay'), /Wesley Society/);
  await yaw.context().close();
});

test('self-service PIN reset stops after 3 times and goes to an admin instead', async () => {
  await db.set('pinResetUsage/esi', { count: 3 });
  const page = await newPage(browser);
  await page.goto(`${members.url}/login.html`);
  await page.fill('#phone', '0203334444');
  await page.click('#forgotBtn');
  await page.click('#smsSendBtn');
  await page.waitForSelector('#smsStep2', { state: 'visible' });
  const text = sms.lastTo('0203334444').text;
  assert.match(text, /used all 3 self-service PIN resets/);
  assert.ok(!/\b\d{6}\b/.test(text));
  const [req] = await db.query('pinResetRequests', [['memberId', '==', 'esi']]);
  assert.equal(req.requestedVia, 'self-service-limit');
  await page.context().close();

  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });
  const adminPage = await adminLogin();
  await adminPage.click('.nav-item[data-tab="pinresetrequests"]');
  await adminPage.waitForSelector('text=Used 3/3 self-resets');
  await adminPage.context().close();
});

test('admin stays signed in on refresh: no login-form flash, same tab reopens; logout returns to login', async () => {
  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="sms"]');
  await page.waitForSelector('#smsForm');
  // Record whether the login form is ever visible while the page reloads.
  await page.context().addInitScript(() => {
    window.__loginFlash = false;
    const iv = setInterval(() => {
      const el = document.getElementById('loginContainer');
      if (el && getComputedStyle(el).display !== 'none' && el.offsetHeight > 0) window.__loginFlash = true;
      if (document.getElementById('dashboardContainer')?.offsetHeight > 0) clearInterval(iv);
    }, 5);
  });
  await page.reload();
  await page.waitForSelector('#dashboardContainer', { state: 'visible' });
  await page.waitForSelector('#smsForm');
  assert.equal(await page.evaluate(() => window.__loginFlash), false, 'login form flashed during refresh');
  assert.equal(await page.getAttribute('.nav-item.active', 'data-tab'), 'sms');
  assert.match(await page.textContent('#pageTitle'), /SMS/);

  await page.click('#logoutBtn');
  await page.waitForSelector('#loginContainer', { state: 'visible' });
  await page.reload();
  await page.waitForSelector('#loginContainer', { state: 'visible' });
  assert.ok(!(await page.isVisible('#dashboardContainer')));
  assert.deepEqual(page.errors, []);
  await page.context().close();
});
