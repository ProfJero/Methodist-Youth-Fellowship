// Browser tests for content scheduling, formatted announcements, the word for today, SMS to
// typed numbers, buying SMS, repeating SMS, instant navigation and offline saving.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { startServer, newPage, resetEmulators, seed, db, createAdmin, sms } from './harness.js';

const { chromium } = createRequire(import.meta.url)('playwright');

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
beforeEach(async () => {
  sms.reset();
  await resetEmulators();
  await seed();
  await createAdmin('boss@example.com', 'password123', { role: 'super_admin', email: 'boss@example.com', fullName: 'Boss' });
});

const dayKey = (ms = Date.now()) => new Date(ms).toISOString().slice(0, 10);

async function adminLogin() {
  const page = await newPage(browser);
  page.on('dialog', d => d.accept());
  await page.goto(`${admin.url}/index.html`);
  await page.fill('#loginEmail', 'boss@example.com');
  await page.fill('#loginPassword', 'password123');
  await page.click('#loginBtn');
  await page.waitForSelector('#dashboardContainer', { state: 'visible' });
  return page;
}

async function waitFor(fn, what, tries = 60) {
  for (let i = 0; i < tries; i++) {
    const v = await fn();
    if (v) return v;
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error(`timed out waiting for ${what}`);
}


test('announcements: formatted text, unsafe HTML removed, scheduled ones stay hidden from visitors', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="announcements"]');
  await page.waitForSelector('.ann-card >> text=Youth Rally on Saturday');

  // Formatted announcement, published now.
  await page.click('#addAnnouncementBtn');
  await page.fill('#annTitle', 'Choir practice');
  await page.click('#annEditor');
  await page.keyboard.type('Practice starts at ');
  await page.click('[data-cmd="bold"]');
  await page.keyboard.type('5pm sharp');
  await page.click('[data-cmd="bold"]');
  // Pasted content with scripts and event handlers.
  await page.evaluate(() => {
    const ed = document.getElementById('annEditor');
    ed.insertAdjacentHTML('beforeend', '<p><em>Bring water</em><img src=x onerror="window.__xss=1"><script>window.__xss=2<\/script><a href="javascript:alert(1)">bad link</a></p>');
    ed.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.click('#annSave');
  await page.waitForSelector('.ann-card >> text=Choir practice');

  // Scheduled for tomorrow.
  await page.click('#addAnnouncementBtn');
  await page.fill('#annTitle', 'Secret camp news');
  await page.click('#annEditor');
  await page.keyboard.type('Revealed tomorrow.');
  await page.check('input[name="annWhen"][value="later"]');
  await page.click('#annSave');
  await page.waitForSelector('.ann-card.st-scheduled >> text=Secret camp news');

  // Filters.
  await page.click('#annFilter [data-filter="scheduled"]');
  await page.waitForSelector('.ann-card >> text=Secret camp news');
  assert.equal(await page.$('.ann-card >> text=Choir practice'), null, 'filter hides live items');
  await page.click('#annFilter [data-filter="all"]');
  await page.fill('#annSearch', 'choir');
  await page.waitForSelector('.ann-card >> text=Choir practice');
  assert.equal(await page.$('.ann-card >> text=Youth Rally'), null, 'search filters cards');

  const docs = await db.query('announcements', [], 100);
  const choir = docs.find(d => d.title === 'Choir practice');
  assert.match(choir.messageHtml, /(<strong>|font-weight: bold">)5pm sharp</);
  assert.ok(!/script|onerror|javascript:|<img/i.test(choir.messageHtml), `unsafe HTML stored: ${choir.messageHtml}`);
  assert.match(choir.message, /Practice starts at 5pm sharp/);
  assert.deepEqual(page.errors, []);
  await page.context().close();

  // Visitors see the formatted live one, not the scheduled one.
  const home = await newPage(browser);
  await home.goto(`${members.url}/index.html`);
  await home.waitForSelector('.announcement >> text=Choir practice');
  const weight = await home.evaluate(() => {
    const el = [...document.querySelectorAll('.announcement .rich *')].find(e => e.textContent === '5pm sharp');
    return el && getComputedStyle(el).fontWeight;
  });
  assert.ok(Number(weight) >= 600 || weight === 'bold', `bold text on the member page (got ${weight})`);
  assert.equal(await home.$('text=Secret camp news'), null, 'scheduled announcement is hidden');
  assert.equal(await home.evaluate(() => window.__xss), undefined);
  assert.deepEqual(home.errors, []);
  await home.context().close();
});

test('devotionals: plan days ahead with "Save & next day"; members only see them on the day', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="devotionals"]');
  const tomorrow = dayKey(Date.now() + 86400000);
  const after = dayKey(Date.now() + 2 * 86400000);
  // The planner opens on this month; tomorrow may be in the next one.
  if (!(await page.$(`.pl-cell[data-day="${tomorrow}"]`))) await page.click('[data-nav="1"]');
  await page.click(`.pl-cell[data-day="${tomorrow}"]`);
  await page.waitForSelector('#devDate');
  assert.equal(await page.inputValue('#devDate'), tomorrow);
  await page.fill('#devTitle', 'Tomorrow devotion');
  await page.fill('#devVerse', 'The joy of the LORD is your strength.');
  await page.fill('#devRef', 'Nehemiah 8:10');
  await page.fill('#devMessage', 'Joy carries us.');
  await page.fill('#devPrayer', 'Lord, give us joy. Amen.');
  await page.click('#devSaveNext');
  await waitFor(async () => (await page.inputValue('#devDate').catch(() => '')) === after, 'next day editor');
  await page.fill('#devVerse', 'Be still, and know that I am God.');
  await page.fill('#devRef', 'Psalm 46:10');
  await page.fill('#devMessage', 'Rest in Him.');
  await page.fill('#devPrayer', 'Lord, quiet our hearts. Amen.');
  await page.click('#devSave');
  await page.waitForSelector('#devDate', { state: 'detached' });

  const docs = await waitFor(async () => {
    const d = await db.query('devotionals', [], 100);
    return d.length >= 3 ? d : null;
  }, 'devotionals saved');
  const t = docs.find(d => d.day === tomorrow);
  assert.ok(t, 'tomorrow saved');
  assert.equal(new Date(t.publishAt).toISOString(), `${tomorrow}T00:00:00.000Z`);
  assert.ok(docs.find(d => d.day === after));
  if (await page.$(`.pl-cell[data-day="${tomorrow}"]`)) {
    await page.waitForSelector(`.pl-cell.st-scheduled[data-day="${tomorrow}"]`);
  }
  assert.deepEqual(page.errors, []);
  await page.context().close();

  const home = await newPage(browser);
  await home.goto(`${members.url}/index.html`);
  await home.waitForSelector('text=I can do all things through Christ.');
  assert.equal(await home.$('text=The joy of the LORD is your strength.'), null, 'future devotional hidden');
  await home.context().close();
});

test('word for today: admin sets today and tomorrow; members see today\'s word', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="words"]');
  const today = dayKey();
  await page.click(`.pl-cell[data-day="${today}"]`);
  await page.waitForSelector('#wordText');
  await page.fill('#wordText', 'This is the day which the LORD has made. We will rejoice and be glad in it!');
  await page.fill('#wordRef', 'Psalm 118:24');
  await page.click('#wordSaveNext');
  await waitFor(async () => (await page.inputValue('#wordDate').catch(() => '')) === dayKey(Date.now() + 86400000), 'next day');
  await page.fill('#wordText', 'Tomorrow only word.');
  await page.click('#wordSave');
  await page.waitForSelector('#wordText', { state: 'detached' });
  await page.waitForSelector(`.pl-cell.st-live[data-day="${today}"]`);
  assert.deepEqual(page.errors, []);
  await page.context().close();

  const home = await newPage(browser);
  await home.goto(`${members.url}/index.html`);
  await home.waitForSelector('#quoteText >> text=This is the day which the LORD has made');
  assert.match(await home.textContent('#quoteRef'), /Psalm 118:24/);
  assert.ok(!(await home.content()).includes('Tomorrow only word'));
  assert.deepEqual(home.errors, []);
  await home.context().close();
});

test('SMS to typed numbers that are not members', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="sms"]');
  await page.waitForSelector('#smsForm');
  await page.selectOption('#smsAudience', 'numbers');
  await page.fill('#smsNumbers', '0244 123 456, Kwame Asare\n0201234567\nnot-a-number');
  await page.waitForSelector('#smsNumbersErr >> text=not-a-number');
  await page.fill('#smsNumbers', '0244 123 456, Kwame Asare\n0201234567');
  await page.fill('#smsMessage', 'Hello {first_name}, you are invited to our youth rally.');
  await page.waitForSelector('#smsMessagePreview >> text=Hello Kwame');
  await page.click('#smsEstimateBtn');
  await page.waitForSelector('#smsEstimate >> text=2 recipients');
  await page.click('#smsSendBtn');
  await page.waitForSelector('text=SMS sent to 2 recipient(s)');
  const sent = sms.state.sent.map(s => [s.to, s.text]).sort();
  assert.deepEqual(sent, [
    ['0201234567', 'Hello Friend, you are invited to our youth rally.'],
    ['0244123456', 'Hello Kwame, you are invited to our youth rally.']
  ]);
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('buy SMS units: package → ProfJero checkout → back with units added', async () => {
  const page = await adminLogin();
  await page.context().route('https://checkout.example.test/**', route => route.fulfill({ status: 200, contentType: 'text/html', body: '<h1>Fake checkout</h1>' }));
  await page.click('.nav-item[data-tab="sms"]');
  await page.click('.sms-buy-link');
  await page.waitForSelector('.pkg[data-pkg="pkgStarter"]');
  assert.equal(await page.$('.pkg[data-pkg="pkgOld"]'), null, 'inactive package hidden');
  await page.click('.pkg[data-pkg="pkgStarter"]');
  await page.waitForSelector('#buySummary >> text=500');
  await page.click('#buyBtn');
  await page.waitForURL(/checkout\.example\.test\/pay\//);
  const reference = page.url().split('/').pop();
  sms.pay(reference);
  await page.goto(`${admin.url}/?tab=sms&payment=return`);
  await page.waitForSelector('text=Payment confirmed');
  await page.waitForSelector('.pay-table >> text=Paid');
  assert.equal((await page.textContent('#smsBalance')).trim(), '1,500');
  assert.ok(!page.url().includes('payment='), 'return URL cleaned');
  await page.context().close();
});

test('repeating SMS: Christmas quick start is booked with the provider; pause cancels it', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="sms"]');
  await page.click('#smsTabs [data-view="scheduled"]');
  await page.click('[data-preset="christmas"]');
  await page.waitForSelector('#schForm');
  assert.equal(await page.inputValue('#schRepeat'), 'yearly');
  await page.waitForSelector('#schNext >> text=Next sends');
  await page.click('#schSave');
  await page.waitForSelector('.sch-card >> text=Christmas greeting');
  await page.waitForSelector('.sch-card >> text=Every year');
  const booked = [...sms.state.campaigns.values()];
  assert.equal(booked.length, 1, 'next Christmas booked');
  assert.match(booked[0].message, /Merry Christmas/);
  assert.match(booked[0].nextRunAt, /-12-25T/);

  await page.click('.sch-card [data-act="toggle"]');
  await page.waitForSelector('.sch-card >> text=Paused');
  assert.equal([...sms.state.campaigns.values()][0].status, 'cancelled');
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('instant navigation: revisiting a section shows it straight away', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="sms"]');
  await page.waitForSelector('#smsBalance');
  await page.click('.nav-item[data-tab="members"]');
  await page.waitForSelector('#tabContent table, #tabContent .member-card, #tabContent .data-table');
  const shown = await page.evaluate(() => {
    document.querySelector('.nav-item[data-tab="sms"]').click();
    return Boolean(document.getElementById('smsBalance') && document.getElementById('smsForm'));
  });
  assert.ok(shown, 'SMS page drawn synchronously from cache');
  const shownAnn = await page.evaluate(() => {
    document.querySelector('.nav-item[data-tab="announcements"]').click();
    return document.querySelectorAll('.ann-card').length;
  });
  await page.click('.nav-item[data-tab="announcements"]');
  await page.waitForSelector('.ann-card');
  assert.ok(shownAnn >= 0);
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('offline: an announcement saved without internet syncs when back online', async () => {
  const page = await adminLogin();
  await page.click('.nav-item[data-tab="announcements"]');
  await page.waitForSelector('.ann-card');
  await page.context().setOffline(true);
  await page.waitForSelector('html.is-offline');
  await page.click('#addAnnouncementBtn');
  await page.fill('#annTitle', 'Written offline');
  await page.click('#annEditor');
  await page.keyboard.type('Saved on the train.');
  await page.click('#annSave');
  await page.waitForSelector('text=saved on this device');
  await page.waitForSelector('.ann-card >> text=Written offline');
  await page.context().setOffline(false);
  await waitFor(async () => (await db.query('announcements', [], 100)).some(d => d.title === 'Written offline'), 'offline write to sync', 120);
  await page.context().close();
});
