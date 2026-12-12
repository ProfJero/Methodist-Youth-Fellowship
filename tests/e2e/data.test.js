// Browser tests for buying data bundles on the member site (ProfJero Connect + Paystack, both faked).
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { startServer, newPage, resetEmulators, seed, db, sms, fillPin } from './harness.js';

const { chromium } = createRequire(import.meta.url)('playwright');

let browser, members;
before(async () => {
  browser = await chromium.launch();
  members = await startServer('members');
});
after(async () => {
  await browser?.close();
  members?.workerd?.child.stop();
  members?.server.close();
  sms.close();
});
beforeEach(async () => {
  sms.reset();
  await resetEmulators();
  await seed();
});

async function waitFor(fn, what, tries = 80) {
  for (let i = 0; i < tries; i++) {
    const v = await fn();
    if (v) return v;
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error(`timed out waiting for ${what}`);
}

/** Fake Paystack inline script: records the access code and reports the chosen outcome. */
async function fakePaystack(page, outcome = 'success') {
  await page.context().route('https://js.paystack.co/v2/inline.js', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    body: `window.PaystackPop = class { resumeTransaction(code, cb) { window.__paystack = code; setTimeout(() => cb[${JSON.stringify(outcome === 'success' ? 'onSuccess' : 'onCancel')}]({}), 50); } };`
  }));
}

async function memberLogin(page, phone = '0201112222', pin = '2580') {
  await page.goto(`${members.url}/login.html?next=data.html`);
  await page.fill('#phone', phone);
  await fillPin(page, 'pin', pin);
  await page.click('#loginBtn');
  await page.waitForURL(/data\.html/);
  await page.waitForSelector('.bundle');
}

test('visitors see prices and are asked to log in before buying', async () => {
  const page = await newPage(browser);
  await page.goto(`${members.url}/index.html`);
  await page.click('a[href="data.html"]:visible');
  await page.waitForSelector('.bundle');
  assert.deepEqual(await page.$$eval('.net-tab', b => b.map(x => x.textContent.trim())), ['MTN', 'Telecel', 'AirtelTigo']);
  assert.deepEqual(await page.$$eval('.bundle .size', b => b.map(x => x.textContent)), ['1GB', '2GB']);
  await page.click('.net-tab[data-net="Telecel"]');
  assert.deepEqual(await page.$$eval('.bundle .price', b => b.map(x => x.textContent)), ['GH₵ 47.60']);
  assert.equal(await page.$('#dataNumber'), null, 'no order form for visitors');
  await page.click('.bundle');
  await page.waitForSelector('.modal >> text=Log in to buy data');
  assert.ok(await page.isVisible('.modal a[href="login.html?next=data.html"]'));
  assert.deepEqual(page.errors, []);
});

test('member buys a bundle: number prefilled, network detected, Paystack pays, delivery tracked', async () => {
  const page = await newPage(browser);
  await fakePaystack(page);
  await memberLogin(page);

  // Kofi's own number (020…) is filled in and Telecel is picked for him.
  await waitFor(() => page.inputValue('#dataNumber'), 'number prefill');
  assert.equal(await page.inputValue('#dataNumber'), '020 111 2222');
  await page.waitForSelector('#numberNet >> text=Telecel');
  assert.equal(await page.getAttribute('.net-tab[data-net="Telecel"]', 'aria-pressed'), 'true');
  assert.ok(await page.isDisabled('#payBtn'), 'pay is off until a bundle is chosen');

  // Buy for a friend on MTN instead.
  await page.fill('#dataNumber', '0244 555 666');
  assert.ok(await page.isVisible('#numberField.invalid') === false);
  await page.fill('#dataNumber', '0244555666');
  await page.waitForSelector('#numberNet >> text=MTN');
  assert.equal(await page.getAttribute('.net-tab[data-net="MTN"]', 'aria-pressed'), 'true');
  await page.click('.bundle:has-text("2GB")');
  await page.waitForSelector('#summary >> text=MTN 2GB');
  assert.equal((await page.textContent('#payBtn')).trim(), 'Pay GH₵ 9.60');
  await page.click('#payBtn');

  await page.waitForSelector('.modal >> text=Data order');
  await waitFor(() => sms.state.dataOrders.size === 1, 'order created');
  const [id] = sms.state.dataOrders.keys();
  assert.equal(await page.evaluate(() => window.__paystack), `ac_${id}`);
  assert.deepEqual(sms.state.dataRequests[0], { bundleId: 'bMtn2', recipientNumber: '233244555666', method: 'mobile_money', email: 'kofi@example.com' });

  sms.dataStatus(id, 'processing');
  await page.waitForSelector('#trackBody >> text=Sending data…', { timeout: 15000 });
  sms.dataStatus(id, 'delivered');
  await page.waitForSelector('#trackBody >> text=Data delivered', { timeout: 15000 });
  await page.click('.modal [data-close]');
  await page.waitForSelector('#orders .order-row >> text=Delivered');
  assert.match(await page.textContent('#orders'), /024 455 5666/);
  assert.equal((await db.get(`dataOrders/${id}`)).orderStatus, 'delivered');
  assert.deepEqual(page.errors, []);
});

test('network mismatch needs the "moved network" tick; closing Paystack charges nothing', async () => {
  const page = await newPage(browser);
  await fakePaystack(page, 'cancel');
  await memberLogin(page);
  await waitFor(() => page.inputValue('#dataNumber'), 'number prefill');
  await page.click('.net-tab[data-net="MTN"]');
  await page.click('.bundle:has-text("1GB")');
  await page.waitForSelector('#portWarn >> text=looks like a Telecel number');
  assert.ok(await page.isDisabled('#payBtn'));
  await page.check('#portedBox');
  assert.ok(await page.isEnabled('#payBtn'));
  await page.click('#payBtn');
  await page.waitForSelector('.toast >> text=Nothing was charged');
  assert.equal(sms.state.dataRequests.length, 1);
  assert.equal(sms.state.dataRequests[0].recipientNumber, '233201112222');
  await page.waitForSelector('#orders >> text=Awaiting payment');

  // Paying again for the same order re-uses it rather than creating a duplicate.
  await page.click('#payBtn');
  await page.waitForSelector('.toast >> nth=1');
  assert.equal(sms.state.dataOrders.size, 1);
});

test('without the Paystack popup the member goes to the hosted checkout, and sees progress on return', async () => {
  const page = await newPage(browser, { mobile: true });
  await page.context().route('https://js.paystack.co/**', route => route.abort());
  await page.context().route('https://checkout.example.test/**', route => route.fulfill({ status: 200, contentType: 'text/html', body: '<h1>Fake checkout</h1>' }));
  await memberLogin(page);
  await waitFor(() => page.inputValue('#dataNumber'), 'number prefill');
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, `no sideways scroll (${overflow}px)`);
  assert.ok(await page.isVisible('.tabbar a[href="data.html"][aria-current="page"]'));
  await page.click('.bundle:has-text("10GB")');
  await page.click('label.method:has-text("card")');
  await page.click('#payBtn');
  await page.waitForURL(/checkout\.example\.test\/data\//);
  const [id] = sms.state.dataOrders.keys();
  assert.equal(sms.state.dataRequests[0].method, 'card');

  sms.dataStatus(id, 'delivered');
  await page.goto(`${members.url}/data.html`);
  await page.waitForSelector('#trackBody >> text=Data delivered', { timeout: 15000 });
  assert.deepEqual(page.errors, []);
});
