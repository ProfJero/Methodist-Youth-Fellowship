// Phone/tablet layout and the "install the app" prompt, for both sites.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { startServer, newPage, resetEmulators, seed, createAdmin, fillPin, sms } from './harness.js';

const { chromium } = createRequire(import.meta.url)('playwright');
const IPHONE_UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1';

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

/** Fires a browser install offer (what Chrome/Edge do when the site is installable). */
function offerInstall(page) {
  return page.evaluate(() => {
    const e = new Event('beforeinstallprompt', { cancelable: true });
    window.__prompted = 0;
    e.prompt = () => { window.__prompted++; return Promise.resolve(); };
    e.userChoice = Promise.resolve({ outcome: 'accepted', platform: 'web' });
    window.dispatchEvent(e);
    return e.defaultPrevented;
  });
}

async function adminLogin(opts) {
  const page = await newPage(browser, opts);
  page.on('dialog', d => d.accept());
  await page.goto(`${admin.url}/index.html`);
  await page.fill('#loginEmail', 'boss@example.com');
  await page.fill('#loginPassword', 'password123');
  await page.click('#loginBtn');
  await page.waitForSelector('#dashboardContainer', { state: 'visible' });
  return page;
}

const sideways = page => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);

test('member site: install card appears, Install opens the browser dialog, then the button goes away', async () => {
  const page = await newPage(browser, { mobile: true });
  await page.goto(`${members.url}/index.html`);
  await page.waitForSelector('.announcement');
  assert.equal(await page.isVisible('[data-install-app]'), false, 'no install button before the browser offers it');
  assert.equal(await offerInstall(page), true, 'browser mini-infobar suppressed in favour of our card');
  await page.waitForSelector('.install-pill:not([hidden])');
  await page.waitForSelector('.myf-inst.show >> text=Install MYF Connect', { timeout: 6000 });
  // Sits above the bottom tab bar, fully on screen.
  const card = await page.locator('.myf-inst').boundingBox();
  const bar = await page.locator('.tabbar').boundingBox();
  assert.ok(card.y + card.height <= bar.y + 1, 'card above the tab bar');
  assert.ok(card.x >= 0 && card.x + card.width <= 390);
  await page.click('.myf-inst-go');
  assert.equal(await page.evaluate(() => window.__prompted), 1);
  await page.waitForSelector('.myf-inst', { state: 'detached' });
  await page.waitForSelector('.install-pill', { state: 'hidden' });
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('member site: "Not now" hides the card for a few days but keeps the header button', async () => {
  const page = await newPage(browser, { mobile: true });
  await page.goto(`${members.url}/login.html`);
  await offerInstall(page);
  await page.waitForSelector('.myf-inst.show', { timeout: 6000 });
  await page.click('.myf-inst-later');
  await page.waitForSelector('.myf-inst', { state: 'detached' });
  await page.reload();
  await offerInstall(page);
  await page.waitForSelector('.install-pill:not([hidden])');
  await page.waitForTimeout(3000);
  assert.equal(await page.$('.myf-inst'), null, 'card snoozed after "Not now"');
  await page.click('.install-pill');
  assert.equal(await page.evaluate(() => window.__prompted), 1, 'header button still installs');
  await page.context().close();
});

test('iPhone Safari: step-by-step "Add to Home Screen" card; never shown once installed', async () => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, userAgent: IPHONE_UA });
  const page = await ctx.newPage();
  await page.goto(`${members.url}/offline.html`).catch(() => {});
  await page.goto(`${members.url}/login.html`);
  await page.waitForSelector('.myf-inst.show >> text=Add to Home Screen', { timeout: 6000 });
  assert.ok(await page.isVisible('.myf-inst >> text=Share'));
  assert.ok(await page.isVisible('.install-pill'), 'header button offers the steps again later');
  await page.click('.myf-inst-later');
  await page.waitForSelector('.myf-inst', { state: 'detached' });
  await page.click('.install-pill');
  await page.waitForSelector('.myf-inst.show >> text=Add to Home Screen');
  await ctx.close();

  // Opened from the home screen: nothing to install.
  const ctx2 = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, userAgent: IPHONE_UA });
  await ctx2.addInitScript(() => Object.defineProperty(navigator, 'standalone', { get: () => true }));
  const app = await ctx2.newPage();
  await app.goto(`${members.url}/login.html`);
  await app.waitForTimeout(3500);
  assert.equal(await app.$('.myf-inst'), null);
  assert.equal(await app.isVisible('.install-pill'), false);
  await ctx2.close();
});

test('admin portal: install card and an "Install app" button in the menu', async () => {
  const page = await adminLogin({ mobile: true });
  assert.equal(await page.isVisible('[data-install-app]'), false);
  await offerInstall(page);
  await page.waitForSelector('.myf-inst.show >> text=Install MYF Admin', { timeout: 6000 });
  await page.click('.myf-inst-later');
  await page.click('#mobileMenuToggle');
  await page.waitForSelector('#sidebar .install-app-btn:not([hidden])');
  await page.click('#sidebar .install-app-btn');
  assert.equal(await page.evaluate(() => window.__prompted), 1);
  await page.context().close();
});

test('admin portal on a phone: slide-out menu opens and closes every way; no sideways scrolling', async () => {
  const page = await adminLogin({ width: 360, height: 760 });
  const offscreen = () => page.$eval('#sidebar', el => el.getBoundingClientRect().right <= 0);
  assert.equal(await offscreen(), true, 'menu hidden at first');
  // Toggle → backdrop closes it.
  await page.click('#mobileMenuToggle');
  await page.waitForSelector('#navBackdrop', { state: 'visible' });
  assert.equal(await page.getAttribute('#mobileMenuToggle', 'aria-expanded'), 'true');
  await page.mouse.click(350, 400);
  await page.waitForSelector('#navBackdrop', { state: 'hidden' });
  await page.waitForTimeout(350);
  assert.equal(await offscreen(), true, 'menu slid away');
  // Escape closes it.
  await page.click('#mobileMenuToggle');
  await page.keyboard.press('Escape');
  await page.waitForSelector('#navBackdrop', { state: 'hidden' });
  // Close button closes it.
  await page.click('#mobileMenuToggle');
  await page.click('#sidebarClose');
  await page.waitForSelector('#navBackdrop', { state: 'hidden' });

  for (const tab of ['dashboard', 'members', 'branches', 'admins', 'announcements', 'sms', 'devotionals', 'words', 'pending', 'pinresetrequests', 'settings']) {
    await page.click('#mobileMenuToggle');
    await page.click(`#sidebar .nav-item[data-tab="${tab}"]`);
    await page.waitForSelector('#navBackdrop', { state: 'hidden' });
    await page.waitForTimeout(300);
    assert.equal(await sideways(page), 0, `${tab} scrolls sideways`);
    assert.match(await page.textContent('#mobilePageTitle'), /\S/);
  }

  // Members are cards with all actions in one row of easy-to-tap buttons.
  await page.click('#mobileMenuToggle');
  await page.click('#sidebar .nav-item[data-tab="members"]');
  await page.waitForSelector('tr.member-row');
  const sizes = await page.$$eval('tr.member-row[data-id="kofi"] .action-btn', bs => bs.map(b => { const r = b.getBoundingClientRect(); return [Math.round(r.width), Math.round(r.height), Math.round(r.top)]; }));
  assert.ok(sizes.length >= 3);
  assert.ok(sizes.every(([w, h]) => w >= 40 && h >= 40), `action buttons too small: ${JSON.stringify(sizes)}`);
  assert.equal(new Set(sizes.map(s => s[2])).size, 1, 'actions on one row');

  // Forms open full screen with Save always on screen.
  await page.click('#addMemberBtn');
  await page.waitForSelector('.modal-overlay .modal-footer');
  await page.waitForTimeout(400); // opening animation
  const save = await page.locator('.modal-overlay .modal-footer button').first().boundingBox();
  assert.ok(save.y + save.height <= 760, `Save button visible: ${JSON.stringify(save)}`);
  assert.deepEqual(page.errors, []);
  await page.context().close();
});

test('every width from small phones to laptops: no sideways scrolling on either site', async () => {
  for (const width of [320, 414, 768, 1024, 1366]) {
    const page = await adminLogin({ width });
    for (const tab of ['dashboard', 'members', 'sms', 'announcements', 'devotionals']) {
      await page.evaluate(t => document.querySelector(`.nav-item[data-tab="${t}"]`).click(), tab);
      await page.waitForTimeout(300);
      assert.equal(await sideways(page), 0, `admin ${tab} at ${width}px`);
    }
    const drawer = await page.isVisible('#mobileMenuToggle');
    assert.equal(drawer, width <= 900, `menu button only on small screens (${width}px)`);
    await page.context().close();

    const m = await newPage(browser, { width });
    for (const p of ['index', 'login', 'register', 'directory']) {
      await m.goto(`${members.url}/${p}.html`);
      await m.waitForTimeout(400);
      assert.equal(await sideways(m), 0, `member ${p} at ${width}px`);
    }
    await m.goto(`${members.url}/login.html`);
    await m.fill('#phone', '0201112222');
    await fillPin(m, 'pin', '2580');
    await m.click('#loginBtn');
    await m.waitForURL(/directory/);
    await m.waitForSelector('.member-card');
    assert.equal(await sideways(m), 0, `member directory (logged in) at ${width}px`);
    await m.goto(`${members.url}/profile.html`);
    await m.waitForTimeout(500);
    assert.equal(await sideways(m), 0, `member profile at ${width}px`);
    await m.context().close();
  }
});
