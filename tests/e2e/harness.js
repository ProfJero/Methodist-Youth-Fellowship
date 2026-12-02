// End-to-end harness: serves a site folder + /api (the real router) and drives it with Playwright.
// Requires the Firestore + Auth emulators (see "test:e2e" in package.json).
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { handle } from '../../shared/api/router.js';
import { Firestore } from '../../shared/api/lib/firestore.js';
import { hashPin } from '../../shared/api/lib/pin.js';
import { serviceAccount } from '../helpers/keys.js';
import { startFakeSms } from '../helpers/fake-sms.js';

export const PROJECT = 'methodist-youth-fellowship';
export const FS_HOST = process.env.FIRESTORE_EMULATOR_HOST || '127.0.0.1:8080';
export const AUTH_HOST = process.env.FIREBASE_AUTH_EMULATOR_HOST || '127.0.0.1:9099';
const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const FIREBASE_SDK = join(ROOT, 'node_modules/firebase');

export const sms = await startFakeSms();
export const apiEnv = {
  ...sms.env,
  FIRESTORE_EMULATOR_HOST: FS_HOST,
  FIREBASE_AUTH_EMULATOR_HOST: AUTH_HOST,
  FIREBASE_PROJECT_ID: PROJECT,
  FIREBASE_SERVICE_ACCOUNT: JSON.stringify(serviceAccount)
};
export const db = new Firestore(apiEnv);

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.svg': 'image/svg+xml'
};

export function startServer(siteDir) {
  const base = join(ROOT, siteDir);
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (url.pathname.startsWith('/api/')) {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const headers = new Headers();
        for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
        const request = new Request(`http://${req.headers.host}${req.url}`, {
          method: req.method, headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks)
        });
        const response = await handle(request, apiEnv);
        res.writeHead(response.status, Object.fromEntries(response.headers));
        res.end(Buffer.from(await response.arrayBuffer()));
        return;
      }
      let path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, '');
      if (path.endsWith('/')) path += 'index.html';
      const file = join(base, path);
      if (!file.startsWith(base)) throw new Error('bad path');
      await stat(file);
      res.writeHead(200, { 'content-type': TYPES[extname(file)] || 'application/octet-stream' });
      res.end(await readFile(file));
    } catch {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
    }
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => {
    resolve({ server, url: `http://127.0.0.1:${server.address().port}` });
  }));
}

/** New browser page wired to the emulators, with CDN requests served locally (sandbox has no CDN access). */
export async function newPage(browser, { mobile = false } = {}) {
  const context = await browser.newContext(mobile
    ? { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 1 }
    : { viewport: { width: 1280, height: 860 } });
  await context.addInitScript(([fs, auth]) => {
    window.__MYF_EMULATORS__ = { firestore: fs, auth: `http://${auth}` };
  }, [FS_HOST, AUTH_HOST]);
  await context.route('https://www.gstatic.com/firebasejs/**', async route => {
    const name = new URL(route.request().url()).pathname.split('/').pop();
    try {
      route.fulfill({ status: 200, contentType: 'text/javascript', body: await readFile(join(FIREBASE_SDK, name)) });
    } catch {
      route.fulfill({ status: 404, body: '' });
    }
  });
  await context.route(/https:\/\/(cdnjs\.cloudflare\.com|fonts\.(googleapis|gstatic)\.com)\/.*/, route =>
    route.fulfill({ status: 200, contentType: route.request().url().endsWith('.js') ? 'text/javascript' : 'text/css', body: '' }));
  const page = await context.newPage();
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  return page;
}

export async function resetEmulators() {
  await fetch(`http://${FS_HOST}/emulator/v1/projects/${PROJECT}/databases/(default)/documents`, { method: 'DELETE' });
  await fetch(`http://${AUTH_HOST}/emulator/v1/projects/${PROJECT}/accounts`, { method: 'DELETE' });
}

export async function seed() {
  const now = new Date().toISOString();
  await db.set('branches/b1', { name: 'Ebenezer Society' });
  await db.set('branches/b2', { name: 'Wesley Society' });
  await db.set('settings/customFields', { fields: [{ key: 'home_district', label: 'Home District', type: 'text' }] });
  await db.set('announcements/a1', { title: 'Youth Rally on Saturday', message: 'All members are invited to the circuit youth rally.', urgent: true, author: 'Circuit Youth Secretary', createdAt: now });
  await db.set('devotionals/d1', { verse: 'I can do all things through Christ.', verseRef: 'Philippians 4:13', message: 'Strength comes from Him.', prayer: 'Lord, strengthen us. Amen.', date: now, published: true });
  const member = async (id, data, pin) => {
    await db.set(`members/${id}`, { type: 'regular', branchId: 'b1', branchName: 'Ebenezer Society', createdAt: now, approvedAt: now, photoUrl: '', ...data });
    if (pin) await db.set(`memberSecrets/${id}`, { pinHash: await hashPin(pin) });
  };
  await member('kofi', { fullName: 'Kofi Boateng', contact: '0201112222', occupation: 'Teacher', approvalStatus: 'approved', email: 'kofi@example.com' }, '2580');
  await member('esi', { fullName: 'Esi Owusu', contact: '0203334444', occupation: 'Banker', approvalStatus: 'approved' }, '1357');
  await member('xss', { fullName: '<img src=x onerror="window.__xss=1">Evil', contact: '0205556666', occupation: '"><script>window.__xss=2</script>', approvalStatus: 'approved' }, '9512');
  await member('pending1', { fullName: 'Pending Person', contact: '0207778888', approvalStatus: 'pending' }, '3698');
  await member('legacy', { fullName: 'Legacy Member', contact: '0209990000', approvalStatus: 'approved', pin: '7531' });
}

export async function createAdmin(email, password, profile) {
  const res = await fetch(`http://${AUTH_HOST}/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password, returnSecureToken: true })
  });
  const { localId } = await res.json();
  if (profile) await db.set(`users/${localId}`, profile);
  return localId;
}

export async function fillPin(page, prefix, pin) {
  for (let i = 0; i < 4; i++) await page.fill(`#${prefix}${i + 1}`, pin[i]);
}
