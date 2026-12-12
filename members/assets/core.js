// Shared runtime for the MYF member site.
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import { getFirestore, connectFirestoreEmulator } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js';
import {
  getAuth, onAuthStateChanged, signInWithCustomToken, signOut, connectAuthEmulator
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';

// Firebase web config is public by design; access is enforced by firestore.rules.
export const firebaseConfig = {
  apiKey: 'AIzaSyBg1zkYh-9n2-xRVUqDxSBigYct6NJNbIM',
  authDomain: 'methodist-youth-fellowship.firebaseapp.com',
  projectId: 'methodist-youth-fellowship',
  storageBucket: 'methodist-youth-fellowship.firebasestorage.app',
  messagingSenderId: '229227093608',
  appId: '1:229227093608:web:353cef3049184ad295a5dd'
};

export const app = initializeApp(firebaseConfig);
export const db = getFirestore(app);
export const auth = getAuth(app);

// Automated tests point the site at the local Firebase emulators (never set in production).
if (window.__MYF_EMULATORS__) {
  const { firestore, auth: authUrl } = window.__MYF_EMULATORS__;
  const [h, p] = firestore.split(':');
  connectFirestoreEmulator(db, h, Number(p));
  connectAuthEmulator(auth, authUrl, { disableWarnings: true });
}

// Remove the insecure "logged in" flags written by the previous version of the site.
try {
  ['mcg_logged_in', 'mcg_member_id', 'mcg_member_name', 'mcg_member_phone'].forEach(k => localStorage.removeItem(k));
} catch { /* storage unavailable */ }

// ---------------- session ----------------
let sessionPromise = null;

/** Resolves to { user, memberId, name } for a signed-in member, or null. */
export function getSession() {
  if (!sessionPromise) {
    sessionPromise = new Promise(resolve => {
      const unsub = onAuthStateChanged(auth, async user => {
        unsub();
        resolve(await sessionFromUser(user));
      });
    });
  }
  return sessionPromise;
}

async function sessionFromUser(user) {
  if (!user) return null;
  try {
    const { claims } = await user.getIdTokenResult();
    if (claims.role !== 'member' || typeof claims.memberId !== 'string') return null;
    let name = '';
    try { name = sessionStorage.getItem('myf_name') || ''; } catch { /* ignore */ }
    return { user, memberId: claims.memberId, name };
  } catch {
    return null;
  }
}

export async function loginWithToken(token, name) {
  const cred = await signInWithCustomToken(auth, token);
  try { sessionStorage.setItem('myf_name', name || ''); } catch { /* ignore */ }
  sessionPromise = Promise.resolve(await sessionFromUser(cred.user));
  return sessionPromise;
}

export async function logout(redirect = 'index.html') {
  try { await signOut(auth); } catch { /* ignore */ }
  try { sessionStorage.removeItem('myf_name'); } catch { /* ignore */ }
  sessionPromise = Promise.resolve(null);
  window.location.href = redirect;
}

// ---------------- API ----------------
export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data || {};
  }
}

export async function api(path, body = {}, { authed = false } = {}) {
  const headers = { 'content-type': 'application/json' };
  if (authed) {
    const user = auth.currentUser;
    if (!user) throw new ApiError('Please log in again.', 401);
    headers.authorization = `Bearer ${await user.getIdToken()}`;
  }
  let res;
  try {
    res = await fetch(`/api/${path}`, { method: 'POST', headers, body: JSON.stringify(body) });
  } catch {
    throw new ApiError('You appear to be offline. Check your connection and try again.', 0);
  }
  let data = {};
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok || data.ok === false) {
    const fallback = res.status === 404
      ? 'The server API is not deployed yet. Please contact the administrator.'
      : 'Something went wrong. Please try again.';
    throw new ApiError(data.error || fallback, res.status, data);
  }
  return data;
}

// ---------------- helpers ----------------
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
export function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[&<>"'`]/g, c => ESC[c]);
}

export function toDate(v) {
  if (!v) return null;
  if (typeof v.toDate === 'function') return v.toDate();
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDate(v, opts = { day: 'numeric', month: 'short', year: 'numeric' }) {
  const d = toDate(v);
  return d ? d.toLocaleDateString('en-GB', opts) : '';
}

export function initials(name = '') {
  const parts = String(name).trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] || '') + (parts.length > 1 ? parts[parts.length - 1][0] : '')).toUpperCase() || '?';
}

/** Only allow Cloudinary-hosted https images (defence against stored javascript: URLs). */
export function safeImageUrl(url) {
  return typeof url === 'string' && /^https:\/\/res\.cloudinary\.com\/[^\s"'<>]+$/.test(url) ? url : '';
}

/** Adds a Cloudinary transformation for small, fast avatars. */
export function cloudinaryThumb(url, size = 160) {
  const safe = safeImageUrl(url);
  if (!safe) return '';
  return safe.replace('/image/upload/', `/image/upload/c_fill,g_face,w_${size},h_${size},q_auto,f_auto/`);
}

export function avatarHtml(member, { size = 48, online = false, extra = '' } = {}) {
  const img = cloudinaryThumb(member?.photoUrl, size * 2);
  return `<span class="avatar" style="--size:${Number(size)}px" aria-hidden="true">${
    img ? `<img src="${esc(img)}" alt="" loading="lazy">` : esc(initials(member?.fullName))
  }${online ? '<span class="online-dot" title="Online"></span>' : ''}${extra}</span>`;
}

export function phoneHref(phone) {
  return `tel:${String(phone || '').replace(/[^\d+]/g, '')}`;
}

export function whatsappHref(phone) {
  let d = String(phone || '').replace(/\D/g, '');
  if (/^0\d{9}$/.test(d)) d = '233' + d.slice(1);
  return `https://wa.me/${d}`;
}

// ---------------- toasts ----------------
function toastRegion() {
  let r = document.querySelector('.toast-region');
  if (!r) {
    r = document.createElement('div');
    r.className = 'toast-region';
    r.setAttribute('role', 'status');
    r.setAttribute('aria-live', 'polite');
    document.body.appendChild(r);
  }
  return r;
}

export function toast(message, type = 'success', ms = 4500) {
  const icons = { success: 'fa-circle-check', error: 'fa-circle-exclamation', warning: 'fa-triangle-exclamation', info: 'fa-circle-info' };
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<i class="fa-solid ${icons[type] || icons.info}" aria-hidden="true"></i><span>${esc(message)}</span>`;
  toastRegion().appendChild(el);
  setTimeout(() => el.remove(), ms);
}

// ---------------- modal ----------------
export function openModal({ title = '', body = '', footer = '', labelledBy = 'modal-title', onClose } = {}) {
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.innerHTML = `
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="${labelledBy}">
      ${title ? `<div class="modal-head"><h2 id="${labelledBy}">${title}</h2>
        <button class="modal-close" type="button" aria-label="Close"><i class="fa-solid fa-xmark"></i></button></div>` : ''}
      ${body}
      ${footer ? `<div class="modal-foot">${footer}</div>` : ''}
    </div>`;
  const previouslyFocused = document.activeElement;
  const close = () => {
    backdrop.remove();
    document.removeEventListener('keydown', onKey);
    if (previouslyFocused && previouslyFocused.focus) previouslyFocused.focus();
    if (onClose) onClose();
  };
  const onKey = e => { if (e.key === 'Escape') close(); };
  backdrop.addEventListener('click', e => { if (e.target === backdrop) close(); });
  backdrop.querySelectorAll('.modal-close, [data-close]').forEach(b => b.addEventListener('click', close));
  document.addEventListener('keydown', onKey);
  document.body.appendChild(backdrop);
  const focusable = backdrop.querySelector('input, select, textarea, button:not(.modal-close), a[href]') || backdrop.querySelector('.modal-close');
  if (focusable) setTimeout(() => focusable.focus(), 30);
  return { el: backdrop, close };
}

// ---------------- PIN inputs ----------------
export function setupPinGroup(group) {
  const inputs = [...group.querySelectorAll('input')];
  inputs.forEach((input, i) => {
    input.addEventListener('input', () => {
      input.value = input.value.replace(/\D/g, '').slice(-1);
      group.classList.remove('invalid');
      if (input.value && inputs[i + 1]) inputs[i + 1].focus();
    });
    input.addEventListener('keydown', e => {
      if (e.key === 'Backspace' && !input.value && inputs[i - 1]) { inputs[i - 1].focus(); inputs[i - 1].value = ''; e.preventDefault(); }
      if (e.key === 'ArrowLeft' && inputs[i - 1]) { inputs[i - 1].focus(); e.preventDefault(); }
      if (e.key === 'ArrowRight' && inputs[i + 1]) { inputs[i + 1].focus(); e.preventDefault(); }
    });
    input.addEventListener('focus', () => input.select());
    input.addEventListener('paste', e => {
      e.preventDefault();
      const digits = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '').slice(0, inputs.length);
      digits.split('').forEach((d, k) => { if (inputs[k]) inputs[k].value = d; });
      (inputs[Math.min(digits.length, inputs.length - 1)] || inputs[0]).focus();
    });
  });
  return {
    value: () => inputs.map(x => x.value).join(''),
    clear: () => { inputs.forEach(x => { x.value = ''; }); inputs[0].focus(); },
    invalid: () => { group.classList.remove('invalid'); void group.offsetWidth; group.classList.add('invalid'); },
    focus: () => inputs[0].focus()
  };
}

export function pinGroupHtml(idPrefix, label) {
  return `<div class="pin-group" role="group" aria-label="${esc(label)}">
    ${[1, 2, 3, 4].map(n => `<input id="${idPrefix}${n}" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="1" autocomplete="off" aria-label="${esc(label)} digit ${n}">`).join('')}
  </div>`;
}

export function setBusy(button, busy, label) {
  if (!button) return;
  if (busy) {
    button.dataset.label = button.innerHTML;
    button.innerHTML = `<span class="spinner" aria-hidden="true"></span> ${esc(label || 'Please wait…')}`;
    button.disabled = true;
  } else {
    button.innerHTML = button.dataset.label || button.innerHTML;
    button.disabled = false;
  }
}

// ---------------- shell (header / footer / tab bar) ----------------
export async function renderShell(active) {
  const session = await getSession();
  const header = document.getElementById('site-header');
  const footer = document.getElementById('site-footer');
  const cur = key => (key === active ? ' aria-current="page"' : '');
  const lock = session ? '' : ' <i class="fa-solid fa-lock nav-lock" aria-label="members only"></i>';

  if (header) {
    header.className = 'site-header';
    header.innerHTML = `
      <div class="inner">
        <a class="brand" href="index.html">
          <img src="myf.png" alt="" width="42" height="42">
          <span class="brand-text"><strong>Methodist Youth Fellowship</strong><span>Asamankese Circuit</span></span>
        </a>
        <nav class="main-nav" aria-label="Main">
          <a href="index.html"${cur('home')}><i class="fa-solid fa-house" aria-hidden="true"></i> Home</a>
          <a href="directory.html"${cur('community')}><i class="fa-solid fa-users" aria-hidden="true"></i> Community${lock}</a>
          <a href="data.html"${cur('data')}><i class="fa-solid fa-wifi" aria-hidden="true"></i> Buy Data</a>
          ${session ? `
            <a href="profile.html"${cur('profile')} class="user-chip"><i class="fa-solid fa-circle-user" aria-hidden="true"></i> My Profile</a>
            <button class="nav-btn" type="button" data-logout><i class="fa-solid fa-right-from-bracket" aria-hidden="true"></i> Log out</button>
          ` : `
            <a href="login.html"${cur('login')}><i class="fa-solid fa-right-to-bracket" aria-hidden="true"></i> Log in</a>
            <a href="register.html" class="nav-cta"${cur('register')}><i class="fa-solid fa-user-plus" aria-hidden="true"></i> Join MYF</a>
          `}
        </nav>
        <button type="button" class="install-pill" data-install-app hidden><i class="fa-solid fa-download" aria-hidden="true"></i> <span>Install app</span></button>
      </div>`;
  }

  let tabbar = document.querySelector('.tabbar');
  if (!tabbar) {
    tabbar = document.createElement('nav');
    tabbar.className = 'tabbar';
    tabbar.setAttribute('aria-label', 'Main');
    document.body.appendChild(tabbar);
  }
  tabbar.innerHTML = `
    <a href="index.html"${cur('home')}><i class="fa-solid fa-house" aria-hidden="true"></i>Home</a>
    <a href="directory.html"${cur('community')}><i class="fa-solid fa-users" aria-hidden="true"></i>Community</a>
    <a href="data.html"${cur('data')}><i class="fa-solid fa-wifi" aria-hidden="true"></i>Data</a>
    ${session ? `
      <a href="profile.html"${cur('profile')}><i class="fa-solid fa-circle-user" aria-hidden="true"></i>Profile</a>
      <button type="button" data-logout><i class="fa-solid fa-right-from-bracket" aria-hidden="true"></i>Log out</button>
    ` : `
      <a href="login.html"${cur('login')}><i class="fa-solid fa-right-to-bracket" aria-hidden="true"></i>Log in</a>
      <a href="register.html"${cur('register')}><i class="fa-solid fa-user-plus" aria-hidden="true"></i>Join</a>
    `}`;

  document.querySelectorAll('[data-logout]').forEach(b => b.addEventListener('click', () => logout()));

  if (footer) {
    footer.className = 'site-footer';
    footer.innerHTML = `
      <div class="inner">
        <span>© ${new Date().getFullYear()} Methodist Youth Fellowship · Asamankese Circuit, Ghana</span>
        <span class="motto">We Work · We Witness · We Worship</span>
      </div>`;
  }
  registerServiceWorker();
  return session;
}

function registerServiceWorker() {
  if (!('serviceWorker' in navigator) || location.protocol !== 'https:') return;
  const reg = () => navigator.serviceWorker.register('/service-worker.js').catch(() => {});
  if (document.readyState === 'complete') reg();
  else window.addEventListener('load', reg, { once: true });
}
