/*
 * "Install the app" prompt, shared by the member site and the admin portal
 * (admin/js/install.js must stay an identical copy; a unit test checks this).
 *
 * Load it early as a classic script so the browser's install offer is never missed:
 *   <script src="assets/install.js" data-app-name="MYF Connect" data-app-id="members" data-icon="icons/icon-192.png"></script>
 *
 * - Android / Chrome / Edge / desktop: shows our own install card and opens the browser's install dialog in one tap.
 * - iPhone / iPad (Safari has no install dialog): shows short "Share → Add to Home Screen" steps.
 * - Never shows when already installed (opened from the home screen). "Not now" hides it for a few days.
 * - Any element with [data-install-app] becomes an "Install app" button that only appears when installing is possible.
 */
(function () {
  'use strict';
  if (window.MYFInstall) return;
  var script = document.currentScript || {};
  var data = script.dataset || {};
  var NAME = data.appName || 'this app';
  var ICON = data.icon || 'favicon.png';
  var KEY = 'myfInstall:' + (data.appId || 'app');
  var DAY = 86400000;
  var deferred = null;
  var card = null;

  function store(v) {
    try {
      if (v === undefined) return JSON.parse(localStorage.getItem(KEY)) || {};
      localStorage.setItem(KEY, JSON.stringify(v));
    } catch (e) { /* private mode */ }
    return {};
  }

  function standalone() {
    return (window.matchMedia && (matchMedia('(display-mode: standalone)').matches || matchMedia('(display-mode: fullscreen)').matches ||
      matchMedia('(display-mode: minimal-ui)').matches)) || window.navigator.standalone === true;
  }

  var ua = navigator.userAgent || '';
  var isIOS = /iphone|ipad|ipod/i.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  var isIOSSafari = isIOS && /safari/i.test(ua) && !/crios|fxios|edgios|opios|gsa\/|instagram|fban|fbav/i.test(ua);

  function canInstall() { return !standalone() && !store().installed && (!!deferred || isIOSSafari); }

  function snoozed() {
    var s = store();
    if (!s.dismissedAt) return false;
    var days = (s.dismissCount || 1) >= 3 ? 14 : 3;
    return Date.now() - s.dismissedAt < days * DAY;
  }

  // ---------- UI ----------
  var CSS = '' +
    '.myf-inst{position:fixed;left:50%;transform:translate(-50%,140%);bottom:calc(var(--myf-install-offset,0px) + 12px + env(safe-area-inset-bottom));' +
    'width:min(440px,calc(100vw - 24px));z-index:9000;background:#fff;color:#1b1357;border-radius:20px;box-shadow:0 18px 50px rgba(18,12,61,.28),0 0 0 1px rgba(36,26,107,.06);' +
    'padding:16px;font:14px/1.45 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;transition:transform .35s cubic-bezier(.2,.8,.2,1),opacity .35s;opacity:0}' +
    '.myf-inst.show{transform:translate(-50%,0);opacity:1}' +
    '.myf-inst-top{display:flex;gap:12px;align-items:center;padding-right:34px}' +
    '.myf-inst-top img{width:52px;height:52px;border-radius:14px;flex:0 0 auto;box-shadow:0 2px 8px rgba(18,12,61,.18);background:#1b1357}' +
    '.myf-inst-top strong{display:block;font-size:16px;font-weight:700;line-height:1.25}' +
    '.myf-inst-top p{margin:2px 0 0;color:#5b5878;font-size:13px}' +
    '.myf-inst-actions{display:flex;gap:8px;margin-top:14px}' +
    '.myf-inst-actions button{flex:1;min-height:46px;border-radius:12px;font-family:inherit;font-weight:600;font-size:15px;line-height:1;cursor:pointer;border:1px solid #e1ddf2;background:#fff;color:#241a6b}' +
    '.myf-inst-actions .myf-inst-go{background:#241a6b;border-color:#241a6b;color:#fff}' +
    '.myf-inst-actions .myf-inst-go:hover{background:#1b1357}' +
    '.myf-inst-x{position:absolute;top:8px;right:8px;width:40px;height:40px;border:0;border-radius:50%;background:transparent;color:#8a86a3;font-size:22px;line-height:1;cursor:pointer}' +
    '.myf-inst-x:hover{background:#f4f2fc;color:#241a6b}' +
    '.myf-inst ol{margin:12px 0 0;padding:0;list-style:none;display:grid;gap:8px}' +
    '.myf-inst li{display:flex;align-items:center;gap:10px;background:#f6f5fb;border-radius:12px;padding:10px 12px;font-size:14px}' +
    '.myf-inst li b{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:50%;background:#241a6b;color:#fff;font-size:12px;flex:0 0 auto}' +
    '.myf-inst li svg{width:20px;height:20px;flex:0 0 auto;color:#0a84ff}' +
    '.myf-inst-arrow{display:block;width:0;height:0;margin:10px auto -6px;border:9px solid transparent;border-top-color:#241a6b;animation:myfInstBob 1.2s ease-in-out infinite}' +
    '@keyframes myfInstBob{50%{transform:translateY(5px)}}' +
    '@media (prefers-reduced-motion:reduce){.myf-inst{transition:none}.myf-inst-arrow{animation:none}}' +
    '@media print{.myf-inst{display:none}}';

  var SHARE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12"/><path d="M8 7l4-4 4 4"/><path d="M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7"/></svg>';
  var ADD = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="M12 8v8M8 12h8"/></svg>';

  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }

  function ensureStyles() {
    if (document.getElementById('myf-inst-css')) return;
    var st = document.createElement('style');
    st.id = 'myf-inst-css';
    st.textContent = CSS;
    document.head.appendChild(st);
  }

  function hide(remember) {
    if (remember) {
      var s = store();
      s.dismissedAt = Date.now();
      s.dismissCount = (s.dismissCount || 0) + 1;
      store(s);
    }
    if (!card) return;
    var c = card;
    card = null;
    c.classList.remove('show');
    setTimeout(function () { c.remove(); }, 400);
  }

  function show(force) {
    if (card || !canInstall() || (!force && snoozed())) return false;
    if (!force && document.querySelector('.modal-overlay, .modal.open, [role="dialog"][aria-modal="true"]')) return false;
    ensureStyles();
    card = document.createElement('div');
    card.className = 'myf-inst';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-labelledby', 'myfInstTitle');
    var top = '<div class="myf-inst-top"><img src="' + esc(ICON) + '" alt=""><div><strong id="myfInstTitle">Install ' + esc(NAME) + '</strong>';
    if (deferred) {
      card.innerHTML = top + '<p>Open it from your home screen like any app. It loads faster and works offline.</p></div></div>' +
        '<div class="myf-inst-actions"><button type="button" class="myf-inst-later">Not now</button><button type="button" class="myf-inst-go">Install</button></div>' +
        '<button type="button" class="myf-inst-x" aria-label="Close">&times;</button>';
    } else {
      card.innerHTML = top + '<p>Add it to your Home Screen in three taps:</p></div></div>' +
        '<ol><li><b>1</b><span>Tap the <strong>Share</strong> button</span>' + SHARE + '</li>' +
        '<li><b>2</b><span>Choose <strong>Add to Home Screen</strong></span>' + ADD + '</li>' +
        '<li><b>3</b><span>Tap <strong>Add</strong> in the top corner</span></li></ol>' +
        '<div class="myf-inst-actions"><button type="button" class="myf-inst-later">Got it</button></div>' +
        (/iphone|ipod/i.test(ua) ? '<span class="myf-inst-arrow" aria-hidden="true"></span>' : '') + // Safari's Share button is below on iPhone
        '<button type="button" class="myf-inst-x" aria-label="Close">&times;</button>';
    }
    card.querySelector('.myf-inst-x').addEventListener('click', function () { hide(true); });
    card.querySelector('.myf-inst-later').addEventListener('click', function () { hide(true); });
    var go = card.querySelector('.myf-inst-go');
    if (go) go.addEventListener('click', install);
    document.body.appendChild(card);
    requestAnimationFrame(function () { requestAnimationFrame(function () { if (card) card.classList.add('show'); }); });
    return true;
  }

  function install() {
    if (!deferred) { hide(false); return show(true); }
    var evt = deferred;
    deferred = null;
    hide(false);
    try {
      evt.prompt();
      Promise.resolve(evt.userChoice).then(function (choice) {
        if (choice && choice.outcome === 'accepted') { var s = store(); s.installed = true; store(s); }
        else { var d = store(); d.dismissedAt = Date.now(); d.dismissCount = (d.dismissCount || 0) + 1; store(d); }
        sync();
      });
    } catch (e) { sync(); }
    return true;
  }

  // Install buttons placed in the page.
  function sync() {
    var ok = canInstall();
    var btns = document.querySelectorAll('[data-install-app]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].hidden = !ok;
      if (!btns[i].__myfBound) {
        btns[i].__myfBound = true;
        btns[i].addEventListener('click', function (e) { e.preventDefault(); install(); });
      }
    }
  }

  function scheduleCard() {
    setTimeout(function () { if (!show(false)) setTimeout(function () { show(false); }, 8000); }, 2500);
  }

  window.addEventListener('beforeinstallprompt', function (e) {
    e.preventDefault(); // we show our own card instead of the mini-infobar
    deferred = e;
    sync();
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', scheduleCard);
    else scheduleCard();
  });

  window.addEventListener('appinstalled', function () {
    var s = store();
    s.installed = true;
    store(s);
    deferred = null;
    hide(false);
    sync();
  });

  function ready() {
    sync();
    // Watch for install buttons added later (pages render their menus with JavaScript).
    if (window.MutationObserver) {
      var pending = false;
      new MutationObserver(function () {
        if (pending) return;
        pending = true;
        setTimeout(function () { pending = false; sync(); }, 50);
      }).observe(document.body, { childList: true, subtree: true });
    }
    if (isIOSSafari && canInstall()) scheduleCard();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready);
  else ready();

  window.MYFInstall = { canInstall: canInstall, show: function () { return show(true); }, install: install, hide: hide };
})();
