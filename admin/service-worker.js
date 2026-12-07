// Service worker for the MYF admin portal: makes the portal open and work offline.
//
// * Portal files (HTML, JS, CSS, images): network first, so a new deploy is used straight away;
//   the cached copy is used when offline.
// * Versioned libraries from CDNs (Firebase SDK, Font Awesome, fonts): cache first — their URLs
//   change when the version changes.
// * /api/ calls and Firestore/Auth traffic are never cached (Firestore keeps its own offline copy).
const VERSION = 'myf-admin-v4';
const STATIC_CACHE = `${VERSION}-static`;
const CDN_CACHE = `${VERSION}-cdn`;

const PRECACHE = [
  '/', '/index.html', '/offline.html', '/styles.css', '/app.js', '/manifest.json',
  '/js/pin.js', '/js/encoding.js', '/js/sms.js', '/js/schedule.js', '/js/richtext.js', '/js/content.js', '/js/install.js',
  '/myf.png', '/favicon.png', '/admin-icons/admin-icon-192.png'
];
const CDN_PRECACHE = [
  'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js',
  'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js',
  'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js',
  'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css'
];
const CDN_HOSTS = ['www.gstatic.com', 'cdnjs.cloudflare.com', 'fonts.googleapis.com', 'fonts.gstatic.com'];

self.addEventListener('install', event => {
  event.waitUntil(Promise.all([
    caches.open(STATIC_CACHE).then(c => Promise.allSettled(PRECACHE.map(u => c.add(new Request(u, { cache: 'reload' }))))),
    caches.open(CDN_CACHE).then(c => Promise.allSettled(CDN_PRECACHE.map(u => c.add(u))))
  ]).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => !k.startsWith(VERSION)).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

function isCdn(url) {
  if (!CDN_HOSTS.includes(url.hostname)) return false;
  // Only static library files, never Firebase API traffic.
  return url.hostname !== 'www.gstatic.com' || url.pathname.startsWith('/firebasejs/');
}

self.addEventListener('fetch', event => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);

  if (isCdn(url)) {
    event.respondWith(
      caches.match(request).then(cached => cached || fetch(request).then(res => {
        if (res.ok || res.type === 'opaque') {
          const copy = res.clone();
          caches.open(CDN_CACHE).then(c => c.put(request, copy));
        }
        return res;
      }))
    );
    return;
  }

  if (url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;

  event.respondWith(
    fetch(request)
      .then(res => {
        if (res.ok && res.type === 'basic') {
          const copy = res.clone();
          caches.open(STATIC_CACHE).then(c => c.put(request, copy));
        }
        return res;
      })
      .catch(async () => {
        const cached = await caches.match(request, { ignoreSearch: request.mode === 'navigate' });
        if (cached) return cached;
        if (request.mode === 'navigate') return (await caches.match('/index.html')) || caches.match('/offline.html');
        return Response.error();
      })
  );
});
