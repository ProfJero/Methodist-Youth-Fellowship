// Service Worker for Methodist Youth Fellowship Admin Panel
const CACHE_NAME = 'myf-admin-cache-v1';
const DYNAMIC_CACHE = 'myf-admin-dynamic-v1';

// Assets to cache on install - only same-origin assets
const STATIC_ASSETS = [
  '/',
  '/index.html',
  '/offline.html',
  '/styles.css',
  '/app.js'
];

// Install event
self.addEventListener('install', event => {
  console.log('[Admin Service Worker] Installing...');
  
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => {
        console.log('[Admin Service Worker] Caching static assets');
        return cache.addAll(STATIC_ASSETS).catch(err => {
          console.log('Some assets failed to cache:', err);
          return Promise.resolve();
        });
      })
      .then(() => self.skipWaiting())
  );
});

// Activate event
self.addEventListener('activate', event => {
  console.log('[Admin Service Worker] Activating...');
  
  event.waitUntil(
    caches.keys().then(keys => {
      return Promise.all(
        keys.filter(key => key !== CACHE_NAME && key !== DYNAMIC_CACHE)
          .map(key => {
            console.log('[Admin Service Worker] Removing old cache:', key);
            return caches.delete(key);
          })
      );
    }).then(() => self.clients.claim())
  );
});

// Fetch event
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  
  // Skip non-GET requests
  if (event.request.method !== 'GET') {
    return fetch(event.request);
  }
  
  // Skip external resources (Firebase, CDNs) - let them load normally
  if (url.origin !== self.location.origin) {
    return fetch(event.request);
  }
  
  // Handle navigation requests (HTML pages)
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request)
        .then(response => {
          const responseClone = response.clone();
          caches.open(DYNAMIC_CACHE).then(cache => {
            cache.put(event.request, responseClone);
          });
          return response;
        })
        .catch(async () => {
          const cachedResponse = await caches.match(event.request);
          if (cachedResponse) {
            return cachedResponse;
          }
          return caches.match('/offline.html');
        })
    );
    return;
  }
  
  // For same-origin static assets
  event.respondWith(
    caches.match(event.request)
      .then(cachedResponse => {
        if (cachedResponse) {
          // Return cached version and update in background
          fetch(event.request).then(response => {
            if (response && response.status === 200) {
              caches.open(DYNAMIC_CACHE).then(cache => {
                cache.put(event.request, response);
              });
            }
          }).catch(() => {});
          return cachedResponse;
        }
        return fetch(event.request).then(response => {
          if (response && response.status === 200) {
            return caches.open(DYNAMIC_CACHE).then(cache => {
              cache.put(event.request, response.clone());
              return response;
            });
          }
          return response;
        });
      })
  );
});

// Handle push notifications for admin
self.addEventListener('push', event => {
  const data = event.data ? event.data.json() : {};
  
  const options = {
    body: data.body || 'New admin notification from Methodist Youth Fellowship',
    icon: '/admin-icons/admin-icon-192.png',
    badge: '/admin-icons/badge-72.png',
    vibrate: [200, 100, 200],
    data: {
      url: data.url || '/'
    },
    actions: [
      {
        action: 'open',
        title: 'Open Admin Panel',
        icon: '/admin-icons/admin-icon-96.png'
      },
      {
        action: 'dismiss',
        title: 'Dismiss',
        icon: '/admin-icons/admin-icon-96.png'
      }
    ]
  };
  
  event.waitUntil(
    self.registration.showNotification(data.title || 'MYF Admin', options)
  );
});

// Handle notification clicks
self.addEventListener('notificationclick', event => {
  event.notification.close();
  
  if (event.action === 'dismiss') {
    return;
  }
  
  const urlToOpen = event.notification.data?.url || '/';
  
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true })
      .then(windowClients => {
        for (let i = 0; i < windowClients.length; i++) {
          const client = windowClients[i];
          if (client.url === urlToOpen && 'focus' in client) {
            return client.focus();
          }
        }
        if (clients.openWindow) {
          return clients.openWindow(urlToOpen);
        }
      })
  );
});