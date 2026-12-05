/* RailCop TBU service worker: app shell cache so the cab display survives
   tunnels and dead spots. Telemetry itself is never cached. */
const CACHE = 'railcop-tbu-v1';
const SHELL = ['./', './index.html', './app.js', './style.css', './icon.svg',
  '/common/mqtt-packet.js', '/common/mqtt-client.js', '/common/geo.js', '/common/envelope.js'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((ks) =>
    Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.pathname.startsWith('/api/')) return;
  e.respondWith(
    fetch(e.request).then((r) => {
      if (r.ok) caches.open(CACHE).then((c) => c.put(e.request, r.clone()));
      return r;
    }).catch(() => caches.match(e.request))
  );
});
