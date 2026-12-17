// オフラインで動かすためのService Worker（v3：手動更新）
// - アプリのファイルは「承認済み」の版だけを配る。新しい版は裏で取り込んでおき、
//   設定画面で「更新する」を押すまで使わない。
// - パスワードのデータはIndexedDB（別のDB）にあり、ここでは扱わない。
const VERSION = '6';
const PREFIX = 'zkvault-';
const NEW_CACHE = PREFIX + VERSION;
const ASSETS = [
  './',
  './index.html',
  './app.js',
  './style.css',
  './manifest.webmanifest',
  './icon-192.png',
  './icon-512.png',
  './apple-touch-icon.png',
];

/* --- 承認済みの版を覚えておく小さな保存場所 --- */
function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('zkvault-sw', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function kvGet(k) {
  const d = await db();
  return new Promise((resolve) => {
    const g = d.transaction('kv').objectStore('kv').get(k);
    g.onsuccess = () => resolve(g.result);
    g.onerror = () => resolve(undefined);
  });
}
async function kvSet(k, v) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction('kv', 'readwrite');
    tx.objectStore('kv').put(v, k);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
async function approvedCache() {
  const a = await kvGet('approved');
  if (a && (await caches.has(a))) return a;
  return null;
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const c = await caches.open(NEW_CACHE);
    await c.addAll(ASSETS.map((u) => new Request(u, { cache: 'reload' })));
    // 初めて入れるときだけ、その版をそのまま承認する
    if (!(await approvedCache())) await kvSet('approved', NEW_CACHE);
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keep = new Set([await approvedCache(), NEW_CACHE]);
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => !keep.has(k)).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

// 承認済みの版のファイルだけを返す（ネットの最新版は勝手に使わない）
self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  event.respondWith((async () => {
    const name = (await approvedCache()) || NEW_CACHE;
    const cache = await caches.open(name);
    const hit = (await cache.match(req, { ignoreSearch: true })) ||
      (req.mode === 'navigate' ? await cache.match('./index.html') : undefined);
    if (hit) return hit;
    try {
      return await fetch(req);
    } catch {
      return new Response('オフラインです', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
  })());
});

self.addEventListener('message', (event) => {
  const port = event.ports && event.ports[0];
  const reply = (m) => { if (port) port.postMessage(m); };
  const type = event.data && event.data.type;
  event.waitUntil((async () => {
    if (type === 'status') {
      const a = await approvedCache();
      reply({ approved: a ? a.slice(PREFIX.length) : null, available: VERSION });
    } else if (type === 'approve') {
      await kvSet('approved', NEW_CACHE);
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== NEW_CACHE).map((k) => caches.delete(k)));
      reply({ ok: true, approved: VERSION });
    }
  })());
});
