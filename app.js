'use strict';
/*
 * ZK Vault（ローカル版） v2
 * - データはこの端末のブラウザ内（IndexedDB）にだけ保存
 * - マスターパスワード → PBKDF2-SHA256（60万回）→ AES-GCM 256bit で暗号化
 * - 平文のパスワードは保存しない。鍵は取り出し不可（non-extractable）でメモリ上のみ
 */
(() => {
  const DB_NAME = 'zkvault-local';
  const STORE = 'kv';
  const RECORD_KEY = 'vault';
  const ITERATIONS = 600000;
  const MIN_MASTER_LEN = 10;
  const AUTO_LOCK_MS = 5 * 60 * 1000;
  const HIDDEN_LOCK_MS = 60 * 1000;
  const CLIPBOARD_CLEAR_MS = 30 * 1000;
  const BACKUP_REMIND_DAYS = 30;
  const APP_VERSION = '6';

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const app = document.getElementById('app');
  const sheetEl = document.getElementById('sheet');
  const fileInput = document.getElementById('file');
  const csvInput = document.getElementById('csvfile');

  const state = {
    view: 'loading',          // setup | unlock | main | edit | io | csvmap | import | changepw
    tab: 'passwords',         // passwords | favorites | categories | tags | settings
    key: null,
    dekRaw: null,
    unlockedBy: null,
    pendingRK: null,
    rkFirst: false,
    pendingPasskey: null,
    confirmPkOff: false,
    importMode: 'pw',
    record: null,
    entries: [],
    categories: [],
    query: '',
    sort: 'name',
    filter: null,             // {type:'category'|'tag', value}
    expandedId: null,
    revealId: null,
    draft: null,
    confirmDelete: false,
    confirmCat: null,
    ioTab: 'export',
    exportKind: 'backup',
    csv: null,
    pendingImport: null,
    pendingImportName: '',
    error: '',
    info: '',
    notice: '',
    persisted: null,
    gen: { mode: 'normal', lengths: { normal: 16, pron: 14, pin: 6 }, upper: true, lower: true, digits: true, symbols: false, noAmbiguous: true, symbolSet: null },
    genValue: null,
    genHistory: [],
    genShowHistory: false,
    lastActivity: Date.now(),
    hiddenAt: null,
    upd: { status: 'idle', approved: null, available: null },
  };

  /* ================= アイコン ================= */
  const P = {
    key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3 20 3m-3 3 3 3m-6 0 2.5 2.5"/>',
    star: '<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>',
    folder: '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
    tag: '<path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
    eyeoff: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
    search: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
    sort: '<path d="M7 3v18M3 7l4-4 4 4M17 21V3M13 17l4 4 4-4"/>',
    plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
    wand: '<path d="M15 4V2M15 16v-2M8 9h2M20 9h2M17.8 11.8 19 13M17.8 6.2 19 5M3 21l9-9M12.2 6.2 11 5"/>',
    more: '<circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/>',
    ext: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
    refresh: '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>',
    right: '<polyline points="9 18 15 12 9 6"/>',
    left: '<polyline points="15 18 9 12 15 6"/>',
    lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    share: '<path d="M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8"/><polyline points="16 6 12 2 8 6"/><line x1="12" y1="2" x2="12" y2="15"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
    trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
    file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
    archive: '<rect x="2" y="3" width="20" height="5" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8M10 12h4"/>',
    check: '<polyline points="20 6 9 17 4 12"/>',
    history: '<path d="M3 3v5h5"/><path d="M3.05 13A9 9 0 1 0 6 5.3L3 8"/><path d="M12 7v5l4 2"/>',
    lines: '<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="14" y2="17"/>',
    speak: '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.5 8.5a5 5 0 0 1 0 7M19 5a10 10 0 0 1 0 14"/>',
    hash: '<line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/>',
    face: '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><path d="M9 9v1M15 9v1M12 9v4h-1M9 16c1.5 1 4.5 1 6 0"/>',
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
  };
  const icon = (n, cls = '') => `<svg class="ic ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n]}</svg>`;

  /* ================= IndexedDB ================= */
  let dbPromise = null;
  function idb() {
    if (!dbPromise) {
      dbPromise = new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, 1);
        req.onupgradeneeded = () => req.result.createObjectStore(STORE);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    return dbPromise;
  }
  async function dbGet(k) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const r = db.transaction(STORE).objectStore(STORE).get(k);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }
  async function dbSet(k, v) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).put(v, k);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function dbDel(k) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).delete(k);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  /* ================= 暗号 ================= */
  function toB64(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function fromB64(str) {
    const s = atob(str);
    const u8 = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) u8[i] = s.charCodeAt(i);
    return u8;
  }
  async function deriveKey(password, salt, iterations) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptData(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
    return { iv: toB64(iv), ct: toB64(ct) };
  }
  async function decryptData(key, rec) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(rec.iv) }, key, fromB64(rec.ct));
    return JSON.parse(dec.decode(pt));
  }
  /* ---- データ鍵（DEK）と、それを開くための鍵（KEK） ----
   * データは1本の「データ鍵」で暗号化し、そのデータ鍵を
   * マスターパスワード／回復キー／Face ID（パスキー）のそれぞれで包んで保存する。 */
  const randBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
  async function hkdfKey(bytes, salt, info) {
    const base = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function wrapDek(kek, raw) {
    const iv = randBytes(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kek, raw);
    return { iv: toB64(iv), ct: toB64(ct) };
  }
  async function unwrapDek(kek, w) {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(w.iv) }, kek, fromB64(w.ct)));
  }
  const importDek = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  async function masterWrap(pw, raw) {
    const salt = randBytes(16);
    const kek = await deriveKey(pw, salt, ITERATIONS);
    return { salt: toB64(salt), iter: ITERATIONS, ...(await wrapDek(kek, raw)) };
  }
  const isLegacy = (rec) => !rec.wraps;
  async function openDekWith(rec, how, secret) {
    const w = rec.wraps && rec.wraps[how];
    if (!w) throw new Error('none');
    let kek;
    if (how === 'master') kek = await deriveKey(secret, fromB64(w.salt), w.iter);
    else if (how === 'recovery') kek = await hkdfKey(enc.encode(normRK(secret)), fromB64(w.salt), 'zkvault-recovery');
    else kek = await hkdfKey(secret, fromB64(w.prfSalt), 'zkvault-passkey');
    return unwrapDek(kek, w);
  }
  // 開く。古い形式（v1・v2）はマスターパスワードで開いたときに新しい形式へ移す
  async function openRecord(rec, how, secret) {
    if (isLegacy(rec)) {
      if (how !== 'master') throw new Error('legacy');
      const oldKey = await deriveKey(secret, fromB64(rec.salt), rec.iter);
      const data = await decryptData(oldKey, rec);
      const raw = randBytes(32);
      const key = await importDek(raw);
      const nrec = await buildRecord(key, { master: await masterWrap(secret, raw) }, data, rec.lastBackup);
      return { raw, key, data, rec: nrec, migrated: true };
    }
    const raw = await openDekWith(rec, how, secret);
    const key = await importDek(raw);
    const data = await decryptData(key, rec);
    return { raw, key, data, rec };
  }
  async function buildRecord(key, wraps, data, lastBackup) {
    const { iv, ct } = await encryptData(key, data);
    return { app: 'zkvault-local', v: 3, wraps, iv, ct, lastBackup: lastBackup || null };
  }
  const vaultData = () => ({ entries: state.entries, categories: state.categories });
  async function persist() {
    const rec = await buildRecord(state.key, state.record.wraps, vaultData(), state.record.lastBackup);
    await dbSet(RECORD_KEY, rec);
    state.record = rec;
  }
  async function saveWraps(wraps, extra) {
    state.record = { ...state.record, ...(extra || {}), wraps };
    await persist();
  }
  function isValidRecord(r) {
    if (!r || r.app !== 'zkvault-local' || typeof r.iv !== 'string' || typeof r.ct !== 'string') return false;
    if (r.wraps) { const m = r.wraps.master; return !!m && typeof m.salt === 'string' && Number.isInteger(m.iter) && m.iter >= 100000; }
    return typeof r.salt === 'string' && Number.isInteger(r.iter) && r.iter >= 100000;
  }

  /* ---- 回復キー ---- */
  const RK_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 見間違えやすいI・O・0・1は使わない
  const newRecoveryKey = () => [...randBytes(24)].map((b) => RK_ABC[b & 31]).join('').match(/.{4}/g).join('-');
  function normRK(s) { return String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }
  async function recoveryWrap(rk, raw) {
    const salt = randBytes(16);
    const kek = await hkdfKey(enc.encode(normRK(rk)), salt, 'zkvault-recovery');
    return { salt: toB64(salt), createdAt: Date.now(), ...(await wrapDek(kek, raw)) };
  }

  /* ---- Face ID（パスキーのPRF拡張） ---- */
  const passkeySupported = () => !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
  async function passkeyPrf(credId, prfSalt) {
    const a = await navigator.credentials.get({ publicKey: {
      challenge: randBytes(32), rpId: location.hostname, userVerification: 'required', timeout: 120000,
      allowCredentials: [{ type: 'public-key', id: fromB64(credId) }],
      extensions: { prf: { eval: { first: fromB64(prfSalt) } } },
    } });
    const r = a.getClientExtensionResults();
    const out = r && r.prf && r.prf.results && r.prf.results.first;
    if (!out) throw Object.assign(new Error('noprf'), { code: 'noprf' });
    return new Uint8Array(out);
  }
  async function passkeyCreate() {
    const prfSalt = randBytes(32);
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { name: 'ZK Vault', id: location.hostname },
      user: { id: randBytes(16), name: 'ZK Vault', displayName: 'ZK Vault' },
      challenge: randBytes(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
      timeout: 120000,
      extensions: { prf: { eval: { first: prfSalt } } },
    } });
    const r = cred.getClientExtensionResults();
    if (!r || !r.prf || r.prf.enabled === false) throw Object.assign(new Error('noprf'), { code: 'noprf' });
    const out = r.prf.results && r.prf.results.first;
    return { credId: toB64(new Uint8Array(cred.rawId)), prfSalt: toB64(prfSalt), out: out ? new Uint8Array(out) : null };
  }
  async function passkeyWrap(p, out, raw) {
    const kek = await hkdfKey(out, fromB64(p.prfSalt), 'zkvault-passkey');
    return { credId: p.credId, prfSalt: p.prfSalt, createdAt: Date.now(), ...(await wrapDek(kek, raw)) };
  }
  function passkeyErrorText(e) {
    const n = e && (e.code || e.name);
    if (n === 'noprf') return 'このブラウザでは、Face IDでの暗号化に対応していません。iOS 18.4以降のSafariでお試しください。';
    if (n === 'NotAllowedError') return 'Face IDがキャンセルされたか、時間切れになりました。';
    if (n === 'InvalidStateError') return 'この端末にはすでにZK Vaultのパスキーがあります。「パスワード」アプリで古いものを削除してからお試しください。';
    if (n === 'SecurityError') return 'このページではパスキーを使えません（HTTPSで開いているか確認してください）。';
    return 'Face IDの処理に失敗しました。';
  }

  // 古い版のデータも読めるように補う
  function normalizeEntry(e) {
    return {
      id: e.id || newId(),
      title: String(e.title || ''),
      username: String(e.username || ''),
      password: String(e.password || ''),
      url: String(e.url || ''),
      note: String(e.note || ''),
      fields: Array.isArray(e.fields) ? e.fields.map((f) => ({ label: String(f.label || ''), value: String(f.value || ''), secret: !!f.secret })) : [],
      category: String(e.category || ''),
      tags: Array.isArray(e.tags) ? e.tags.map(String).filter(Boolean) : [],
      favorite: !!e.favorite,
      createdAt: e.createdAt || e.updatedAt || Date.now(),
      updatedAt: e.updatedAt || e.createdAt || Date.now(),
    };
  }
  function loadData(data) {
    state.entries = Array.isArray(data.entries) ? data.entries.map(normalizeEntry) : [];
    const cats = new Set(Array.isArray(data.categories) ? data.categories.map(String).filter(Boolean) : []);
    state.entries.forEach((e) => e.category && cats.add(e.category));
    state.categories = [...cats];
  }

  /* ================= パスワード生成 ================= */
  const CHARS = { upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', lower: 'abcdefghijklmnopqrstuvwxyz', digits: '0123456789', symbols: '!@#$%&*+-=?^_~' };
  const AMBIG = /[IOlo10]/g;
  const ALL_SYMBOLS = '!@#$%^&*()_+-=[]{}|;:,.<>?~';
  const COMMON_SYMBOLS = '!#$&_-:?';
  const GEN_PREF_KEY = 'zkvault-gen';
  const symbolsOf = (g) => [...ALL_SYMBOLS].filter((c) => (g.symbolSet ?? ALL_SYMBOLS).includes(c)).join('');
  function randInt(n) {
    const limit = Math.floor(0x100000000 / n) * n;
    const a = new Uint32Array(1);
    for (;;) { crypto.getRandomValues(a); if (a[0] < limit) return a[0] % n; }
  }
  function shuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) { const j = randInt(i + 1); [arr[i], arr[j]] = [arr[j], arr[i]]; }
    return arr;
  }
  function genNormal(g) {
    const pool = { ...CHARS, symbols: symbolsOf(g) };
    const sets = ['upper', 'lower', 'digits', 'symbols'].filter((k) => g[k])
      .map((k) => (g.noAmbiguous ? pool[k].replace(AMBIG, '') : pool[k])).filter((x) => x.length);
    if (!sets.length) sets.push(CHARS.lower);
    const all = sets.join('');
    const len = Math.max(g.lengths.normal, sets.length);
    const out = sets.map((s) => s[randInt(s.length)]);
    while (out.length < len) out.push(all[randInt(all.length)]);
    return { value: shuffle(out).join(''), bits: len * Math.log2(all.length) };
  }
  function genPron(g) {
    const C = 'bdfghjkmnprstvz';
    const V = 'aeiu';
    const len = g.lengths.pron;
    let s = '';
    while (s.length < len) s += C[randInt(C.length)] + V[randInt(V.length)];
    s = s.slice(0, len);
    let bits = (len / 2) * Math.log2(C.length * V.length);
    const arr = s.split('');
    if (g.upper) { const i = randInt(arr.length); arr[i] = arr[i].toUpperCase(); bits += Math.log2(arr.length); }
    if (g.digits) { arr.push(String(randInt(10)), String(randInt(10))); bits += Math.log2(100); }
    const sy = symbolsOf(g);
    if (g.symbols && sy.length) { arr.splice(randInt(arr.length + 1), 0, sy[randInt(sy.length)]); bits += Math.log2(sy.length * arr.length); }
    return { value: arr.join(''), bits };
  }
  function genPin(g) {
    const len = g.lengths.pin;
    let v = '';
    for (let i = 0; i < len; i++) v += String(randInt(10));
    return { value: v, bits: len * Math.log2(10) };
  }
  function generate() {
    const g = state.gen;
    return g.mode === 'pin' ? genPin(g) : g.mode === 'pron' ? genPron(g) : genNormal(g);
  }
  function strength(bits) {
    if (bits < 30) return [1, 'とても弱い'];
    if (bits < 45) return [2, '弱い'];
    if (bits < 60) return [3, '普通'];
    if (bits < 80) return [4, '強い'];
    return [5, 'とても強い'];
  }

  /* ================= 小物 ================= */
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function safeUrl(u) {
    if (!u) return null;
    try {
      const x = new URL(/^[a-z][a-z0-9+.-]*:/i.test(u) ? u : 'https://' + u);
      return x.protocol === 'https:' || x.protocol === 'http:' ? x.href : null;
    } catch { return null; }
  }
  const fmtDate = (ts) => (ts ? new Date(ts).toLocaleString('ja-JP', { dateStyle: 'medium', timeStyle: 'short' }) : '—');
  const ymd = () => { const d = new Date(); return `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`; };
  function newId() { return crypto.randomUUID ? crypto.randomUUID() : toB64(crypto.getRandomValues(new Uint8Array(12))); }
  const byId = (id) => state.entries.find((e) => e.id === id);
  const errorHtml = () => (state.error ? `<p class="error" role="alert">${esc(state.error)}</p>` : '');
  const parseTags = (s) => [...new Set(String(s || '').split(/[,、，;；|]/).map((t) => t.trim()).filter(Boolean))];
  function hue(s) { let h = 0; for (const ch of String(s)) h = (h * 31 + ch.codePointAt(0)) >>> 0; return h % 8; }
  const avatar = (e) => `<span class="avatar c${hue(e.title)}" aria-hidden="true">${esc([...(e.title || '?').trim()][0] || '?').toUpperCase()}</span>`;
  const SORT_LABEL = { name: '名前順', updated: '更新が新しい順', created: '追加が新しい順' };

  let toastTimer;
  function toast(msg) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2400);
  }
  let clipTimer;
  async function copy(text, label) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast(`${label}をコピーしました`);
      clearTimeout(clipTimer);
      clipTimer = setTimeout(() => { navigator.clipboard.writeText('').catch(() => {}); }, CLIPBOARD_CLEAR_MS);
    } catch { toast('コピーできませんでした'); }
  }
  async function withBusy(form, fn) {
    const btn = form && (form.querySelector('button[type="submit"]') || document.querySelector(`button[form="${form.id}"]`));
    if (btn) { btn.disabled = true; btn.textContent = '処理中…'; }
    try { await fn(); } catch (e) { console.error(e); state.error = 'エラーが発生しました。もう一度お試しください。'; }
    render();
  }
  function fail(msg) { state.error = msg; render(); }
  function lock(msg) {
    closeSheet();
    if (state.dekRaw) state.dekRaw.fill(0);
    Object.assign(state, {
      dekRaw: null, unlockedBy: null, pendingRK: null, rkFirst: false, pendingPasskey: null, confirmPkOff: false,
      key: null, entries: [], categories: [], draft: null, query: '', filter: null, expandedId: null, revealId: null,
      confirmDelete: false, confirmCat: null, csv: null, genHistory: [], genValue: null, notice: '',
      view: 'unlock', tab: 'passwords', error: '', info: msg || '',
    });
    render();
  }
  const backupAgeDays = () => (state.record && state.record.lastBackup ? Math.floor((Date.now() - state.record.lastBackup) / 86400000) : null);
  async function shareOrDownload(blob, name) {
    try {
      const file = new File([blob], name, { type: blob.type });
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file], title: name });
        return true;
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return false;
    }
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1500);
    return true;
  }

  /* ================= CSV ================= */
  function decodeText(buf) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { /* Shift_JIS かも */ }
    try { return new TextDecoder('shift_jis').decode(buf); } catch { return new TextDecoder('utf-8').decode(buf); }
  }
  function parseCSV(text) {
    text = text.replace(/^\uFEFF/, '');
    const first = text.split(/\r?\n/, 1)[0] || '';
    const delim = [',', '\t', ';'].map((d) => [d, first.split(d).length]).sort((a, b) => b[1] - a[1])[0][0];
    const rows = [];
    let row = [];
    let field = '';
    let q = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) {
        if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else q = false; } else field += c;
      } else if (c === '"') q = true;
      else if (c === delim) { row.push(field); field = ''; }
      else if (c === '\r') { /* 無視 */ }
      else if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
      else field += c;
    }
    if (field !== '' || row.length) { row.push(field); rows.push(row); }
    return rows.filter((r) => r.some((v) => v.trim() !== ''));
  }
  const CSV_TARGETS = [
    ['name', '名前'], ['username', 'ID'], ['password', 'パスワード'], ['url', 'URL'], ['note', 'メモ'],
    ['category', 'カテゴリ'], ['tags', 'タグ'], ['field', '追加項目'], ['secret', '追加項目（隠す）'], ['skip', '使わない'],
  ];
  function guessTarget(h) {
    const s = String(h || '').trim().toLowerCase();
    if (/2段階|二段階|otp|totp|ワンタイム|暗証|pin|秘密の質問/.test(s)) return 'secret';
    if (/パスワード|password|passwd|^pass$|^pw$/.test(s)) return 'password';
    if (/メール|mail/.test(s) && !/パス/.test(s)) return 'username';
    if (/^url$|url|website|ウェブ|サイト|リンク|^link$|ログインurl/.test(s)) return 'url';
    if (/メモ|note|備考|comment|コメント|notes/.test(s)) return 'note';
    if (/カテゴリ|category|folder|フォルダ|group|グループ|分類/.test(s)) return 'category';
    if (/タグ|tag/.test(s)) return 'tags';
    if (/ユーザー|user|login|ログイン|アカウント|account|^id$|ｉｄ|^ｉｄ$|id$/.test(s)) return 'username';
    if (/名前|name|title|タイトル|サービス|サイト名|項目名/.test(s)) return 'name';
    return 'field';
  }
  function guessMap(headers) {
    const used = new Set();
    return headers.map((h) => {
      let t = guessTarget(h);
      if (['name', 'username', 'password', 'url', 'note', 'category'].includes(t)) {
        if (used.has(t)) t = t === 'password' ? 'secret' : 'field';
        else used.add(t);
      }
      return t;
    });
  }
  function csvHeaders() {
    const c = state.csv;
    return c.hasHeader ? c.rows[0].map((h, i) => h.trim() || `列${i + 1}`) : c.rows[0].map((_, i) => `列${i + 1}`);
  }
  const csvDataRows = () => (state.csv.hasHeader ? state.csv.rows.slice(1) : state.csv.rows);
  function csvToEntries() {
    const headers = csvHeaders();
    const map = state.csv.map;
    const now = Date.now();
    return csvDataRows().map((r, idx) => {
      const e = normalizeEntry({ createdAt: now + idx, updatedAt: now + idx });
      map.forEach((t, i) => {
        const v = String(r[i] ?? '').trim();
        if (!v) return;
        if (t === 'name') e.title = v;
        else if (t === 'username') e.username = v;
        else if (t === 'password') e.password = String(r[i] ?? '');
        else if (t === 'url') e.url = v;
        else if (t === 'note') e.note = String(r[i] ?? '').trim();
        else if (t === 'category') e.category = v;
        else if (t === 'tags') e.tags = [...new Set([...e.tags, ...parseTags(v)])];
        else if (t === 'field' || t === 'secret') e.fields.push({ label: headers[i], value: v, secret: t === 'secret' });
      });
      if (!e.title) e.title = e.url ? e.url.replace(/^https?:\/\//, '').split('/')[0] : e.username || '（名前なし）';
      return e;
    }).filter((e) => e.username || e.password || e.url || e.note || e.fields.length);
  }
  const csvCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  function entriesToCSV() {
    const labels = [];
    state.entries.forEach((e) => e.fields.forEach((f) => { if (f.label && !labels.includes(f.label)) labels.push(f.label); }));
    const head = ['名前', 'ID', 'パスワード', 'URL', 'メモ', 'カテゴリ', 'タグ', 'お気に入り', ...labels];
    const lines = [head.map(csvCell).join(',')];
    for (const e of state.entries) {
      const extra = labels.map((l) => e.fields.filter((f) => f.label === l).map((f) => f.value).join(' / '));
      lines.push([e.title, e.username, e.password, e.url, e.note, e.category, e.tags.join(', '), e.favorite ? '1' : '', ...extra].map(csvCell).join(','));
    }
    return '\uFEFF' + lines.join('\r\n') + '\r\n';
  }

  /* ================= 画面：共通 ================= */
  function bar(left, title, right) {
    return `<header class="bar"><div class="bar-side">${left || ''}</div><h1>${esc(title)}</h1><div class="bar-side right">${right || ''}</div></header>`;
  }
  function tabbar() {
    const tabs = [['passwords', 'key', 'パスワード'], ['favorites', 'star', 'お気に入り'], ['categories', 'folder', 'カテゴリ'], ['tags', 'tag', 'タグ'], ['settings', 'gear', '設定']];
    return `<nav class="tabbar" aria-label="メニュー">${tabs.map(([id, ic, label]) =>
      `<button class="tab ${state.tab === id ? 'active' : ''}" data-action="tab" data-tab="${id}" ${state.tab === id ? 'aria-current="page"' : ''}>${icon(ic)}<span>${label}</span></button>`).join('')}</nav>`;
  }
  function bigHeader(title, count, actions) {
    return `<header class="top"><h1>${esc(title)}${count !== undefined ? `<span class="count">${count}件</span>` : ''}</h1><div class="top-actions">${actions || ''}</div></header>`;
  }

  /* ---------- セットアップ・ロック ---------- */
  function viewSetup() {
    return `<main class="center">
      <div class="logo"><img src="icon-192.png" alt=""></div>
      <h1 class="title">ZK Vault</h1>
      <p class="sub">この端末の中だけに保存するパスワード管理</p>
      <form data-form="setup" class="card stack">
        <label class="fl">マスターパスワード（${MIN_MASTER_LEN}文字以上）<input type="password" name="pw" autocomplete="new-password" required></label>
        <label class="fl">もう一度入力<input type="password" name="pw2" autocomplete="new-password" required></label>
        <p class="warn">マスターパスワードを忘れると、保存したデータは誰にも（作った本人にも）復元できません。</p>
        ${errorHtml()}
        <button class="primary" type="submit">はじめる</button>
      </form>
      <button class="link center-link" data-action="import-backup">ZK Vaultのバックアップから復元する</button>
    </main>`;
  }
  function viewUnlock() {
    return `<main class="center">
      <div class="logo"><img src="icon-192.png" alt=""></div>
      <h1 class="title">ZK Vault</h1>
      ${state.info ? `<p class="info">${esc(state.info)}</p>` : ''}
      ${hasWrap('passkey') ? `<button class="primary big" data-action="passkey-unlock">${icon('face')}Face IDで開く</button><p class="or">またはマスターパスワードで開く</p>` : ''}
      <form data-form="unlock" class="card stack">
        <label class="fl">マスターパスワード<input type="password" name="pw" autocomplete="current-password" required ${hasWrap('passkey') ? '' : 'autofocus'}></label>
        ${errorHtml()}
        <button class="${hasWrap('passkey') ? 'secondary' : 'primary'}" type="submit">ロック解除</button>
      </form>
      <div class="unlock-links">
        <button class="link" data-action="go-recover">マスターパスワードを忘れた</button>
        <button class="link danger-link" data-action="go-reset">初期化する</button>
      </div>
    </main>`;
  }

  /* ---------- パスワード一覧・お気に入り ---------- */
  function viewList() {
    const fav = state.tab === 'favorites';
    const days = backupAgeDays();
    let banner = '';
    if (!fav && state.entries.length && (days === null || days >= BACKUP_REMIND_DAYS)) {
      banner = `<button class="banner" data-action="open-io" data-io="export">${icon('archive')}<span><strong>${days === null ? 'まだバックアップがありません' : `最後のバックアップから${days}日経っています`}</strong><small>タップして書き出す</small></span>${icon('right', 'chev')}</button>`;
    }
    const notice = state.notice ? `<div class="notice">${icon('info')}<p>${esc(state.notice)}</p><button class="icon-btn" data-action="dismiss-notice" aria-label="閉じる">${icon('x')}</button></div>` : '';
    const chip = state.filter ? `<div class="filter-chip">${icon(state.filter.type === 'category' ? 'folder' : 'tag')}<span>${esc(state.filter.value || '未分類')}</span><button data-action="clear-filter" aria-label="絞り込みを解除">${icon('x')}</button></div>` : '';
    const count = fav ? state.entries.filter((e) => e.favorite).length : state.entries.length;
    return `${bigHeader(fav ? 'お気に入り' : 'パスワード', count,
      `<button class="icon-btn" data-action="sort" aria-label="並び替え（${SORT_LABEL[state.sort]}）">${icon('sort')}</button>
       <button class="fab" data-action="new" aria-label="新規追加">${icon('plus')}</button>`)}
      <main class="content">
        ${notice}${banner}
        <label class="search">${icon('search')}<input type="search" placeholder="名前・ID・メモで検索" value="${esc(state.query)}" data-input="query" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="検索"></label>
        ${chip}
        <ul class="list" id="list"></ul>
      </main>${tabbar()}`;
  }
  function visibleEntries() {
    let arr = state.entries;
    if (state.tab === 'favorites') arr = arr.filter((e) => e.favorite);
    if (state.filter) {
      arr = state.filter.type === 'category' ? arr.filter((e) => (e.category || '') === state.filter.value) : arr.filter((e) => e.tags.includes(state.filter.value));
    }
    const q = state.query.trim().toLowerCase();
    if (q) {
      arr = arr.filter((e) => [e.title, e.username, e.url, e.note, e.category, ...e.tags, ...e.fields.flatMap((f) => (f.secret ? [f.label] : [f.label, f.value]))]
        .some((v) => (v || '').toLowerCase().includes(q)));
    }
    const s = [...arr];
    if (state.sort === 'name') s.sort((a, b) => a.title.localeCompare(b.title, 'ja'));
    else if (state.sort === 'updated') s.sort((a, b) => b.updatedAt - a.updatedAt);
    else s.sort((a, b) => b.createdAt - a.createdAt);
    return s;
  }
  function rowDetail(e) {
    const show = state.revealId === e.id;
    const mask = (v) => (v ? (show ? esc(v) : '●●●●●●●●') : '—');
    const url = safeUrl(e.url);
    const fields = e.fields.map((f, i) => `<div class="kv">
        <div class="kv-main"><span class="kv-label">${esc(f.label || '項目')}</span><span class="kv-val ${f.secret ? 'mono' : ''}">${f.secret ? mask(f.value) : esc(f.value || '—')}</span></div>
        ${f.value ? `<button class="icon-btn small" data-action="copy" data-id="${esc(e.id)}" data-field="f${i}" aria-label="${esc(f.label)}をコピー">${icon('copy')}</button>` : ''}</div>`).join('');
    const chips = [e.category ? `<span class="chip">${icon('folder')}${esc(e.category)}</span>` : '', ...e.tags.map((t) => `<span class="chip">${icon('tag')}${esc(t)}</span>`)].join('');
    return `<div class="row-detail">
      <div class="mini-cards">
        <div class="mini"><div class="mini-top"><span>アカウント・ID</span>${e.username ? `<button class="icon-btn small accent" data-action="copy" data-id="${esc(e.id)}" data-field="username" aria-label="IDをコピー">${icon('copy')}</button>` : ''}</div>
          <div class="mini-val">${esc(e.username || '—')}</div></div>
        <div class="mini"><div class="mini-top"><span>パスワード</span><span class="mini-btns">
          ${e.password || e.fields.some((f) => f.secret) ? `<button class="icon-btn small accent" data-action="reveal" data-id="${esc(e.id)}" aria-label="${show ? '隠す' : '表示'}">${icon(show ? 'eyeoff' : 'eye')}</button>` : ''}
          ${e.password ? `<button class="icon-btn small accent" data-action="copy" data-id="${esc(e.id)}" data-field="password" aria-label="パスワードをコピー">${icon('copy')}</button>` : ''}</span></div>
          <div class="mini-val mono ${show ? '' : 'dots'}">${mask(e.password)}</div></div>
      </div>
      ${fields ? `<div class="kv-list">${fields}</div>` : ''}
      ${e.url ? `<div class="kv"><div class="kv-main"><span class="kv-label">URL</span>${url ? `<a class="kv-val link-text" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(e.url)}</a>` : `<span class="kv-val">${esc(e.url)}</span>`}</div>
        ${url ? `<a class="icon-btn small accent" href="${esc(url)}" target="_blank" rel="noopener noreferrer" aria-label="サイトを開く">${icon('ext')}</a>` : ''}</div>` : ''}
      ${e.note ? `<div class="kv"><div class="kv-main"><span class="kv-label">メモ</span><span class="kv-val pre">${esc(e.note)}</span></div></div>` : ''}
      ${chips ? `<div class="chips">${chips}</div>` : ''}
      <div class="row-actions">
        <button class="pill ${e.favorite ? 'on' : ''}" data-action="fav" data-id="${esc(e.id)}">${icon('star', e.favorite ? 'filled' : '')}${e.favorite ? 'お気に入り済み' : 'お気に入り'}</button>
        <button class="pill" data-action="edit" data-id="${esc(e.id)}">編集</button>
      </div>
    </div>`;
  }
  function renderList() {
    const ul = document.getElementById('list');
    if (!ul) return;
    const items = visibleEntries();
    if (!items.length) {
      const msg = !state.entries.length
        ? 'まだ何も登録されていません。<br>右上の「＋」から追加するか、設定の「インポート・エクスポート」でCSVを取り込めます。'
        : state.tab === 'favorites' && !state.query ? 'お気に入りはまだありません。<br>一覧で項目を開いて「お気に入り」をタップすると追加できます。' : '見つかりませんでした';
      ul.innerHTML = `<li class="empty">${msg}</li>`;
      ul.classList.add('is-empty');
      return;
    }
    ul.classList.remove('is-empty');
    ul.innerHTML = items.map((e) => {
      const open = state.expandedId === e.id;
      return `<li class="row ${open ? 'open' : ''}">
        <div class="row-head">
          <button class="row-main" data-action="expand" data-id="${esc(e.id)}" aria-expanded="${open}">
            ${avatar(e)}
            <span class="row-text"><span class="row-title">${esc(e.title)}${e.favorite ? icon('star', 'filled tiny') : ''}</span><span class="row-sub">${esc(e.username || e.url || '—')}</span></span>
          </button>
          <button class="icon-btn" data-action="edit" data-id="${esc(e.id)}" aria-label="${esc(e.title)}を編集">${icon('more')}</button>
        </div>
        ${open ? rowDetail(e) : ''}
      </li>`;
    }).join('');
  }

  /* ---------- カテゴリ・タグ ---------- */
  function viewCategories() {
    const counts = {};
    state.entries.forEach((e) => { counts[e.category || ''] = (counts[e.category || ''] || 0) + 1; });
    const cats = [...state.categories].sort((a, b) => a.localeCompare(b, 'ja'));
    const rows = cats.map((c) => `<li class="nav-row">
        <button class="nav-main" data-action="filter" data-type="category" data-value="${esc(c)}">${icon('folder', 'muted')}<span class="nav-label">${esc(c)}</span><span class="nav-count">${counts[c] || 0}</span>${icon('right', 'chev')}</button>
        <button class="icon-btn ${state.confirmCat === c ? 'danger-text' : ''}" data-action="del-cat" data-value="${esc(c)}" aria-label="${esc(c)}を削除">${state.confirmCat === c ? '削除' : icon('trash')}</button>
      </li>`).join('');
    const uncat = counts[''] ? `<li class="nav-row"><button class="nav-main" data-action="filter" data-type="category" data-value="">${icon('folder', 'muted')}<span class="nav-label">未分類</span><span class="nav-count">${counts['']}</span>${icon('right', 'chev')}</button></li>` : '';
    return `${bigHeader('カテゴリ')}
      <main class="content stack">
        <form data-form="add-cat" class="add-row">
          <input name="name" placeholder="新しいカテゴリ名" maxlength="40" autocomplete="off" aria-label="新しいカテゴリ名">
          <button class="secondary" type="submit">追加</button>
        </form>
        ${errorHtml()}
        ${rows || uncat ? `<ul class="group">${rows}${uncat}</ul>` : '<p class="empty">カテゴリはまだありません。<br>上の欄から追加するか、編集画面で入力すると作られます。</p>'}
        ${state.confirmCat ? '<p class="note">もう一度「削除」をタップすると削除します。中の項目は消えず「未分類」になります。</p>' : ''}
      </main>${tabbar()}`;
  }
  function viewTags() {
    const counts = {};
    state.entries.forEach((e) => e.tags.forEach((t) => { counts[t] = (counts[t] || 0) + 1; }));
    const tags = Object.keys(counts).sort((a, b) => a.localeCompare(b, 'ja'));
    return `${bigHeader('タグ')}
      <main class="content stack">
        ${tags.length ? `<ul class="group">${tags.map((t) => `<li class="nav-row"><button class="nav-main" data-action="filter" data-type="tag" data-value="${esc(t)}">${icon('tag', 'muted')}<span class="nav-label">${esc(t)}</span><span class="nav-count">${counts[t]}</span>${icon('right', 'chev')}</button></li>`).join('')}</ul>`
          : '<p class="empty">タグはまだありません。<br>編集画面の「タグ」に、カンマ区切りで入力すると作られます。</p>'}
      </main>${tabbar()}`;
  }

  /* ---------- 設定 ---------- */
  function viewSettings() {
    const days = backupAgeDays();
    const persisted = state.persisted === true ? '有効' : state.persisted === false ? '未許可（ホーム画面から使うと安定します）' : '確認できません';
    const row = (action, ic, label, sub, extra = '') => `<li class="nav-row"><button class="nav-main" data-action="${action}" ${extra}>${icon(ic, 'muted')}<span class="nav-label">${label}${sub ? `<small>${sub}</small>` : ''}</span>${icon('right', 'chev')}</button></li>`;
    return `${bigHeader('設定')}
      <main class="content stack">
        ${state.pendingPasskey ? `<div class="notice">${icon('face')}<p>Face IDの登録を仕上げるため、もう一度確認してください。</p><button class="secondary" data-action="passkey-finish">確認する</button></div>` : ''}
        ${!hasWrap('recovery') ? `<button class="banner" data-action="recovery-new">${icon('shield')}<span><strong>回復キーが未設定です</strong><small>マスターパスワードを忘れたときに必要です。タップして作る</small></span>${icon('right', 'chev')}</button>` : ''}
        <p class="section-label">データ</p>
        <ul class="group">
          ${row('open-io', 'share', 'インポート・エクスポート', `最後のバックアップ：${state.record && state.record.lastBackup ? `${days}日前` : 'まだありません'}`, 'data-io="export"')}
        </ul>
        <p class="section-label">セキュリティ</p>
        <ul class="group">
          ${row('changepw', 'key', 'マスターパスワードを変更', '')}
          ${row(hasWrap('passkey') ? 'passkey-off' : 'passkey-on', 'face', 'Face IDで開く',
            hasWrap('passkey') ? (state.confirmPkOff ? 'もう一度タップするとオフにします' : 'オン（タップでオフ）') : 'オフ（タップで設定）')}
          ${row('recovery-new', 'shield', '回復キー', hasWrap('recovery') ? `設定済み（${fmtDate(state.record.wraps.recovery.createdAt)}）・タップで作り直す` : '<span class="danger-text-inline">未設定</span>・タップで作る')}
          ${row('lock', 'lock', '今すぐロック', '5分操作なし／1分以上離れると自動でロック')}
        </ul>
        <p class="section-label">アプリの更新</p>
        ${updateCard()}
        <p class="section-label">この端末</p>
        <div class="card info-card">
          <div class="info-row"><span>保存件数</span><strong>${state.entries.length}件</strong></div>
          <div class="info-row"><span>データの永続保存</span><strong>${persisted}</strong></div>
          <div class="info-row"><span>保存場所</span><strong>この端末の中だけ</strong></div>
        </div>
        <p class="note">コピーした内容は30秒後に消去を試みます（端末によっては消えません）。</p>
        <ul class="group"><li class="nav-row"><button class="nav-main" data-action="go-reset">${icon('trash', 'danger-ic')}<span class="nav-label danger-text-inline">この端末のデータを初期化</span>${icon('right', 'chev')}</button></li></ul>
      </main>${tabbar()}`;
  }

  /* ---------- インポート・エクスポート ---------- */
  function viewIO() {
    const n = state.entries.length;
    const seg = `<div class="segmented" role="tablist">
      <button role="tab" class="${state.ioTab === 'import' ? 'on' : ''}" data-action="io-tab" data-io="import" aria-selected="${state.ioTab === 'import'}">インポート</button>
      <button role="tab" class="${state.ioTab === 'export' ? 'on' : ''}" data-action="io-tab" data-io="export" aria-selected="${state.ioTab === 'export'}">エクスポート</button></div>`;
    const opt = (kind, ic, cls, title, sub) => `<button class="option ${state.exportKind === kind ? 'on' : ''}" data-action="export-kind" data-kind="${kind}" aria-pressed="${state.exportKind === kind}">
        <span class="opt-icon ${cls}">${icon(ic)}</span><span class="opt-text"><strong>${title}</strong><small>${sub}</small></span><span class="radio">${state.exportKind === kind ? icon('check') : ''}</span></button>`;
    const body = state.ioTab === 'export' ? `
        <p class="section-label">書き出し方</p>
        ${opt('backup', 'archive', 'orange', '暗号化バックアップ（おすすめ）', 'カテゴリ・タグ・追加項目まで全部。マスターパスワードがないと開けないので、iCloud Driveに置いても安全です。')}
        ${opt('csv', 'file', 'green', 'CSV（ほかのアプリ用）', '名前・ID・パスワード・追加項目などを書き出します。暗号化されません。')}
        <p class="note with-icon">${icon('info')}<span>${state.exportKind === 'csv' ? 'CSVはパスワードがそのまま読めるファイルです。移し終わったら、ファイルは必ず削除してください。' : `最後のバックアップ：${state.record && state.record.lastBackup ? fmtDate(state.record.lastBackup) : 'まだありません'}`}</span></p>
        <button class="primary big" data-action="do-export" ${n ? '' : 'disabled'}>${icon('share')}${n}件を書き出す</button>`
      : `
        <p class="section-label">読み込み方</p>
        <button class="option" data-action="import-csv"><span class="opt-icon green">${icon('file')}</span><span class="opt-text"><strong>CSVを取り込む（ほかのアプリから）</strong><small>今のデータに追加します。列の対応は次の画面で確認できます。</small></span>${icon('right', 'chev')}</button>
        <button class="option" data-action="import-backup"><span class="opt-icon orange">${icon('archive')}</span><span class="opt-text"><strong>ZK Vaultのバックアップから復元</strong><small>今のデータは、バックアップの内容に置き換わります。</small></span>${icon('right', 'chev')}</button>`;
    return `${bar(`<button class="link" data-action="tab" data-tab="settings">${icon('left')}設定</button>`, 'インポート・エクスポート', '')}
      <main class="content stack">${seg}${body}</main>`;
  }

  /* ---------- CSV 対応づけ ---------- */
  function viewCsvMap() {
    const c = state.csv;
    const headers = csvHeaders();
    const sample = csvDataRows()[0] || [];
    const entries = csvToEntries();
    const mapped = new Set(c.map);
    const rows = headers.map((h, i) => {
      const t = c.map[i];
      const raw = String(sample[i] ?? '');
      const hidden = t === 'password' || t === 'secret';
      const shown = raw ? (hidden ? '●'.repeat(Math.min(8, raw.length)) : raw) : '（空）';
      return `<li class="map-row">
        <div class="map-text"><strong>${esc(h)}</strong><small>例：${esc(shown.length > 40 ? shown.slice(0, 40) + '…' : shown)}</small></div>
        <select data-change="csvmap" data-col="${i}" aria-label="${esc(h)}の取り込み先">${CSV_TARGETS.map(([v, l]) => `<option value="${v}" ${v === t ? 'selected' : ''}>${l}</option>`).join('')}</select>
      </li>`;
    }).join('');
    const dup = c.skipDup ? entries.length - withoutDuplicates(entries).length : 0;
    const total = entries.length - dup;
    const preview = entries.slice(0, 3).map((e) => `<li class="prev-row">${avatar(e)}<span class="row-text"><span class="row-title">${esc(e.title)}</span><span class="row-sub">${esc(e.username || '—')}・パスワード${e.password ? 'あり' : 'なし'}${e.fields.length ? `・追加項目${e.fields.length}` : ''}</span></span></li>`).join('');
    const warn = !mapped.has('password') ? '<p class="warn">「パスワード」に対応する列がありません。列の選び方を確認してください。</p>' : '';
    return `${bar(`<button class="link" data-action="cancel-csv">キャンセル</button>`, 'CSVを取り込む', '')}
      <main class="content stack">
        <p class="meta">${esc(c.fileName)}（${csvDataRows().length}行）</p>
        <label class="switch-row"><span>1行目は見出し</span><input type="checkbox" class="switch" data-change="csv-header" ${c.hasHeader ? 'checked' : ''}></label>
        <p class="section-label">列の対応</p>
        <ul class="group map-list">${rows}</ul>
        ${warn}
        <label class="switch-row"><span>同じ内容（名前・ID・パスワードが一致）は取り込まない</span><input type="checkbox" class="switch" data-change="csv-dup" ${c.skipDup ? 'checked' : ''}></label>
        <p class="section-label">プレビュー</p>
        <ul class="group prev-list">${preview || '<li class="empty">取り込める行がありません</li>'}</ul>
        ${errorHtml()}
        <button class="primary big" data-action="do-csv" ${total > 0 ? '' : 'disabled'}>${icon('download')}${total}件を取り込む${dup ? `（重複${dup}件は除く）` : ''}</button>
      </main>`;
  }
  const dupKey = (e) => JSON.stringify([e.title, e.username, e.password]);
  // 今のデータと同じもの、CSVの中で重なっているものを除く
  function withoutDuplicates(list) {
    const seen = new Set(state.entries.map(dupKey));
    return list.filter((e) => { const k = dupKey(e); if (seen.has(k)) return false; seen.add(k); return true; });
  }

  /* ---------- 編集 ---------- */
  function viewEdit() {
    const d = state.draft;
    const fields = d.fields.map((f, i) => `<div class="cf">
        <div class="cf-top">
          <input name="cf-label-${i}" value="${esc(f.label)}" placeholder="項目名（例：会員番号）" maxlength="60" aria-label="項目名">
          <label class="mini-check"><input type="checkbox" name="cf-secret-${i}" ${f.secret ? 'checked' : ''}>隠す</label>
          <button type="button" class="icon-btn small" data-action="cf-remove" data-index="${i}" aria-label="この項目を削除">${icon('trash')}</button>
        </div>
        <input name="cf-value-${i}" value="${esc(f.value)}" placeholder="内容" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" aria-label="内容" class="${f.secret ? 'mono' : ''}">
      </div>`).join('');
    return `${bar(`<button class="icon-btn accent" data-action="cancel-edit" aria-label="閉じる">${icon('x')}</button>`, d.id ? '編集' : '新規追加', `<button class="link strong" type="submit" form="edit-form">保存</button>`)}
      <main class="content">
        <form id="edit-form" data-form="edit" class="stack" autocomplete="off">
          <label class="name-field"><span>名前</span><input name="title" value="${esc(d.title)}" placeholder="サービス名" maxlength="200" autocomplete="off"></label>
          <div class="card form-card">
            <label class="in-card"><span>ID</span><input name="username" value="${esc(d.username)}" placeholder="メールアドレスなど" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
            <div class="in-card">
              <span>パスワード</span>
              <div class="pw-row">
                <input id="f-secret" name="secret" type="${d.showPw ? 'text' : 'password'}" value="${esc(d.password)}" placeholder="自分で入力 ／ 自動で作る" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" class="mono">
                <button type="button" class="icon-btn accent" data-action="toggle-input" aria-label="表示切り替え">${icon(d.showPw ? 'eyeoff' : 'eye')}</button>
                <button type="button" class="icon-btn accent" data-action="open-gen" aria-label="パスワードを作る">${icon('wand')}</button>
              </div>
            </div>
            <label class="in-card"><span>URL</span><input name="url" value="${esc(d.url)}" placeholder="例：amazon.co.jp" inputmode="url" autocapitalize="off" autocorrect="off" spellcheck="false"></label>
            <label class="in-card"><span>メモ</span><textarea name="note" rows="3" placeholder="自由にメモ">${esc(d.note)}</textarea></label>
          </div>
          ${fields ? `<div class="card form-card">${fields}</div>` : ''}
          <button type="button" class="dashed" data-action="cf-add">${icon('plus')}項目を追加</button>
          <p class="section-label">分類</p>
          <div class="card form-card">
            <label class="in-card row-field"><span class="badge gray">${icon('folder')}</span><span class="rf-label">カテゴリ</span>
              <input name="category" value="${esc(d.category)}" list="cat-list" placeholder="未設定" autocomplete="off"></label>
            <datalist id="cat-list">${state.categories.map((c) => `<option value="${esc(c)}"></option>`).join('')}</datalist>
            <label class="in-card row-field"><span class="badge orange">${icon('tag')}</span><span class="rf-label">タグ</span>
              <input name="tags" value="${esc(d.tags.join(', '))}" placeholder="カンマ区切り" autocomplete="off"></label>
            <label class="in-card row-field"><span class="badge yellow">${icon('star')}</span><span class="rf-label">お気に入り</span>
              <input type="checkbox" class="switch" name="favorite" ${d.favorite ? 'checked' : ''}></label>
          </div>
          ${errorHtml()}
          <button class="primary big" type="submit">保存する</button>
          ${d.id ? `<button type="button" class="danger" data-action="delete">${state.confirmDelete ? 'もう一度タップすると削除します' : 'この項目を削除'}</button>
            <p class="meta center-text">追加：${fmtDate(d.createdAt)}　更新：${fmtDate(d.updatedAt)}</p>` : ''}
        </form>
      </main>`;
  }
  function readEditForm() {
    const form = document.getElementById('edit-form');
    if (!form || !state.draft) return;
    const fd = new FormData(form);
    const d = state.draft;
    d.title = String(fd.get('title') || '');
    d.username = String(fd.get('username') || '');
    d.password = String(fd.get('secret') || '');
    d.url = String(fd.get('url') || '');
    d.note = String(fd.get('note') || '');
    d.category = String(fd.get('category') || '').trim();
    d.tags = parseTags(fd.get('tags'));
    d.favorite = fd.get('favorite') === 'on';
    d.showPw = document.getElementById('f-secret').type === 'text';
    d.fields = d.fields.map((f, i) => ({ label: String(fd.get(`cf-label-${i}`) || '').trim(), value: String(fd.get(`cf-value-${i}`) || ''), secret: fd.get(`cf-secret-${i}`) === 'on' }));
  }

  /* ---------- マスターパスワード変更・復元 ---------- */
  function viewChangePw() {
    return `${bar(`<button class="link" data-action="tab" data-tab="settings">キャンセル</button>`, 'マスターパスワード変更', '')}
      <main class="content">
        <form data-form="changepw" class="card stack">
          ${state.unlockedBy === 'master' ? '<label class="fl">現在のマスターパスワード<input type="password" name="cur" autocomplete="current-password" required></label>' : '<p class="note">Face IDまたは回復キーで開いているので、現在のマスターパスワードは不要です。</p>'}
          <label class="fl">新しいマスターパスワード（${MIN_MASTER_LEN}文字以上）<input type="password" name="pw" autocomplete="new-password" required></label>
          <label class="fl">もう一度入力<input type="password" name="pw2" autocomplete="new-password" required></label>
          <p class="note">前に書き出したバックアップは、前のマスターパスワードか回復キーで開けます。変更したら、新しくバックアップを書き出してください。</p>
          ${errorHtml()}
          <button class="primary" type="submit">変更する</button>
        </form>
      </main>`;
  }
  function viewImport() {
    return `${bar(`<button class="link" data-action="cancel-import">キャンセル</button>`, 'バックアップから復元', '')}
      <main class="content">
        <form data-form="importpw" class="card stack">
          <p>ファイル：${esc(state.pendingImportName)}</p>
          ${state.record ? '<p class="warn">復元すると、この端末の今のデータはバックアップの内容に置き換わります。</p>' : ''}
          ${state.importMode === 'rk'
            ? '<label class="fl">回復キー<input name="pw" class="mono rk-input" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck="false" required></label><p class="note">回復キーで開いたあと、新しいマスターパスワードを決めます。</p>'
            : '<label class="fl">バックアップを作ったときのマスターパスワード<input type="password" name="pw" autocomplete="current-password" required></label><p class="note">復元後は、このパスワードがマスターパスワードになります。</p>'}
          <button type="button" class="link" data-action="import-mode">${state.importMode === 'rk' ? 'マスターパスワードで開く' : 'マスターパスワードを忘れた（回復キーで開く）'}</button>
          ${errorHtml()}
          <button class="primary" type="submit">復元する</button>
        </form>
      </main>`;
  }

  /* ---------- 回復・初期化 ---------- */
  function hasWrap(k) { return !!(state.record && state.record.wraps && state.record.wraps[k]); }
  function viewRecover() {
    const back = `<button class="link" data-action="back-unlock">キャンセル</button>`;
    if (!hasWrap('recovery')) {
      return `${bar(back, 'マスターパスワードを忘れた', '')}
        <main class="content stack">
          <div class="card stack">
            <p>回復キーが設定されていないため、マスターパスワードなしでは開けません。</p>
            ${hasWrap('passkey') ? '<p><strong>Face IDで開けます。</strong>ロック画面の「Face IDで開く」で開いてから、設定 →「マスターパスワードを変更」で新しく決め直してください。</p>' : ''}
            <p class="note">思い出せない場合は、初期化して最初からやり直すしかありません。バックアップがあれば、そのときのマスターパスワードで復元できます。</p>
          </div>
          <button class="secondary" data-action="back-unlock">ロック画面に戻る</button>
          <button class="link danger-link center-link" data-action="go-reset">初期化する</button>
        </main>`;
    }
    return `${bar(back, 'マスターパスワードを忘れた', '')}
      <main class="content">
        <form data-form="recover" class="card stack">
          <p>紙に書き写した<strong>回復キー</strong>を入力してください。開いたあと、新しいマスターパスワードを決めます。</p>
          <label class="fl">回復キー<input name="rk" class="mono rk-input" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck="false" required></label>
          <p class="note">ハイフンや大文字・小文字は気にしなくて大丈夫です。</p>
          ${errorHtml()}
          <button class="primary" type="submit">回復キーで開く</button>
        </form>
      </main>`;
  }
  function viewNewMaster() {
    return `${bar('', '新しいマスターパスワード', '')}
      <main class="content">
        <form data-form="newmaster" class="card stack">
          <p>開けました。新しいマスターパスワードを決めてください。</p>
          <label class="fl">新しいマスターパスワード（${MIN_MASTER_LEN}文字以上）<input type="password" name="pw" autocomplete="new-password" required autofocus></label>
          <label class="fl">もう一度入力<input type="password" name="pw2" autocomplete="new-password" required></label>
          <p class="note">回復キーとFace IDの設定はそのまま使えます。</p>
          ${errorHtml()}
          <button class="primary" type="submit">設定する</button>
        </form>
      </main>`;
  }
  function viewRkShow() {
    const groups = state.pendingRK.split('-').map((g) => `<span>${esc(g)}</span>`).join('');
    return `${bar(state.rkFirst ? '' : `<button class="link" data-action="tab" data-tab="settings">キャンセル</button>`, '回復キー', '')}
      <main class="content stack">
        <div class="notice plain">${icon('shield')}<p>マスターパスワードを忘れたときに、これで開けます。<strong>この画面でしか表示されません。</strong></p></div>
        <div class="card rk-box mono" aria-label="回復キー">${groups}</div>
        <ul class="rk-tips">
          <li><strong>紙に書き写して</strong>、家の安全な場所に保管してください。</li>
          <li>スクリーンショットやメモアプリには残さないでください。スマホを盗まれたときに一緒に見られてしまいます。</li>
          <li>この回復キーがあれば、マスターパスワードなしで全部開けます。人に見せないでください。</li>
          ${hasWrap('recovery') ? '<li>新しく作ると、前の回復キーはこの端末では使えなくなります（前に書き出したバックアップは、前の回復キーでも開けます）。</li>' : ''}
        </ul>
        <form data-form="rk-confirm" class="card stack">
          <label class="fl"><span>確認のため、書き写した回復キーの<strong>最後の4文字</strong>を入力</span><input name="last" class="mono" maxlength="4" autocomplete="off" autocapitalize="characters" autocorrect="off" spellcheck="false" required></label>
          ${errorHtml()}
          <button class="primary" type="submit">書き写したので保存する</button>
        </form>
        ${state.rkFirst ? '<button class="link center-link" data-action="rk-later">あとで設定する</button>' : ''}
      </main>`;
  }
  function viewReset() {
    const back = state.key ? `<button class="link" data-action="tab" data-tab="settings">キャンセル</button>` : `<button class="link" data-action="back-unlock">キャンセル</button>`;
    return `${bar(back, '初期化', '')}
      <main class="content">
        <form data-form="reset" class="card stack">
          <p class="warn">この端末に保存したパスワードが<strong>すべて消えます</strong>。元に戻せません。</p>
          <p class="note">バックアップファイルがあれば、そのときのマスターパスワードか回復キーで、あとから復元できます。</p>
          <label class="fl">確認のため「削除」と入力<input name="confirm" autocomplete="off" required></label>
          ${hasWrap('passkey') ? '<p class="note">Face ID用のパスキーはiPhoneの「パスワード」アプリに残ります。不要なら「パスワード」アプリで「ZK Vault」を削除してください。</p>' : ''}
          ${errorHtml()}
          <button class="danger-solid" type="submit">すべて消して初期化する</button>
        </form>
      </main>`;
  }

  /* ---------- 描画 ---------- */
  function render() {
    let html;
    switch (state.view) {
      case 'setup': html = viewSetup(); break;
      case 'unlock': html = viewUnlock(); break;
      case 'edit': html = viewEdit(); break;
      case 'io': html = viewIO(); break;
      case 'csvmap': html = viewCsvMap(); break;
      case 'import': html = viewImport(); break;
      case 'changepw': html = viewChangePw(); break;
      case 'recover': html = viewRecover(); break;
      case 'newmaster': html = viewNewMaster(); break;
      case 'rk-show': html = viewRkShow(); break;
      case 'reset': html = viewReset(); break;
      case 'main':
        html = state.tab === 'categories' ? viewCategories() : state.tab === 'tags' ? viewTags() : state.tab === 'settings' ? viewSettings() : viewList();
        break;
      default: return;
    }
    document.body.dataset.view = state.view;
    app.innerHTML = html;
    if (state.view === 'main' && (state.tab === 'passwords' || state.tab === 'favorites')) renderList();
    const af = app.querySelector('[autofocus]');
    if (af) af.focus();
  }
  function goMain(tab) {
    Object.assign(state, { view: 'main', tab: tab || state.tab, confirmDelete: false, confirmCat: null, draft: null });
    render();
    window.scrollTo(0, 0);
  }


  /* ================= 手動更新 ================= */
  function updateCard() {
    const u = state.upd;
    const cur = u.approved || APP_VERSION;
    let msg = '';
    let btn = `<button class="secondary" data-action="check-update">更新を確認</button>`;
    if (u.status === 'checking') { msg = '確認しています…'; btn = '<button class="secondary" disabled>確認中…</button>'; }
    else if (u.status === 'latest') msg = 'これが最新の版です。';
    else if (u.status === 'available') {
      msg = `新しい版（v${esc(u.available)}）を取り込み済みです。「更新する」を押すまで、今の版のまま動きます。`;
      btn = `<button class="primary" data-action="apply-update">v${esc(u.available)}に更新する</button>`;
    } else if (u.status === 'unsupported') msg = 'このブラウザでは更新の管理（オフライン機能）が使えません。開くたびに最新の版が読み込まれます。';
    else if (u.status === 'error') msg = '確認できませんでした。ネットにつながっているか確かめて、もう一度お試しください。';
    else if (u.status === 'applying') { msg = '更新しています…'; btn = ''; }
    return `<div class="card stack">
      <div class="info-row"><span>今の版</span><strong>v${esc(cur)}</strong></div>
      ${msg ? `<p class="note">${msg}</p>` : ''}
      ${btn}
      <p class="note">アプリは勝手には新しくなりません。更新は、自分で作った変更だと分かっているときだけ行ってください。身に覚えのない新しい版が出ていたら、更新せずにGitHubを確認してください。</p>
    </div>`;
  }
  function swAsk(worker, msg, ms = 8000) {
    return new Promise((resolve, reject) => {
      const ch = new MessageChannel();
      const t = setTimeout(() => reject(new Error('timeout')), ms);
      ch.port1.onmessage = (e) => { clearTimeout(t); resolve(e.data); };
      worker.postMessage(msg, [ch.port2]);
    });
  }
  async function swRegistration() {
    if (!('serviceWorker' in navigator)) return null;
    try { return (await navigator.serviceWorker.getRegistration()) || null; } catch { return null; }
  }
  async function refreshUpdateStatus(quiet) {
    const reg = await swRegistration();
    if (!reg || !reg.active) { if (!quiet) state.upd.status = 'unsupported'; return; }
    try {
      const st = await swAsk(reg.active, { type: 'status' });
      state.upd.approved = st.approved;
      state.upd.available = st.available;
      if (st.approved && st.available !== st.approved) state.upd.status = 'available';
      else if (!quiet) state.upd.status = 'latest';
    } catch { if (!quiet) state.upd.status = 'error'; }
  }
  async function waitForInstall(reg) {
    for (let i = 0; i < 60; i++) {
      if (!reg.installing && !reg.waiting) return;
      await new Promise((r) => setTimeout(r, 500));
    }
  }

  /* ================= 生成シート ================= */
  function sheetOutput() {
    const v = state.genValue;
    const [lv, label] = strength(v.bits);
    const hist = state.genShowHistory
      ? `<ul class="hist">${state.genHistory.length ? state.genHistory.map((h, i) => `<li><button data-sheet="pick" data-index="${i}" class="mono">${esc(h)}</button></li>`).join('') : '<li class="note">まだ履歴はありません</li>'}</ul>` : '';
    return `<div class="gen-value mono">${esc(v.value)}</div>
      <div class="gen-row">
        <div class="meter m${lv}" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i></div><span class="meter-label">${label}</span>
        <div class="gen-btns">
          <button class="round soft ${state.genShowHistory ? 'on' : ''}" data-sheet="history" aria-label="履歴">${icon('history')}</button>
          <button class="round soft" data-sheet="copy" aria-label="コピー">${icon('copy')}</button>
          <button class="round solid" data-sheet="regen" aria-label="作り直す">${icon('refresh')}</button>
        </div>
      </div>${hist}`;
  }
  function symbolPicker() {
    const g = state.gen;
    if (!g.symbols) return '';
    const on = symbolsOf(g);
    const cells = [...ALL_SYMBOLS].map((c, i) => `<button class="sym ${on.includes(c) ? 'on' : ''}" data-sheet="sym" data-i="${i}" aria-pressed="${on.includes(c)}" aria-label="記号 ${esc(c)}">${esc(c)}</button>`).join('');
    return `<div class="sym-box">
      <div class="sym-presets">
        <button class="sym-preset ${on === ALL_SYMBOLS ? 'on' : ''}" data-sheet="sym-all">すべて</button>
        <button class="sym-preset ${on === symbolsOf({ symbolSet: COMMON_SYMBOLS }) ? 'on' : ''}" data-sheet="sym-common">よく使う記号だけ</button>
      </div>
      <div class="sym-grid">${cells}</div>
      <div class="sym-foot"><span>サイトで使えない記号はタップで外す</span><strong>${on.length ? `${on.length}種類を使う` : '記号は入りません'}</strong></div>
    </div>`;
  }
  function saveGenPrefs() {
    try { localStorage.setItem(GEN_PREF_KEY, JSON.stringify(state.gen)); } catch { /* 保存できなくても動く */ }
  }
  function loadGenPrefs() {
    try {
      const v = JSON.parse(localStorage.getItem(GEN_PREF_KEY) || 'null');
      if (!v || typeof v !== 'object') return;
      const g = state.gen;
      if (['normal', 'pron', 'pin'].includes(v.mode)) g.mode = v.mode;
      for (const k of ['upper', 'lower', 'digits', 'symbols', 'noAmbiguous']) if (typeof v[k] === 'boolean') g[k] = v[k];
      if (typeof v.symbolSet === 'string') g.symbolSet = [...ALL_SYMBOLS].filter((c) => v.symbolSet.includes(c)).join('');
      if (v.lengths) for (const m of ['normal', 'pron', 'pin']) { const n = Number(v.lengths[m]); if (n >= 4 && n <= 64) g.lengths[m] = n; }
    } catch { /* 無視 */ }
  }
  function rerenderSheetKeepScroll() {
    const panel = sheetEl.querySelector('.sheet-panel');
    const y = panel ? panel.scrollTop : 0;
    sheetEl.classList.add('no-anim');
    renderSheet();
    const p2 = sheetEl.querySelector('.sheet-panel');
    if (p2) p2.scrollTop = y;
  }
  function renderSheet() {
    const g = state.gen;
    const modes = [['normal', 'lines', '通常'], ['pron', 'speak', '発音できる'], ['pin', 'hash', 'PIN']];
    const range = { normal: [6, 64], pron: [8, 32], pin: [4, 12] }[g.mode];
    const sw = (k, label, sub) => `<label class="switch-row in-list"><span>${label}${sub ? `<small>${sub}</small>` : ''}</span><input type="checkbox" class="switch" data-gen="${k}" ${g[k] ? 'checked' : ''}></label>`;
    const toggles = g.mode === 'normal'
      ? sw('upper', '大文字 A–Z') + sw('lower', '小文字 a–z') + sw('digits', '数字 0–9') + sw('symbols', '記号 !@#$%') + symbolPicker() + sw('noAmbiguous', '見間違えやすい文字を除く', '大文字のI・O、小文字のl・o、数字の1・0を使わない')
      : g.mode === 'pron' ? sw('upper', '大文字を1つ入れる') + sw('digits', '最後に数字を2つ付ける') + sw('symbols', '記号を1つ入れる') + symbolPicker() : '';
    sheetEl.innerHTML = `<div class="sheet-backdrop" data-sheet="close"></div>
      <div class="sheet-panel" role="dialog" aria-modal="true" aria-label="パスワードを作る">
        <div class="grabber"></div>
        <div class="sheet-head"><h2>パスワードを作る</h2><button class="icon-btn" data-sheet="close" aria-label="閉じる">${icon('x')}</button></div>
        <div class="card gen-out" id="gen-out">${sheetOutput()}</div>
        <p class="section-label">種類</p>
        <div class="modes">${modes.map(([m, ic, l]) => `<button class="mode ${g.mode === m ? 'on' : ''}" data-sheet="mode" data-mode="${m}" aria-pressed="${g.mode === m}">${icon(ic)}<span>${l}</span></button>`).join('')}</div>
        <div class="card settings-list">
          <div class="len-row"><span>長さ</span><strong id="gen-len-label">${g.lengths[g.mode]}文字</strong></div>
          <input type="range" min="${range[0]}" max="${range[1]}" value="${g.lengths[g.mode]}" data-gen="length" aria-label="長さ">
          ${toggles}
        </div>
        <button class="primary big" data-sheet="use">${icon('check')}このパスワードを使う</button>
      </div>`;
  }
  function regen(keepHistory = true) {
    if (keepHistory && state.genValue) {
      state.genHistory = [state.genValue.value, ...state.genHistory.filter((h) => h !== state.genValue.value)].slice(0, 10);
    }
    state.genValue = generate();
  }
  function updateGenOut() { const el = document.getElementById('gen-out'); if (el) el.innerHTML = sheetOutput(); }
  function openSheet() {
    readEditForm();
    state.genShowHistory = false;
    regen(false);
    sheetEl.classList.remove('no-anim');
    renderSheet();
    sheetEl.hidden = false;
    document.body.classList.add('noscroll');
  }
  function closeSheet() {
    sheetEl.hidden = true;
    sheetEl.innerHTML = '';
    document.body.classList.remove('noscroll');
  }
  sheetEl.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-sheet]');
    if (!el) return;
    const a = el.dataset.sheet;
    if (a === 'close') closeSheet();
    else if (a === 'regen') { regen(); updateGenOut(); }
    else if (a === 'copy') copy(state.genValue.value, 'パスワード');
    else if (a === 'history') { state.genShowHistory = !state.genShowHistory; updateGenOut(); }
    else if (a === 'pick') { const v = state.genHistory[Number(el.dataset.index)]; if (v) { state.genValue = { value: v, bits: state.genValue.bits }; updateGenOut(); } }
    else if (a === 'mode') { state.gen.mode = el.dataset.mode; saveGenPrefs(); regen(); rerenderSheetKeepScroll(); }
    else if (a === 'sym' || a === 'sym-all' || a === 'sym-common') {
      const g = state.gen;
      if (a === 'sym-all') g.symbolSet = ALL_SYMBOLS;
      else if (a === 'sym-common') g.symbolSet = COMMON_SYMBOLS;
      else {
        const c = ALL_SYMBOLS[Number(el.dataset.i)];
        const cur = symbolsOf(g);
        g.symbolSet = cur.includes(c) ? cur.replace(c, '') : cur + c;
      }
      saveGenPrefs();
      regen();
      rerenderSheetKeepScroll();
    }
    else if (a === 'use') {
      const input = document.getElementById('f-secret');
      if (input) {
        input.value = state.genValue.value;
        input.type = 'text';
        if (state.draft) { state.draft.password = input.value; state.draft.showPw = true; }
        const t = app.querySelector('[data-action="toggle-input"]');
        if (t) t.innerHTML = icon('eyeoff');
      }
      state.genHistory = [state.genValue.value, ...state.genHistory.filter((h) => h !== state.genValue.value)].slice(0, 10);
      closeSheet();
      toast('パスワードを入れました');
    }
  });
  sheetEl.addEventListener('input', (ev) => {
    const el = ev.target;
    if (el.dataset.gen === 'length') {
      state.gen.lengths[state.gen.mode] = Number(el.value);
      saveGenPrefs();
      document.getElementById('gen-len-label').textContent = `${el.value}文字`;
      regen(); updateGenOut();
    }
  });
  sheetEl.addEventListener('change', (ev) => {
    const k = ev.target.dataset.gen;
    if (k && k !== 'length') {
      state.gen[k] = ev.target.checked;
      saveGenPrefs();
      regen();
      if (k === 'symbols') rerenderSheetKeepScroll(); else updateGenOut();
    }
  });

  /* ================= ファイル読み込み ================= */
  fileInput.addEventListener('change', async () => {
    const f = fileInput.files && fileInput.files[0];
    fileInput.value = '';
    if (!f) return;
    try {
      const rec = JSON.parse(await f.text());
      if (!isValidRecord(rec)) throw new Error('invalid');
      Object.assign(state, { pendingImport: rec, pendingImportName: f.name, view: 'import', error: '' });
      render();
    } catch {
      toast('ZK Vaultのバックアップファイルではありません');
    }
  });
  csvInput.addEventListener('change', async () => {
    const f = csvInput.files && csvInput.files[0];
    csvInput.value = '';
    if (!f) return;
    try {
      const rows = parseCSV(decodeText(await f.arrayBuffer()));
      if (rows.length < 1) throw new Error('empty');
      const width = Math.max(...rows.map((r) => r.length));
      rows.forEach((r) => { while (r.length < width) r.push(''); });
      state.csv = { fileName: f.name, rows, hasHeader: true, map: [], skipDup: true };
      state.csv.map = guessMap(csvHeaders());
      Object.assign(state, { view: 'csvmap', error: '' });
      render();
      window.scrollTo(0, 0);
    } catch {
      toast('CSVを読み込めませんでした');
    }
  });

  /* ================= 解除のあと ================= */
  function startRecoverySetup(first) {
    state.pendingRK = newRecoveryKey();
    state.rkFirst = !!first;
    state.view = 'rk-show';
  }
  async function finishUnlock(res, how) {
    if (res.migrated) await dbSet(RECORD_KEY, res.rec);
    loadData(res.data);
    Object.assign(state, { key: res.key, dekRaw: res.raw, record: res.rec, unlockedBy: how, view: 'main', tab: 'passwords', info: '', query: '' });
    if (!hasWrap('recovery')) startRecoverySetup(true);
  }
  async function savePasskey(p, out) {
    await saveWraps({ ...state.record.wraps, passkey: await passkeyWrap(p, out, state.dekRaw) });
    state.pendingPasskey = null;
    toast('Face IDで開けるようにしました');
  }

  /* ================= フォーム ================= */
  const forms = {
    async setup(fd, form) {
      const pw = fd.get('pw');
      if (pw.length < MIN_MASTER_LEN) return fail(`${MIN_MASTER_LEN}文字以上にしてください`);
      if (pw !== fd.get('pw2')) return fail('2回の入力が一致しません');
      await withBusy(form, async () => {
        const raw = randBytes(32);
        const key = await importDek(raw);
        const rec = await buildRecord(key, { master: await masterWrap(pw, raw) }, { entries: [], categories: [] }, null);
        await dbSet(RECORD_KEY, rec);
        Object.assign(state, { key, dekRaw: raw, record: rec, entries: [], categories: [], unlockedBy: 'master', tab: 'passwords' });
        startRecoverySetup(true);
        requestPersist();
      });
    },
    async unlock(fd, form) {
      await withBusy(form, async () => {
        let res;
        try { res = await openRecord(state.record, 'master', fd.get('pw')); } catch { state.error = 'マスターパスワードが違います'; return; }
        await finishUnlock(res, 'master');
      });
    },
    async recover(fd, form) {
      await withBusy(form, async () => {
        let res;
        try { res = await openRecord(state.record, 'recovery', fd.get('rk')); } catch { state.error = '回復キーが違います。書き写した内容を確かめてください'; return; }
        loadData(res.data);
        Object.assign(state, { key: res.key, dekRaw: res.raw, record: res.rec, unlockedBy: 'recovery', view: 'newmaster', info: '' });
      });
    },
    async newmaster(fd, form) {
      const pw = fd.get('pw');
      if (pw.length < MIN_MASTER_LEN) return fail(`${MIN_MASTER_LEN}文字以上にしてください`);
      if (pw !== fd.get('pw2')) return fail('2回の入力が一致しません');
      await withBusy(form, async () => {
        await saveWraps({ ...state.record.wraps, master: await masterWrap(pw, state.dekRaw) }, { lastBackup: null });
        Object.assign(state, { view: 'main', tab: 'passwords', unlockedBy: 'master', query: '' });
        toast('新しいマスターパスワードを設定しました');
      });
    },
    async 'rk-confirm'(fd, form) {
      const rk = state.pendingRK;
      if (!rk) return;
      if (normRK(fd.get('last')) !== normRK(rk).slice(-4)) return fail('最後の4文字が違います。書き写した内容を確かめてください');
      await withBusy(form, async () => {
        await saveWraps({ ...state.record.wraps, recovery: await recoveryWrap(rk, state.dekRaw) });
        const first = state.rkFirst;
        Object.assign(state, { pendingRK: null, rkFirst: false, view: 'main', tab: first ? 'passwords' : 'settings' });
        toast('回復キーを保存しました。バックアップも書き出しておきましょう');
      });
    },
    async reset(fd, form) {
      if (String(fd.get('confirm') || '').trim() !== '削除') return fail('「削除」と入力してください');
      await withBusy(form, async () => {
        await dbDel(RECORD_KEY);
        if (state.dekRaw) state.dekRaw.fill(0);
        Object.assign(state, { key: null, dekRaw: null, record: null, entries: [], categories: [], unlockedBy: null, view: 'setup', tab: 'passwords', info: '' });
        toast('初期化しました');
      });
    },
    async edit(fd, form) {
      readEditForm();
      const d = state.draft;
      d.title = d.title.trim();
      d.username = d.username.trim();
      d.url = d.url.trim();
      if (!d.title) return fail('名前（サービス名）を入力してください');
      const prevEntries = JSON.parse(JSON.stringify(state.entries));
      const prevCats = [...state.categories];
      await withBusy(form, async () => {
        const now = Date.now();
        const clean = normalizeEntry({ ...d, fields: d.fields.filter((f) => f.label || f.value), updatedAt: now, createdAt: d.createdAt || now });
        const i = state.entries.findIndex((x) => x.id === d.id);
        if (i >= 0) state.entries[i] = clean; else state.entries.push(clean);
        if (clean.category && !state.categories.includes(clean.category)) state.categories.push(clean.category);
        try { await persist(); } catch (e) { state.entries = prevEntries; state.categories = prevCats; throw e; }
        Object.assign(state, { draft: null, view: 'main', expandedId: clean.id, revealId: null, confirmDelete: false });
        toast('保存しました');
      });
    },
    async 'add-cat'(fd) {
      const name = String(fd.get('name') || '').trim();
      if (!name) return;
      if (state.categories.includes(name)) return fail('同じ名前のカテゴリがあります');
      state.categories.push(name);
      try { await persist(); } catch { state.categories.pop(); return fail('追加できませんでした'); }
      toast(`「${name}」を追加しました`);
      render();
    },
    async changepw(fd, form) {
      const pw = fd.get('pw');
      if (pw.length < MIN_MASTER_LEN) return fail(`${MIN_MASTER_LEN}文字以上にしてください`);
      if (pw !== fd.get('pw2')) return fail('新しいパスワードの2回の入力が一致しません');
      await withBusy(form, async () => {
        if (state.unlockedBy === 'master') {
          try { await openDekWith(state.record, 'master', fd.get('cur')); } catch { state.error = '現在のマスターパスワードが違います'; return; }
        }
        await saveWraps({ ...state.record.wraps, master: await masterWrap(pw, state.dekRaw) }, { lastBackup: null });
        Object.assign(state, { view: 'main', tab: 'settings', unlockedBy: 'master' });
        toast('変更しました。新しくバックアップを書き出してください');
      });
    },
    async importpw(fd, form) {
      const how = state.importMode === 'rk' ? 'recovery' : 'master';
      await withBusy(form, async () => {
        let res;
        try { res = await openRecord(state.pendingImport, how, fd.get('pw')); }
        catch { state.error = how === 'recovery' ? '回復キーが違うか、このバックアップには回復キーがありません' : 'パスワードが違うか、ファイルが壊れています'; return; }
        await dbSet(RECORD_KEY, res.rec);
        if (state.dekRaw) state.dekRaw.fill(0);
        loadData(res.data);
        Object.assign(state, { key: res.key, dekRaw: res.raw, record: res.rec, unlockedBy: how, pendingImport: null, pendingImportName: '', importMode: 'pw', view: 'main', tab: 'passwords', query: '', filter: null });
        requestPersist();
        toast(`${state.entries.length}件を復元しました`);
        if (how === 'recovery') state.view = 'newmaster';
        else if (!hasWrap('recovery')) startRecoverySetup(true);
      });
    },
  };
  app.addEventListener('submit', (ev) => {
    const form = ev.target.closest('form[data-form]');
    if (!form) return;
    ev.preventDefault();
    state.error = '';
    const h = forms[form.dataset.form];
    if (h) h(new FormData(form), form);
  });

  /* ================= ボタン ================= */
  const actions = {
    tab(el) {
      const t = el.dataset.tab;
      if (t === 'settings') refreshUpdateStatus(true).then(() => { if (state.view === 'main' && state.tab === 'settings') render(); });
      Object.assign(state, { filter: null, query: t === state.tab && state.view === 'main' ? state.query : '', expandedId: null, revealId: null });
      goMain(t);
    },
    lock: () => lock(),
    sort() {
      const order = ['name', 'updated', 'created'];
      state.sort = order[(order.indexOf(state.sort) + 1) % order.length];
      toast(SORT_LABEL[state.sort]);
      renderList();
    },
    expand(el) {
      const id = el.dataset.id;
      state.expandedId = state.expandedId === id ? null : id;
      state.revealId = null;
      renderList();
    },
    reveal(el) { state.revealId = state.revealId === el.dataset.id ? null : el.dataset.id; renderList(); },
    copy(el) {
      const e = byId(el.dataset.id);
      if (!e) return;
      const f = el.dataset.field;
      if (f === 'username') copy(e.username, 'ID');
      else if (f === 'password') copy(e.password, 'パスワード');
      else { const x = e.fields[Number(f.slice(1))]; if (x) copy(x.value, x.label || '項目'); }
    },
    async fav(el) {
      const e = byId(el.dataset.id);
      if (!e) return;
      e.favorite = !e.favorite;
      try { await persist(); } catch { e.favorite = !e.favorite; toast('保存できませんでした'); }
      render();
    },
    new() {
      const cat = state.filter && state.filter.type === 'category' ? state.filter.value : '';
      const tags = state.filter && state.filter.type === 'tag' ? [state.filter.value] : [];
      state.draft = { ...normalizeEntry({}), id: null, createdAt: null, category: cat, tags, favorite: state.tab === 'favorites', showPw: false };
      Object.assign(state, { view: 'edit', confirmDelete: false });
      render();
      window.scrollTo(0, 0);
    },
    edit(el) {
      const e = byId(el.dataset.id);
      if (!e) return;
      state.draft = { ...JSON.parse(JSON.stringify(e)), showPw: false };
      Object.assign(state, { view: 'edit', confirmDelete: false });
      render();
      window.scrollTo(0, 0);
    },
    'cancel-edit': () => goMain(),
    'toggle-input'(el) {
      const input = document.getElementById('f-secret');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      el.innerHTML = icon(show ? 'eyeoff' : 'eye');
    },
    'open-gen': () => openSheet(),
    'cf-add'() { readEditForm(); state.draft.fields.push({ label: '', value: '', secret: false }); render(); const inp = app.querySelector(`[name="cf-label-${state.draft.fields.length - 1}"]`); if (inp) inp.focus(); },
    'cf-remove'(el) { readEditForm(); state.draft.fields.splice(Number(el.dataset.index), 1); render(); },
    async delete() {
      if (!state.confirmDelete) { readEditForm(); state.confirmDelete = true; render(); return; }
      const id = state.draft.id;
      const prev = state.entries;
      state.entries = state.entries.filter((e) => e.id !== id);
      try { await persist(); } catch { state.entries = prev; toast('削除できませんでした'); return; }
      state.expandedId = null;
      toast('削除しました');
      goMain();
    },
    filter(el) {
      Object.assign(state, { filter: { type: el.dataset.type, value: el.dataset.value }, query: '', expandedId: null });
      goMain('passwords');
    },
    'clear-filter'() { state.filter = null; render(); },
    'dismiss-notice'() { state.notice = ''; render(); },
    async 'del-cat'(el) {
      const c = el.dataset.value;
      if (state.confirmCat !== c) { state.confirmCat = c; render(); return; }
      const prevE = JSON.parse(JSON.stringify(state.entries));
      const prevC = [...state.categories];
      state.categories = state.categories.filter((x) => x !== c);
      state.entries.forEach((e) => { if (e.category === c) e.category = ''; });
      try { await persist(); } catch { state.entries = prevE; state.categories = prevC; toast('削除できませんでした'); }
      state.confirmCat = null;
      toast(`「${c}」を削除しました`);
      render();
    },
    'open-io'(el) { Object.assign(state, { view: 'io', ioTab: el.dataset.io || 'export' }); render(); window.scrollTo(0, 0); },
    'io-tab'(el) { state.ioTab = el.dataset.io; render(); },
    'export-kind'(el) { state.exportKind = el.dataset.kind; render(); },
    async 'do-export'() {
      if (state.exportKind === 'csv') {
        const ok = await shareOrDownload(new Blob([entriesToCSV()], { type: 'text/csv' }), `zkvault-${ymd()}.csv`);
        if (ok) toast('CSVを書き出しました。使い終わったら削除してください');
        return;
      }
      const ok = await shareOrDownload(new Blob([JSON.stringify(state.record, null, 2)], { type: 'application/json' }), `zkvault-backup-${ymd()}.json`);
      if (!ok) return;
      state.record.lastBackup = Date.now();
      await dbSet(RECORD_KEY, state.record);
      toast('バックアップを書き出しました');
      render();
    },
    'import-csv': () => csvInput.click(),
    'import-backup': () => fileInput.click(),
    'cancel-csv'() { state.csv = null; Object.assign(state, { view: 'io', ioTab: 'import' }); render(); },
    async 'do-csv'(el) {
      const list = csvToEntries();
      const add = state.csv.skipDup ? withoutDuplicates(list) : list;
      if (!add.length) return;
      el.disabled = true;
      el.textContent = '処理中…';
      const prevE = state.entries;
      const prevC = [...state.categories];
      state.entries = [...state.entries, ...add];
      add.forEach((e) => { if (e.category && !state.categories.includes(e.category)) state.categories.push(e.category); });
      try { await persist(); } catch { state.entries = prevE; state.categories = prevC; state.error = '取り込みに失敗しました'; render(); return; }
      const skipped = list.length - add.length;
      state.csv = null;
      state.notice = `${add.length}件を取り込みました${skipped ? `（重複${skipped}件はスキップ）` : ''}。取り込みに使ったCSVファイルは、パスワードがそのまま読めるので削除しておきましょう。`;
      Object.assign(state, { filter: null, query: '', expandedId: null });
      goMain('passwords');
    },
    async 'check-update'() {
      state.upd.status = 'checking';
      render();
      const reg = await swRegistration();
      if (!reg) { state.upd.status = 'unsupported'; render(); return; }
      try {
        await reg.update();
        await waitForInstall(reg);
        await refreshUpdateStatus(false);
      } catch { state.upd.status = 'error'; }
      if (state.view === 'main' && state.tab === 'settings') render();
    },
    async 'apply-update'() {
      const reg = await swRegistration();
      if (!reg || !reg.active) return;
      state.upd.status = 'applying';
      render();
      try {
        await swAsk(reg.active, { type: 'approve' });
        location.reload();
      } catch { state.upd.status = 'error'; render(); }
    },
    changepw() { state.view = 'changepw'; render(); },
    async 'passkey-unlock'(el) {
      const w = state.record && state.record.wraps && state.record.wraps.passkey;
      if (!w) return;
      el.disabled = true;
      state.error = '';
      try {
        const out = await passkeyPrf(w.credId, w.prfSalt);
        const res = await openRecord(state.record, 'passkey', out);
        await finishUnlock(res, 'passkey');
      } catch (e) {
        state.error = e && e.name === 'NotAllowedError' ? 'Face IDがキャンセルされました。' : 'Face IDで開けませんでした。マスターパスワードで開いてください。';
      }
      render();
    },
    async 'passkey-on'() {
      if (!passkeySupported()) { toast('このブラウザはFace IDに対応していません'); return; }
      try {
        const p = await passkeyCreate();
        if (p.out) await savePasskey(p, p.out);
        else { state.pendingPasskey = { credId: p.credId, prfSalt: p.prfSalt }; toast('もう一度Face IDで確認してください'); }
      } catch (e) { toast(passkeyErrorText(e)); }
      render();
    },
    async 'passkey-finish'() {
      const p = state.pendingPasskey;
      if (!p) return;
      try { await savePasskey(p, await passkeyPrf(p.credId, p.prfSalt)); } catch (e) { toast(passkeyErrorText(e)); }
      render();
    },
    async 'passkey-off'() {
      if (!state.confirmPkOff) { state.confirmPkOff = true; render(); return; }
      const wraps = { ...state.record.wraps };
      delete wraps.passkey;
      try { await saveWraps(wraps); } catch { toast('変更できませんでした'); }
      state.confirmPkOff = false;
      toast('Face IDをオフにしました。「パスワード」アプリのZK Vaultのパスキーは削除して大丈夫です');
      render();
    },
    'recovery-new'() { startRecoverySetup(false); render(); window.scrollTo(0, 0); },
    'rk-later'() {
      Object.assign(state, { pendingRK: null, rkFirst: false, view: 'main', tab: 'passwords' });
      toast('回復キーはあとで設定 →「回復キー」から作れます');
      render();
    },
    'go-recover'() { state.view = 'recover'; render(); },
    'go-reset'() { state.view = 'reset'; render(); window.scrollTo(0, 0); },
    'back-unlock'() { state.view = state.record ? 'unlock' : 'setup'; render(); },
    'import-mode'() { state.importMode = state.importMode === 'rk' ? 'pw' : 'rk'; render(); },
    'cancel-import'() {
      Object.assign(state, { pendingImport: null, pendingImportName: '', importMode: 'pw' });
      if (state.key) { state.view = 'io'; state.ioTab = 'import'; } else state.view = state.record ? 'unlock' : 'setup';
      render();
    },
  };
  app.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-action]');
    if (!el || el.disabled) return;
    const fn = actions[el.dataset.action];
    if (!fn) return;
    ev.preventDefault();
    if (!['toggle-input', 'copy', 'reveal', 'expand', 'open-gen'].includes(el.dataset.action)) state.error = '';
    if (el.dataset.action !== 'del-cat') state.confirmCat = null;
    if (el.dataset.action !== 'passkey-off') state.confirmPkOff = false;
    fn(el);
  });
  app.addEventListener('input', (ev) => {
    if (ev.target.dataset.input === 'query') { state.query = ev.target.value; state.expandedId = null; renderList(); }
  });
  app.addEventListener('change', (ev) => {
    const el = ev.target;
    const k = el.dataset.change;
    if (!k || !state.csv) return;
    if (k === 'csvmap') state.csv.map[Number(el.dataset.col)] = el.value;
    else if (k === 'csv-header') { state.csv.hasHeader = el.checked; state.csv.map = el.checked ? guessMap(csvHeaders()) : csvHeaders().map(() => 'field'); }
    else if (k === 'csv-dup') state.csv.skipDup = el.checked;
    const y = window.scrollY;
    render();
    window.scrollTo(0, y);
  });

  /* ================= 自動ロック ================= */
  ['pointerdown', 'keydown', 'input'].forEach((t) => document.addEventListener(t, () => { state.lastActivity = Date.now(); }, { passive: true }));
  setInterval(() => {
    if (state.key && Date.now() - state.lastActivity > AUTO_LOCK_MS) lock('しばらく操作がなかったためロックしました');
  }, 15000);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) { state.hiddenAt = Date.now(); return; }
    if (state.key && state.hiddenAt && Date.now() - state.hiddenAt > HIDDEN_LOCK_MS) lock('アプリを離れていたためロックしました');
    state.hiddenAt = null;
  });

  /* ================= 起動 ================= */
  async function requestPersist() {
    if (!navigator.storage || !navigator.storage.persist) return;
    try { state.persisted = (await navigator.storage.persisted()) || (await navigator.storage.persist()); } catch { /* 無視 */ }
  }
  async function init() {
    if (!window.isSecureContext || !window.crypto || !crypto.subtle || !window.indexedDB) {
      app.innerHTML = '<main class="center"><p>このブラウザでは使えません。HTTPSのページで開いてください。</p></main>';
      return;
    }
    try { state.record = (await dbGet(RECORD_KEY)) || null; } catch {
      app.innerHTML = '<main class="center"><p>保存領域を開けませんでした。プライベートブラウズを解除してお試しください。</p></main>';
      return;
    }
    loadGenPrefs();
    state.view = state.record ? 'unlock' : 'setup';
    render();
    requestPersist();
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
  init();
})();
