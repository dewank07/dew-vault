import * as C from './crypto.js';
import { API } from './config.js';
import { normPhone } from './phone.js';

// Everything sensitive lives only in this object, in memory. Nothing is written to disk/localStorage.
const S = { token: null, encKey: null, priv: null, me: null, cols: new Map(), items: [], filter: '', q: '', notice: null };
const $app = document.getElementById('app');
const IDLE_LOCK_MS = 5 * 60 * 1000;

// ---------- tiny DOM helper (textContent only: vault data can never inject HTML) ----------
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'className' || k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') el[k] = v;
    else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) el.append(k instanceof Node ? k : String(k));
  return el;
}
const render = (...nodes) => $app.replaceChildren(...nodes);
const link = (text, fn) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); fn(); } }, text);
const btn = (text, fn, cls = '') => h('button', { type: 'button', className: cls, onclick: fn }, text);

// lucide icons (constant markup, never data)
const ICONS = {
  lock: '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  clip: '<path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l8.57-8.57A4 4 0 1 1 18 8.84l-8.59 8.57a2 2 0 0 1-2.83-2.83l8.49-8.48"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
  back: '<path d="m15 18-6-6 6-6"/>',
  file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
  folder: '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
  plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  chev: '<path d="m9 18 6-6-6-6"/>',
  card: '<rect width="20" height="14" x="2" y="5" rx="2"/><path d="M2 10h20"/>',
  image: '<rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.09-3.09a2 2 0 0 0-2.82 0L6 21"/>',
};
function icon(name) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('class', 'icon');
  s.setAttribute('aria-hidden', 'true');
  s.innerHTML = ICONS[name];
  return s;
}
const logo = () => h('div', { className: 'logo' }, icon('lock'), 'Dew Vault');
const keytag = (fp) => h('span', { className: 'keytag', title: 'Key fingerprint' }, fp || '—');

// "Remember me": the number goes to localStorage, and the keys derived from the master
// password go to IndexedDB as a non-extractable CryptoKey (this page can use it, nothing
// can copy it out). The password itself is never stored. The authenticator code is still
// asked for on every sign-in, so a refresh or Lock only needs the 6 digits.
const idb = (mode, fn) => new Promise((res, rej) => {
  const o = indexedDB.open('dewvault', 1);
  o.onupgradeneeded = () => o.result.createObjectStore('kv');
  o.onerror = () => rej(o.error);
  o.onsuccess = () => { const r = fn(o.result.transaction('kv', mode).objectStore('kv')); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); };
});
const savedDevice = () => idb('readonly', (st) => st.get('device')).catch(() => null);
const rememberDevice = (v) => idb('readwrite', (st) => (v ? st.put(v, 'device') : st.delete('device'))).catch(() => {});
const forgetMe = async () => { rememberPhone(''); await rememberDevice(null); };
const SAVED_PHONE = 'dewvault.phone';
const savedPhone = () => { try { return localStorage.getItem(SAVED_PHONE) || ''; } catch { return ''; } };
const rememberPhone = (p) => { try { p ? localStorage.setItem(SAVED_PHONE, p) : localStorage.removeItem(SAVED_PHONE); } catch {} };
const PHONE_HINT = '98765 43210';
// "Stay unlocked for 30 minutes": the session token is kept in IndexedDB, sealed with the
// non-extractable vault key, so a refresh or reopening the app within that window skips the
// code. The server ends the session 30 min after sign-in anyway; Lock clears it at once.
const STAY_MS = 30 * 60 * 1000;
const savedSession = () => idb('readonly', (st) => st.get('session')).catch(() => null);
const keepSession = (v) => idb('readwrite', (st) => (v ? st.put(v, 'session') : st.delete('session'))).catch(() => {});
const stayBox = () => h('label', { className: 'check' }, h('input', { type: 'checkbox', name: 'stay' }), 'Stay unlocked for 30 minutes');

// Chrome/Edge/Android offer installing the PWA; show our own "Install app" link when they do.
let installEvt = null;
addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvt = e; document.querySelector('.install')?.removeAttribute('hidden'); });
const installLink = () => h('a', { href: '#', className: 'install', hidden: !installEvt, onclick: async (e) => {
  e.preventDefault(); installEvt?.prompt(); await installEvt?.userChoice; installEvt = null; e.target.hidden = true;
} }, 'Install app');

async function api(path, { method = 'GET', body, bytes } = {}) {
  const headers = {};
  if (S.token) headers.authorization = 'Bearer ' + S.token;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const r = await fetch(API + path, { method, headers, body: bytes ?? (body !== undefined ? JSON.stringify(body) : undefined) });
  if (r.status === 401 && S.token) { lock(); throw new Error('Session ended'); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return (r.headers.get('content-type') || '').includes('json') ? r.json() : new Uint8Array(await r.arrayBuffer());
}

// Form with inline error display and a busy state.
function form(title, fields, label, onsubmit, ...extra) {
  const err = h('p', { className: 'err', role: 'alert' });
  const f = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      const b = f.querySelector('button[type=submit]');
      b.disabled = true; b.textContent = 'Working…';
      try { await onsubmit(Object.fromEntries(new FormData(f)), f); }
      catch (x) { err.textContent = x.message; }
      finally { b.disabled = false; b.textContent = label; }
    },
  },
  h('h2', {}, title),
  ...extra.filter((x) => x?.dataset?.top),
  ...fields.map(([name, lbl, type = 'text', attrs = {}]) =>
    h('label', {}, lbl, h('input', { name, type, required: true, autocomplete: 'off', ...attrs }))),
  ...extra.filter((x) => !x?.dataset?.top),
  h('button', { type: 'submit', className: 'primary' }, label), err);
  return f;
}
const sub = (text) => h('p', { className: 'sub', 'data-top': '1' }, text);

// ---------- lock / idle ----------
async function lock() {
  await keepSession(null);
  S.token && fetch(API + '/api/logout', { method: 'POST', headers: { authorization: 'Bearer ' + S.token } }).catch(() => {});
  Object.assign(S, { token: null, encKey: null, priv: null, me: null, cols: new Map(), items: [] });
  location.reload(); // drop every in-memory key with the page
}
let idle;
const bump = () => { clearTimeout(idle); if (S.token) idle = setTimeout(lock, S.until ? S.until - Date.now() : IDLE_LOCK_MS); };
['pointerdown', 'keydown', 'scroll'].forEach((e) => addEventListener(e, bump, { passive: true }));

async function copy(text) {
  await navigator.clipboard.writeText(text);
  setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30000);
}
const copyBtn = (value, cls = '') => btn('Copy', async (e) => {
  await copy(value);
  e.target.textContent = 'Copied';
  setTimeout(() => { e.target.textContent = 'Copy'; }, 2000);
}, cls);

// ---------- sign in / enroll / first setup ----------
async function signIn(phone, authKey, encKey, code, stay) {
  const { token } = await api('/api/login', { method: 'POST', body: { phone, authKey, code } });
  Object.assign(S, { token, encKey });
  if (stay) { S.until = Date.now() + STAY_MS; await keepSession({ encKey, tokenEnc: await C.sealJson(encKey, token), until: S.until }); }
  await loadVault();
  bump();
  vaultView();
}

async function loginView(fp, withPassword = false) {
  const dev = !withPassword && await savedDevice();
  if (dev) return codeView(dev, fp);
  const saved = savedPhone();
  const f = form('Sign in', [
    ['phone', 'Mobile number', 'tel', { value: saved, placeholder: PHONE_HINT, autocomplete: 'username' }],
    ['password', 'Master password', 'password', { autocomplete: 'current-password' }],
    ['code', 'Code from your authenticator app', 'text', { inputmode: 'numeric', pattern: '\\d{6}', maxlength: 6, placeholder: '6 digits', autocomplete: 'one-time-code', class: 'mono' }],
  ], 'Unlock', async (v, form) => {
    try {
      const phone = normPhone(v.phone);
      const { kdfSalt } = await api('/api/prelogin', { method: 'POST', body: { phone } });
      const { encKey, authKey } = await C.deriveKeys(v.password, kdfSalt);
      await signIn(phone, authKey, encKey, v.code, v.stay === 'on');
      if (v.remember === 'on') { rememberPhone(phone); await rememberDevice({ phone, encKey, authEnc: await C.sealJson(encKey, authKey) }); }
      else await forgetMe();
    } catch (e) {
      form.code.value = ''; // a code works once; ask for a fresh one
      throw e;
    }
  }, h('label', { className: 'check' }, h('input', { type: 'checkbox', name: 'remember', checked: true }), 'Remember me on this device, so next time only the code is needed'), stayBox());
  render(h('main', { className: 'narrow' },
    logo(),
    fp ? h('p', { className: 'ok-msg' }, 'Account ready. Read this key to the admin', keytag(fp)) : null,
    f,
    h('p', { className: 'below' },
      saved ? link('Use a different number', async () => { await forgetMe(); loginView(); }) : null,
      link('I have an invite code', () => enrollView()), link('First-time setup', setupView), installLink())));
  (saved ? f.password : f.phone).focus();
}

// Remembered device: only the authenticator code.
function codeView(dev, fp) {
  const f = form('Unlock', [
    ['code', 'Code from your authenticator app', 'text', { inputmode: 'numeric', pattern: '\\d{6}', maxlength: 6, placeholder: '6 digits', autocomplete: 'one-time-code', class: 'mono' }],
  ], 'Unlock', async (v, form) => {
    try { await signIn(dev.phone, await C.openJson(dev.encKey, dev.authEnc), dev.encKey, v.code, v.stay === 'on'); }
    catch (e) { form.code.value = ''; throw e; }
  }, stayBox(), h('p', { className: 'sub', 'data-top': '1' }, 'Remembered on this device: ', h('span', { className: 'mono' }, dev.phone)));
  render(h('main', { className: 'narrow' },
    logo(),
    fp ? h('p', { className: 'ok-msg' }, 'Account ready. Read this key to the admin', keytag(fp)) : null,
    f,
    h('p', { className: 'below' },
      link('Sign in with password', () => loginView(null, true)),
      link('Forget this device', async () => { await forgetMe(); loginView(); }), installLink())));
  f.code.focus();
}

function setupView() {
  render(h('main', { className: 'narrow' },
    logo(),
    form('First-time setup', [
      ['token', 'Setup token', 'password'],
      ['name', 'Your name'],
      ['phone', 'Your mobile number', 'tel', { placeholder: PHONE_HINT }],
    ], 'Create admin', async (v) => {
      const phone = normPhone(v.phone);
      const { invite } = await api('/api/setup', { method: 'POST', body: { token: v.token, name: v.name, phone } });
      enrollView(phone, invite);
    }, sub('Creates the admin account. Works once, with the SETUP_TOKEN you set on the server.')),
    h('p', { className: 'below' }, link('Back to sign in', () => loginView()))));
}

function enrollView(phone = '', invite = '') {
  render(h('main', { className: 'narrow' },
    logo(),
    form('Set up your account', [
      ['phone', 'Mobile number', 'tel', { value: phone, placeholder: PHONE_HINT, autocomplete: 'username' }],
      ['invite', 'Invite code', 'text', { value: invite, class: 'mono' }],
      ['password', 'Master password', 'password', { minlength: 12, autocomplete: 'new-password', placeholder: 'At least 12 characters' }],
      ['password2', 'Repeat master password', 'password', { autocomplete: 'new-password' }],
    ], 'Continue', async (v) => {
      const p = normPhone(v.phone);
      if (v.password !== v.password2) throw new Error('Passwords do not match');
      if (v.password.length < 12) throw new Error('Use at least 12 characters. A short sentence works well');
      const kdfSalt = C.b64(C.rand(16));
      const { encKey, authKey } = await C.deriveKeys(v.password, kdfSalt);
      const { publicKey, privateKeyEnc } = await C.newKeyPair(encKey);
      const r = await api('/api/enroll', { method: 'POST', body: { phone: p, invite: v.invite.trim(), kdfSalt, authKey, publicKey, privateKeyEnc } });
      totpView(p, v.invite.trim(), r, await C.fingerprint(publicKey));
    }, sub('Nobody can recover your master password, not even the admin. Write it on paper and keep it somewhere safe.')),
    h('p', { className: 'below' }, link('Back to sign in', () => loginView()))));
}

function totpView(phone, invite, { totpSecret, otpauth }, fp) {
  const key = totpSecret.match(/.{4}/g).join(' ');
  render(h('main', { className: 'narrow' },
    logo(),
    form('Turn on 2-step verification', [
      ['code', 'Code your authenticator app shows now', 'text', { inputmode: 'numeric', pattern: '\\d{6}', maxlength: 6, placeholder: '6 digits', class: 'mono' }],
    ], 'Finish setup', async (v) => {
      await api('/api/enroll/confirm', { method: 'POST', body: { phone, invite, code: v.code } });
      rememberPhone(phone);
      loginView(fp);
    },
    h('ol', { className: 'steps', 'data-top': '1' },
      h('li', {}, 'Open Google Authenticator, Microsoft Authenticator or Authy'),
      h('li', {}, 'Choose “Enter a setup key” and type the key below, or ', h('a', { href: otpauth }, 'open it on this phone'))),
    h('div', { className: 'code', 'data-top': '1' }, key, copyBtn(totpSecret, 'quiet')),
    h('p', { className: 'ok-msg', 'data-top': '1' }, 'Your key, for the admin to check', keytag(fp)))));
}

// ---------- vault ----------
async function loadVault() {
  const v = await api('/api/vault');
  S.me = v.me;
  S.priv ||= await C.loadPrivateKey(S.encKey, v.me.private_key_enc);
  S.cols = new Map();
  for (const c of v.collections) {
    const raw = await C.unwrapKey(S.priv, c.key_wrapped);
    const key = await C.aesKey(raw);
    S.cols.set(c.collection_id, { id: c.collection_id, raw, key, canWrite: !!c.can_write, name: (await C.openJson(key, c.name_enc)).name });
  }
  S.items = [];
  for (const it of v.items) {
    const c = S.cols.get(it.collection_id);
    if (c) S.items.push({ ...it, data: await C.openJson(c.key, it.data_enc) });
  }
  S.items.sort((a, b) => a.data.title.localeCompare(b.data.title));
}

// On phones the nav becomes a bottom tab bar (see style.css); "Add" only shows there.
function shell(active, ...content) {
  const tab = (name, ic, fn, cls = '') => h('button', { type: 'button', className: `${active === name ? 'on' : ''} ${cls}`, 'aria-current': active === name ? 'page' : false, onclick: fn }, icon(ic), h('span', {}, name));
  render(
    h('header', {},
      logo(),
      h('nav', {},
        tab('Vault', 'folder', vaultView),
        canAdd() ? tab('Add', 'plus', () => editView(), 'add') : null,
        S.me.is_admin ? tab('Admin', 'users', adminView) : null,
        tab('Lock', 'lock', lock, 'lockbtn'))),
    h('main', {}, ...content));
}
const canAdd = () => [...S.cols.values()].some((c) => c.canWrite);
const backLink = (fn) => h('a', { href: '#', className: 'back', onclick: (e) => { e.preventDefault(); fn(); } }, icon('back'), 'Vault');

function vaultView() {
  const typing = document.activeElement?.type === 'search';
  const cols = [...S.cols.values()];
  const chip = (id, name) => h('button', { type: 'button', className: String(S.filter) === String(id) ? 'on' : '', onclick: () => { S.filter = id; vaultView(); } }, name);
  const list = S.items.filter((it) => (!S.filter || it.collection_id === +S.filter) &&
    (!S.q || JSON.stringify(it.data).toLowerCase().includes(S.q.toLowerCase())));
  shell('Vault',
    h('div', { className: 'bar' },
      h('input', { type: 'search', placeholder: 'Search', 'aria-label': 'Search', enterkeyhint: 'search', value: S.q, oninput: (e) => { S.q = e.target.value; clearTimeout(S.t); S.t = setTimeout(vaultView, 250); } }),
      canAdd() ? btn('Add item', () => editView(), 'primary add') : null),
    cols.length > 1 ? h('div', { className: 'chips', 'aria-label': 'Collections' }, chip('', 'All'), cols.map((c) => chip(c.id, c.name))) : null,
    cols.length === 0
      ? h('p', { className: 'empty' }, 'Nothing is shared with you yet. Ask the admin to give you access.')
      : list.length === 0
        ? h('p', { className: 'empty' }, S.q ? `Nothing matches “${S.q}”` : 'This collection is empty')
        : h('ul', { className: 'list' }, list.map((it) =>
          h('li', { onclick: () => itemView(it), tabindex: 0, onkeydown: (e) => e.key === 'Enter' && itemView(it) },
            h('div', {}, h('b', {}, it.data.title), h('span', {}, S.cols.get(it.collection_id).name + (it.data.kind === 'card' && it.data.number ? ` · •••• ${last4(it.data.number)}` : ''))),
            it.has_file ? icon('clip') : null, icon('chev')))));
  // keep typing in the box after a re-render, but never pop the phone keyboard on its own
  const s = typing && document.querySelector('input[type=search]');
  if (s) { s.focus(); s.setSelectionRange(s.value.length, s.value.length); }
}

// ---------- cards: number, name, expiry, CVV and PIN, typed in (a web app cannot read the chip) ----------
const digits = (s) => String(s || '').replace(/\D/g, '');

// Inside the Android app, Scan card opens the app's NFC screen with a one-time id and AES key. The app reads
// the chip, seals the card with that key and leaves it at /api/scan/<id>; this page collects and opens it.
// The server only ever holds ciphertext. In a plain browser the button never shows.
if (document.referrer.startsWith('android-app://com.dewank.dewvault')) sessionStorage.setItem('inApp', '1');
const inApp = sessionStorage.getItem('inApp') === '1';
const hexOf = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
async function scanCard(alive, onCard) {
  const id = hexOf(crypto.getRandomValues(new Uint8Array(16)));
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  location.href = `intent:#Intent;action=com.dewank.dewvault.SCAN_CARD;package=com.dewank.dewvault;S.id=${id};S.key=${hexOf(raw)};end`;
  raw.fill(0);
  for (const until = Date.now() + 3 * 60e3; Date.now() < until && alive();) {
    await new Promise((r) => setTimeout(r, 1500));
    let r; try { r = await api('/api/scan/' + id); } catch { continue; } // 404 until the card is tapped
    const sealed = Uint8Array.from(atob(r.data), (c) => c.charCodeAt(0));
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.slice(0, 12) }, key, sealed.slice(12));
    return onCard(JSON.parse(new TextDecoder().decode(plain)));
  }
}
const groupNum = (n) => digits(n).replace(/(\d{4})(?=\d)/g, '$1 ');
const last4 = (n) => digits(n).slice(-4);

// value is what Copy copies; shown is how it reads; mask stands in while hidden
function ledgerRow(label, value, hidden, shown = value, mask = '••••••••') {
  if (!value) return null;
  const dd = h('dd', {}, hidden ? mask : shown);
  return h('div', {}, h('dt', {}, label), dd,
    h('span', { className: 'acts' },
      hidden ? btn('Show', (e) => { const on = dd.textContent === shown; dd.textContent = on ? mask : shown; e.target.textContent = on ? 'Show' : 'Hide'; }) : null,
      btn('Copy', async (e) => { await copy(value); e.target.textContent = 'Copied'; setTimeout(() => { e.target.textContent = 'Copy'; }, 2000); })));
}

// ---------- documents: each item holds several encrypted files; names and types sit in the item's own encrypted data ----------
const MAX_FILE = 20 * 1024 * 1024;
// items saved before multi-file support have one document, kept under the server's LEGACY id
const filesOf = (d) => d.files || (d.fileName ? [{ id: '0000000000000000', name: d.fileName, type: d.fileType }] : []);
const isImage = (f) => (f.type || '').startsWith('image/');
const newFileId = () => Array.from(C.rand(12), (b) => b.toString(16).padStart(2, '0')).join('');
const fileSize = (n) => (!n ? '' : n < 1e6 ? `${Math.max(1, Math.round(n / 1e3))} KB` : `${(n / 1e6).toFixed(1)} MB`);
async function fileUrl(it, f) {
  const bytes = await C.open(S.cols.get(it.collection_id).key, await api(`/api/items/${it.id}/files/${f.id}`));
  return URL.createObjectURL(new Blob([bytes], { type: f.type || 'application/octet-stream' }));
}
function attachRow(it, f) {
  const li = h('li', {}, icon(isImage(f) ? 'image' : 'file'), h('span', {}, f.name), h('small', {}, fileSize(f.size)),
    isImage(f) ? btn('View', async (e) => {
      const img = li.querySelector('img');
      if (img) { URL.revokeObjectURL(img.src); img.remove(); e.target.textContent = 'View'; return; }
      li.append(h('img', { src: await fileUrl(it, f), alt: f.name }));
      e.target.textContent = 'Hide';
    }) : null,
    btn('Download', async () => {
      const a = h('a', { href: await fileUrl(it, f), download: f.name });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10000);
    }));
  return li;
}

function itemView(it) {
  const c = S.cols.get(it.collection_id), d = it.data;
  shell('Vault',
    backLink(vaultView),
    h('article', { className: 'file' },
      h('div', { className: 'file-tab' }, c.name),
      h('div', { className: 'file-body' },
        h('h2', {}, d.title),
        h('dl', { className: 'ledger' },
          ...(d.kind === 'card' ? [
            ledgerRow('Card number', digits(d.number), true, groupNum(d.number), `•••• ${last4(d.number)}`),
            ledgerRow('Name on card', d.holder),
            ledgerRow('Valid till', d.expiry),
            ledgerRow('CVV', d.cvv, true, d.cvv, '•••'),
            ledgerRow('ATM PIN', d.pin, true, d.pin, '••••'),
          ] : [
            ledgerRow('Username or account', d.username),
            ledgerRow('Password or PIN', d.password, true),
          ])),
        d.notes ? h('pre', { className: 'notes' }, d.notes) : null,
        filesOf(d).length ? h('ul', { className: 'attach' }, filesOf(d).map((f) => attachRow(it, f))) : null,
        c.canWrite ? h('div', { className: 'file-foot' },
          btn('Delete', async () => {
            if (!confirm(`Delete “${d.title}” for everyone?`)) return;
            await api(`/api/items/${it.id}`, { method: 'DELETE' });
            await loadVault(); vaultView();
          }, 'danger'),
          btn('Edit', () => editView(it))) : null)));
  scrollTo(0, 0);
}

function editView(it) {
  const writable = [...S.cols.values()].filter((c) => c.canWrite);
  const d = it?.data || {};
  const pw = h('input', { name: 'password', type: 'text', value: d.password || '', autocomplete: 'off', class: 'mono' });
  // login or card: both field groups stay in the form, only the chosen one shows and is saved
  let kind = d.kind || 'login';
  const num = (name, label, attrs = {}) => h('label', {}, label, h('input', { name, value: d[name] || '', inputmode: 'numeric', autocomplete: 'off', class: 'mono', ...attrs }));
  const loginFields = h('div', {},
    h('label', {}, 'Username or account number', h('input', { name: 'username', value: d.username || '', autocomplete: 'off', class: 'mono' })),
    h('label', {}, 'Password or PIN', h('div', { className: 'bar' }, pw, btn('Generate', () => { pw.value = C.generatePassword(); }))));
  const scanBtn = () => h('button', { type: 'button', className: 'scan', hidden: !inApp, onclick: () => {
    scanCard(() => cardFields.isConnected, (m) => {
      const f = cardFields.closest('form');
      f.number.value = groupNum(m.number);
      if (m.expiry) f.expiry.value = m.expiry;
      if (m.holder && !f.holder.value) f.holder.value = m.holder;
      if (!f.title.value) f.title.value = 'Bank card ' + last4(m.number);
      (m.holder ? f.cvv : f.holder).focus();
    }).catch(() => {});
  } }, icon('card'), 'Scan card by tapping it on the phone');
  const cardFields = h('div', {},
    scanBtn(),
    num('number', 'Card number', { value: groupNum(d.number), placeholder: '1234 5678 9012 3456', maxlength: 23, oninput: (e) => { e.target.value = groupNum(e.target.value).slice(0, 23); } }),
    h('label', {}, 'Name on card', h('input', { name: 'holder', value: d.holder || '', autocomplete: 'off', autocapitalize: 'characters' })),
    h('div', { className: 'pair' },
      num('expiry', 'Valid till', { placeholder: 'MM/YY', maxlength: 5, oninput: (e) => { const x = digits(e.target.value).slice(0, 4); e.target.value = x.length > 2 ? `${x.slice(0, 2)}/${x.slice(2)}` : x; } }),
      num('cvv', 'CVV', { placeholder: '3 digits', maxlength: 4 })),
    num('pin', 'ATM PIN', { placeholder: 'Optional', maxlength: 6 }));
  const kinds = { login: 'Login or account', card: 'Bank card' };
  const kindPick = h('div', { className: 'chips kind', 'aria-label': 'Item type' });
  const setKind = (k) => {
    kind = k;
    loginFields.hidden = k !== 'login';
    cardFields.hidden = k !== 'card';
    kindPick.replaceChildren(...Object.entries(kinds).map(([key, name]) => h('button', { type: 'button', className: key === k ? 'on' : '', onclick: () => setKind(key) }, name)));
  };
  setKind(kind);
  const keep = [...filesOf(d)], added = [];
  const box = h('ul', { className: 'attach' });
  const fileRow = (f, list, i, note) => h('li', {}, icon(isImage(f) ? 'image' : 'file'), h('span', {}, f.name), h('small', {}, note + fileSize(f.size)),
    btn('Remove', () => { list.splice(i, 1); drawFiles(); }, 'quiet danger'));
  const drawFiles = () => box.replaceChildren(...keep.map((f, i) => fileRow(f, keep, i, '')), ...added.map((f, i) => fileRow(f, added, i, 'New · ')));
  const picker = h('input', { type: 'file', multiple: true, accept: 'image/*,application/pdf', onchange: () => {
    err.textContent = '';
    for (const f of picker.files) f.size > MAX_FILE ? (err.textContent = `${f.name} is over 20 MB, so it was left out`) : added.push(f);
    picker.value = '';
    drawFiles();
  } });
  drawFiles();
  const err = h('p', { className: 'err', role: 'alert' });
  const f = h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      const b = f.querySelector('button[type=submit]'); b.disabled = true;
      try {
        const v = Object.fromEntries(new FormData(f));
        const col = S.cols.get(it ? it.collection_id : +v.collection);
        const base = kind === 'card'
          ? { kind, title: v.title, number: digits(v.number), holder: v.holder, expiry: v.expiry, cvv: v.cvv, pin: v.pin, notes: v.notes }
          : { title: v.title, username: v.username, password: v.password, notes: v.notes };
        const files = [...keep];
        const seal = () => C.sealJson(col.key, { ...base, files });
        let id = it?.id;
        if (!it) ({ id } = await api('/api/items', { method: 'POST', body: { collection_id: col.id, data_enc: await seal() } }));
        for (const [n, f] of added.entries()) {
          b.textContent = `Uploading ${n + 1} of ${added.length}…`;
          const fid = newFileId();
          await api(`/api/items/${id}/files/${fid}`, { method: 'PUT', bytes: await C.seal(col.key, new Uint8Array(await f.arrayBuffer())) });
          files.push({ id: fid, name: f.name, type: f.type, size: f.size });
        }
        await api(`/api/items/${id}`, { method: 'PUT', body: { data_enc: await seal() } });
        const kept = new Set(keep.map((f) => f.id));
        for (const f of filesOf(d)) if (!kept.has(f.id)) await api(`/api/items/${id}/files/${f.id}`, { method: 'DELETE' });
        await loadVault();
        vaultView();
      } catch (x) { err.textContent = x.message; b.disabled = false; b.textContent = 'Save'; }
    },
  },
  h('h2', {}, it ? `Edit ${d.title}` : 'Add item'),
  h('p', { className: 'sub' }, 'Encrypted on this device before it is saved'),
  it ? null : h('label', {}, 'Collection', h('select', { name: 'collection' }, writable.map((c) => h('option', { value: c.id, selected: +S.filter === c.id }, c.name)))),
  kindPick,
  h('label', {}, 'Title', h('input', { name: 'title', required: true, value: d.title || '', placeholder: 'SBI net banking, HDFC debit card' })),
  loginFields, cardFields,
  h('label', {}, 'Notes', h('textarea', { name: 'notes', rows: 5 }, d.notes || '')),
  h('div', { className: 'docs' }, h('span', {}, 'Documents and photos'), box,
    h('label', { className: 'pick' }, icon('plus'), 'Add photos or PDFs', picker), h('small', {}, 'Pick several at once. Up to 20 MB each')),
  h('button', { type: 'submit', className: 'primary' }, 'Save'), err);
  shell(it ? 'Vault' : 'Add', backLink(vaultView), f);
  scrollTo(0, 0);
}

// ---------- admin ----------
const ACTIONS = {
  setup: 'Set up the vault', enrolled: 'Finished account setup', login: 'Signed in', login_failed: 'Failed sign-in',
  item_create: 'Added item', item_update: 'Edited item', item_delete: 'Deleted item',
  file_read: 'Opened document', file_write: 'Uploaded document', file_delete: 'Removed document',
  invite: 'Invited person', user_delete: 'Removed person', user_reset: 'Reset person',
  collection_create: 'Created collection', collection_delete: 'Deleted collection', grant: 'Changed access', revoke: 'Removed access',
};
const describe = (a) => { const [k, ...rest] = a.split(':'); return [ACTIONS[k] || k, rest.length ? ` #${rest[0]}` : '']; };

async function adminView() {
  const [{ users, access }, log] = await Promise.all([api('/api/admin/users'), api('/api/admin/audit')]);
  const cols = [...S.cols.values()];
  const fps = new Map();
  for (const u of users) if (u.public_key) fps.set(u.id, await C.fingerprint(u.public_key));
  const acc = (uid, cid) => access.find((a) => a.user_id === uid && a.collection_id === cid);
  const refresh = async () => { await loadVault(); adminView(); };
  const showCode = (title, code, note) => { S.notice = { title, code, note }; refresh(); };

  // Wrap a collection key for someone. The fingerprint check stops a tampered server swapping in its own key.
  const wrapFor = async (u, c, canWrite) => {
    if (!u.public_key || !u.active) return api('/api/admin/access', { method: 'PUT', body: { user_id: u.id, collection_id: c.id, can_write: canWrite } });
    if (!S.verified?.has(u.id)) {
      if (!confirm(`Check with ${u.name} in person or on a call.\nDoes their app show this key?\n\n${fps.get(u.id)}`)) throw new Error('Not checked, so nothing was shared');
      (S.verified ||= new Set()).add(u.id);
    }
    return api('/api/admin/access', { method: 'PUT', body: { user_id: u.id, collection_id: c.id, can_write: canWrite, key_wrapped: await C.wrapKey(u.public_key, c.raw) } });
  };

  const accessCell = (u, c) => {
    const a = acc(u.id, c.id);
    const cur = !a ? 'none' : a.can_write ? 'write' : 'read';
    return h('td', { 'data-label': c.name },
      h('select', {
        'aria-label': `${u.name} access to ${c.name}`,
        onchange: async (e) => {
          try {
            if (e.target.value === 'none') await api('/api/admin/access', { method: 'DELETE', body: { user_id: u.id, collection_id: c.id } });
            else await wrapFor(u, c, e.target.value === 'write');
            refresh();
          } catch (x) { alert(x.message); refresh(); }
        },
      }, ['none', 'read', 'write'].map((o) => h('option', { value: o, selected: o === cur }, { none: 'No access', read: 'View', write: 'View and edit' }[o]))),
      a && !a.wrapped ? h('small', { className: 'state' }, u.active ? 'Waiting for approval' : 'After setup') : null);
  };

  const pendingRows = (u) => access.filter((a) => a.user_id === u.id && !a.wrapped && S.cols.has(a.collection_id));
  const approve = async (u) => {
    try { for (const a of pendingRows(u)) await wrapFor(u, S.cols.get(a.collection_id), !!a.can_write); }
    catch (x) { alert(x.message); }
    refresh();
  };

  const n = S.notice;
  S.notice = null;
  shell('Admin',
    n ? h('section', { className: 'notice' },
      h('h3', {}, n.title),
      h('div', { className: 'code' }, n.code, copyBtn(n.code, 'quiet')),
      h('p', {}, n.note)) : null,
    h('section', {},
      h('h2', {}, 'People and access'),
      h('p', { className: 'sub' }, 'Each person sees only the collections you give them. Admins see everything and manage people.'),
      h('div', { className: 'scroll' }, h('table', { className: 'people' },
        h('tr', { className: 'head' }, h('th', {}, 'Person'), cols.map((c) => h('th', {}, c.name)), h('th', {}, '')),
        users.map((u) => h('tr', {},
          h('td', { className: 'person' }, h('b', {}, u.name), h('small', { className: 'mono' }, u.phone + (u.is_admin ? ' · admin' : '')),
            u.active ? keytag(fps.get(u.id)) : h('small', { className: 'state' }, u.invited ? 'Invite sent' : 'Not set up'),
            u.locked ? h('small', { className: 'state bad' }, 'Locked after failed sign-ins') : null),
          cols.map((c) => (u.id === S.me.id ? h('td', { className: 'muted', 'data-label': c.name }, 'Owner') : accessCell(u, c))),
          h('td', {}, u.id === S.me.id ? null : h('div', { className: 'row-acts' },
            u.active && pendingRows(u).length ? btn('Approve', () => approve(u), 'primary') : null,
            btn('Reset', async () => {
              if (!confirm(`Reset ${u.name}? They lose access until they set up again with a new invite code.`)) return;
              const { invite } = await api(`/api/admin/users/${u.id}/reset`, { method: 'POST' });
              showCode(`New invite code for ${u.name}`, invite, 'Valid for 48 hours. Share it in person or on a call, not in a group chat.');
            }, 'quiet'),
            btn('Remove', async () => {
              if (!confirm(`Remove ${u.name} completely?`)) return;
              await api(`/api/admin/users/${u.id}`, { method: 'DELETE' }); refresh();
            }, 'quiet danger')))))))),
    h('div', { className: 'grid' },
      form('Invite someone', [
        ['name', 'Name'],
        ['phone', 'Mobile number', 'tel', { placeholder: PHONE_HINT }],
      ], 'Create invite', async (v, f) => {
        const r = await api('/api/admin/invite', { method: 'POST', body: { name: v.name, phone: normPhone(v.phone), is_admin: v.is_admin === 'on' } });
        f.reset();
        showCode(`Invite code for ${v.name}`, r.invite, 'Valid for 48 hours. Share it in person or on a call, not in a group chat.');
      }, h('label', { className: 'check' }, h('input', { type: 'checkbox', name: 'is_admin' }), 'Make admin')),
      form('Collections', [['name', 'New collection', 'text', { placeholder: 'Bank, Medical, ID documents' }]], 'Create collection', async (v) => {
        const raw = C.rand(32);
        const key = await C.aesKey(raw);
        await api('/api/admin/collections', { method: 'POST', body: { name_enc: await C.sealJson(key, { name: v.name }), key_wrapped: await C.wrapKey(S.me.public_key, raw) } });
        refresh();
      }, cols.length ? h('ul', { className: 'cols', 'data-top': '1' }, cols.map((c) => h('li', {}, c.name, btn('Delete', async () => {
        if (prompt(`This deletes “${c.name}” and everything in it, for everyone. Type the name to confirm`) !== c.name) return;
        await api(`/api/admin/collections/${c.id}`, { method: 'DELETE' }); refresh();
      }, 'quiet danger')))) : null)),
    h('section', {},
      h('h2', {}, 'Activity'),
      h('p', { className: 'sub' }, 'The last 200 sign-ins, changes and opened documents'),
      h('div', { className: 'scroll short' }, h('table', { className: 'log' }, log.map((l) =>
        h('tr', {}, h('td', {}, new Date(l.ts * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })),
          h('td', {}, l.name || '—'), h('td', {}, ...describe(l.action)), h('td', { className: 'muted mono' }, l.ip)))))),
    h('p', { className: 'foot' }, 'Your key', keytag(fps.get(S.me.id))));
}

// Still inside a 30-minute window? Pick the session back up without asking for the code.
(async () => {
  const ses = await savedSession();
  if (!ses || ses.until <= Date.now()) { if (ses) await keepSession(null); return loginView(); }
  try {
    Object.assign(S, { token: await C.openJson(ses.encKey, ses.tokenEnc), encKey: ses.encKey, until: ses.until });
    await loadVault(); // a 401 here (session ended on the server) locks and reloads
    bump();
    vaultView();
  } catch { await keepSession(null); Object.assign(S, { token: null, encKey: null, until: null }); loginView(); }
})();
