// Dew Vault API — one Cloudflare Worker, D1 for rows, R2 for encrypted files.
// The server never sees master passwords, vault keys or plaintext. It enforces
// who may fetch which ciphertext (RBAC), logins (password-derived key + TOTP),
// lockouts and an audit log.
import { totp, base32 } from './totp.js';

const te = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', te.encode(s)));
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const safeEq = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
};

const SESSION_TTL = 30 * 60;          // 30 min, the app also auto-locks after 5 min idle
const INVITE_TTL = 48 * 3600;
const MAX_FILE = 20 * 1024 * 1024;     // 20 MB per document
const MAX_ITEM = 64 * 1024;
const MAX_FILES = 30;                   // documents per item
// An item's documents live in R2 under items/<id>/<file id>; items.has_file counts them.
// Items saved before that have one file at items/<id>, reached as file id LEGACY.
const LEGACY = '0000000000000000';
const fileKey = (id, fid) => (fid === LEGACY ? `items/${id}` : `items/${id}/${fid}`);
const fileKeys = async (env, id) => [
  ...(await env.FILES.list({ prefix: `items/${id}/` })).objects.map((o) => o.key),
  ...((await env.FILES.head(`items/${id}`)) ? [`items/${id}`] : []),
];
async function dropFiles(env, id) {
  const keys = await fileKeys(env, id);
  if (keys.length) await env.FILES.delete(keys);
}

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const err = (status, msg) => { throw new HttpError(status, msg); };

// ---- server-secret helpers (TOTP secrets at rest, fake salts) ----
async function secretKey(env, usage) {
  if (!env.SERVER_SECRET || env.SERVER_SECRET.length < 32) err(500, 'Server not configured');
  const raw = await crypto.subtle.digest('SHA-256', te.encode(usage + ':' + env.SERVER_SECRET));
  return usage === 'hmac'
    ? crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    : crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function sealSecret(env, bytes) {
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await secretKey(env, 'totp'), bytes));
  return b64(iv) + '.' + b64(ct);
}
async function openSecret(env, s) {
  const [iv, ct] = s.split('.');
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, await secretKey(env, 'totp'), unb64(ct)));
}
// Unknown phones get a stable fake salt so /prelogin can't be used to list members.
async function fakeSalt(env, phone) {
  const sig = await crypto.subtle.sign('HMAC', await secretKey(env, 'hmac'), te.encode('salt:' + phone));
  return b64(new Uint8Array(sig).subarray(0, 16));
}

const phoneOk = (p) => typeof p === 'string' && /^\+\d{8,15}$/.test(p);
const str = (v, max) => (typeof v === 'string' && v.length > 0 && v.length <= max ? v : err(400, 'Bad request'));

async function audit(env, req, userId, action) {
  await env.DB.prepare('INSERT INTO audit (ts, user_id, action, ip) VALUES (?, ?, ?, ?)')
    .bind(now(), userId, action, req.headers.get('cf-connecting-ip') || '').run();
}

async function recordFailure(env, u) {
  const failed = u.failed + 1;
  // 5 free tries, then 15 min lock doubling each time, capped at 24 h.
  const lock = failed >= 5 ? now() + Math.min(15 * 60 * 2 ** (failed - 5), 86400) : 0;
  await env.DB.prepare('UPDATE users SET failed = ?, locked_until = ? WHERE id = ?').bind(failed, lock, u.id).run();
}

async function checkTotp(env, u, code) {
  if (!/^\d{6}$/.test(code || '') || !u.totp_enc) return 0;
  const secret = await openSecret(env, u.totp_enc);
  const cur = Math.floor(Date.now() / 30000);
  for (const s of [cur - 1, cur, cur + 1]) {
    if (s > u.totp_last && safeEq(await totp(secret, s), code)) return s;
  }
  return 0;
}

async function newInvite(env, userId) {
  const code = base32(rand(10)).slice(0, 16); // 80 bits
  await env.DB.prepare('UPDATE users SET invite_hash = ?, invite_expires = ? WHERE id = ?')
    .bind(await sha256(code), now() + INVITE_TTL, userId).run();
  return code;
}

async function userByInvite(env, phone, invite) {
  const u = await env.DB.prepare('SELECT * FROM users WHERE phone = ?').bind(phone).first();
  if (!u || !u.invite_hash || u.invite_expires < now() || u.locked_until > now()) err(401, 'Invalid or expired invite');
  if (!safeEq(await sha256(String(invite || '').toUpperCase()), u.invite_hash)) {
    await recordFailure(env, u);
    err(401, 'Invalid or expired invite');
  }
  return u;
}

async function sessionUser(req, env) {
  const t = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  if (!t) return null;
  return env.DB.prepare(
    'SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires > ? AND u.active = 1'
  ).bind(await sha256(t), now()).first();
}

async function access(env, userId, collectionId) {
  return env.DB.prepare('SELECT * FROM access WHERE user_id = ? AND collection_id = ? AND key_wrapped IS NOT NULL')
    .bind(userId, collectionId).first();
}
async function itemAccess(env, userId, itemId, write) {
  const it = await env.DB.prepare('SELECT * FROM items WHERE id = ?').bind(itemId).first();
  const a = it && (await access(env, userId, it.collection_id));
  if (!a || (write && !a.can_write)) err(404, 'Not found');
  return it;
}

// ---------------------------------------------------------------- routes
async function route(req, env, path, method) {
  const body = method === 'POST' || method === 'PUT' || method === 'DELETE'
    ? (req.headers.get('content-type') || '').includes('json') ? (await req.json().catch(() => err(400, 'Bad JSON'))) || {} : {}
    : {};
  const json = (d) => Response.json(d);
  const DB = env.DB;
  let m;

  // ---- public ----
  if (method === 'POST' && path === '/api/setup') {
    // One-time: creates the first admin. Needs the SETUP_TOKEN secret and an empty database.
    if (!env.SETUP_TOKEN || env.SETUP_TOKEN.length < 16 || !safeEq(body.token, env.SETUP_TOKEN)) err(403, 'Forbidden');
    if (await DB.prepare('SELECT 1 FROM users LIMIT 1').first()) err(403, 'Already set up');
    if (!phoneOk(body.phone)) err(400, 'Bad phone');
    const r = await DB.prepare('INSERT INTO users (phone, name, is_admin) VALUES (?, ?, 1)').bind(body.phone, str(body.name, 60)).run();
    await audit(env, req, r.meta.last_row_id, 'setup');
    return json({ invite: await newInvite(env, r.meta.last_row_id) });
  }

  if (method === 'POST' && path === '/api/prelogin') {
    if (!phoneOk(body.phone)) err(400, 'Bad phone');
    const u = await DB.prepare('SELECT kdf_salt FROM users WHERE phone = ? AND active = 1').bind(body.phone).first();
    return json({ kdfSalt: u ? u.kdf_salt : await fakeSalt(env, body.phone) });
  }

  if (method === 'POST' && path === '/api/enroll') {
    if (!phoneOk(body.phone)) err(400, 'Bad phone');
    const u = await userByInvite(env, body.phone, body.invite);
    const totpSecret = rand(20);
    const authSalt = b64(rand(16));
    await DB.prepare(`UPDATE users SET kdf_salt = ?, auth_salt = ?, auth_hash = ?, public_key = ?, private_key_enc = ?,
                      totp_enc = ?, totp_last = 0, active = 0 WHERE id = ?`)
      .bind(str(body.kdfSalt, 64), authSalt, await sha256(authSalt + str(body.authKey, 64)),
        str(body.publicKey, 1024), str(body.privateKeyEnc, 4096), await sealSecret(env, totpSecret), u.id).run();
    const secret = base32(totpSecret);
    return json({ totpSecret: secret, otpauth: `otpauth://totp/DewVault:${encodeURIComponent(u.name)}?secret=${secret}&issuer=DewVault` });
  }

  if (method === 'POST' && path === '/api/enroll/confirm') {
    if (!phoneOk(body.phone)) err(400, 'Bad phone');
    const u = await userByInvite(env, body.phone, body.invite);
    const step = await checkTotp(env, u, body.code);
    if (!step) { await recordFailure(env, u); err(401, 'Wrong code'); }
    await DB.prepare('UPDATE users SET active = 1, totp_last = ?, invite_hash = NULL, invite_expires = NULL, failed = 0 WHERE id = ?')
      .bind(step, u.id).run();
    await audit(env, req, u.id, 'enrolled');
    return json({ ok: true });
  }

  if (method === 'POST' && path === '/api/login') {
    const fail = () => err(401, 'Wrong details, or account locked. Try again later.');
    if (!phoneOk(body.phone)) fail();
    const u = await DB.prepare('SELECT * FROM users WHERE phone = ? AND active = 1').bind(body.phone).first();
    if (!u || u.locked_until > now()) fail();
    const pwOk = safeEq(await sha256(u.auth_salt + String(body.authKey)), u.auth_hash);
    const step = await checkTotp(env, u, body.code); // always run both checks: no hint which one failed
    if (!pwOk || !step) { await recordFailure(env, u); await audit(env, req, u.id, 'login_failed'); fail(); }
    const token = b64(rand(32));
    await DB.batch([
      DB.prepare('UPDATE users SET failed = 0, locked_until = 0, totp_last = ? WHERE id = ?').bind(step, u.id),
      DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(now()),
      DB.prepare('INSERT INTO sessions (token_hash, user_id, expires) VALUES (?, ?, ?)').bind(await sha256(token), u.id, now() + SESSION_TTL),
    ]);
    await audit(env, req, u.id, 'login');
    return json({ token });
  }

  // ---- card scan drop-off: the Android scan screen leaves the card here, sealed with a one-time key
  // that only the page holding the form knows; the server sees ciphertext only. Write-once, short-lived.
  if ((m = path.match(/^\/api\/scan\/([a-f0-9]{32})$/)) && method === 'PUT') {
    const data = await req.text();
    if (!/^[A-Za-z0-9+/=]{24,700}$/.test(data)) err(400, 'Bad request');
    const key = `scans/${m[1]}`;
    if (await env.FILES.head(key)) err(409, 'Already sent');
    await env.FILES.put(key, data);
    // ponytail: sweeps stale drop-offs on each write; fine at family scale
    const old = await env.FILES.list({ prefix: 'scans/' });
    await Promise.all(old.objects.filter((o) => Date.now() - o.uploaded.getTime() > 600e3).map((o) => env.FILES.delete(o.key)));
    return json({ ok: true });
  }

  // ---- signed in ----
  const me = await sessionUser(req, env);
  if (!me) err(401, 'Signed out');

  if ((m = path.match(/^\/api\/scan\/([a-f0-9]{32})$/)) && method === 'GET') {
    const obj = await env.FILES.get(`scans/${m[1]}`);
    if (!obj) err(404, 'Not yet');
    await env.FILES.delete(`scans/${m[1]}`);
    return json({ data: await obj.text() });
  }

  if (method === 'POST' && path === '/api/logout') {
    await DB.prepare('DELETE FROM sessions WHERE token_hash = ?')
      .bind(await sha256((req.headers.get('authorization') || '').replace(/^Bearer /, ''))).run();
    return json({ ok: true });
  }

  if (method === 'GET' && path === '/api/vault') {
    const cols = await DB.prepare(`SELECT a.collection_id, a.key_wrapped, a.can_write, c.name_enc FROM access a
      JOIN collections c ON c.id = a.collection_id WHERE a.user_id = ? AND a.key_wrapped IS NOT NULL`).bind(me.id).all();
    const items = await DB.prepare(`SELECT i.id, i.collection_id, i.data_enc, i.has_file, i.updated FROM items i
      JOIN access a ON a.collection_id = i.collection_id AND a.user_id = ? AND a.key_wrapped IS NOT NULL`).bind(me.id).all();
    return json({
      me: { id: me.id, name: me.name, phone: me.phone, is_admin: me.is_admin, public_key: me.public_key, private_key_enc: me.private_key_enc },
      collections: cols.results, items: items.results,
    });
  }

  if (method === 'POST' && path === '/api/items') {
    const a = await access(env, me.id, body.collection_id);
    if (!a || !a.can_write) err(404, 'Not found');
    const r = await DB.prepare('INSERT INTO items (collection_id, data_enc, updated) VALUES (?, ?, ?)')
      .bind(a.collection_id, str(body.data_enc, MAX_ITEM), now()).run();
    await audit(env, req, me.id, `item_create:${r.meta.last_row_id}`);
    return json({ id: r.meta.last_row_id });
  }

  if ((m = path.match(/^\/api\/items\/(\d+)$/))) {
    const it = await itemAccess(env, me.id, +m[1], true);
    if (method === 'PUT') {
      await DB.prepare('UPDATE items SET data_enc = ?, updated = ? WHERE id = ?').bind(str(body.data_enc, MAX_ITEM), now(), it.id).run();
      await audit(env, req, me.id, `item_update:${it.id}`);
      return json({ ok: true });
    }
    if (method === 'DELETE') {
      await dropFiles(env, it.id);
      await DB.prepare('DELETE FROM items WHERE id = ?').bind(it.id).run();
      await audit(env, req, me.id, `item_delete:${it.id}`);
      return json({ ok: true });
    }
  }

  if ((m = path.match(/^\/api\/items\/(\d+)\/files\/([a-f0-9]{16,32})$/))) {
    const it = await itemAccess(env, me.id, +m[1], method !== 'GET');
    const key = fileKey(it.id, m[2]);
    if (method === 'GET') {
      const obj = await env.FILES.get(key);
      if (!obj) err(404, 'Not found');
      await audit(env, req, me.id, `file_read:${it.id}`);
      return new Response(obj.body, { headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' } });
    }
    if (method === 'PUT' || method === 'DELETE') {
      if (method === 'PUT') {
        if (m[2] === LEGACY) err(400, 'Bad file id');
        const buf = await req.arrayBuffer();
        if (buf.byteLength === 0 || buf.byteLength > MAX_FILE + 64) err(413, 'File too large (max 20 MB)');
        const keys = await fileKeys(env, it.id);
        if (!keys.includes(key) && keys.length >= MAX_FILES) err(413, `Up to ${MAX_FILES} documents per item`);
        await env.FILES.put(key, buf);
      } else await env.FILES.delete(key);
      await DB.prepare('UPDATE items SET has_file = ? WHERE id = ?').bind((await fileKeys(env, it.id)).length, it.id).run();
      await audit(env, req, me.id, `file_${method === 'PUT' ? 'write' : 'delete'}:${it.id}`);
      return json({ ok: true });
    }
  }

  // ---- admin ----
  if (!path.startsWith('/api/admin/')) err(404, 'Not found');
  if (!me.is_admin) err(403, 'Forbidden');

  if (method === 'GET' && path === '/api/admin/users') {
    const users = await DB.prepare(`SELECT id, phone, name, is_admin, active, public_key, locked_until > ? AS locked,
      invite_hash IS NOT NULL AS invited FROM users ORDER BY id`).bind(now()).all();
    const acc = await DB.prepare('SELECT user_id, collection_id, can_write, key_wrapped IS NOT NULL AS wrapped FROM access').all();
    return json({ users: users.results, access: acc.results });
  }

  if (method === 'POST' && path === '/api/admin/invite') {
    if (!phoneOk(body.phone)) err(400, 'Use international format, e.g. +919876543210');
    if (await DB.prepare('SELECT 1 FROM users WHERE phone = ?').bind(body.phone).first()) err(409, 'That number already exists');
    const r = await DB.prepare('INSERT INTO users (phone, name, is_admin) VALUES (?, ?, ?)')
      .bind(body.phone, str(body.name, 60), body.is_admin ? 1 : 0).run();
    const id = r.meta.last_row_id;
    if (body.is_admin) {
      await DB.prepare('INSERT INTO access (user_id, collection_id, can_write) SELECT ?, id, 1 FROM collections').bind(id).run();
    }
    await audit(env, req, me.id, `invite:${id}`);
    return json({ id, invite: await newInvite(env, id) });
  }

  if ((m = path.match(/^\/api\/admin\/users\/(\d+)(\/reset)?$/))) {
    const id = +m[1];
    if (id === me.id) err(400, 'You cannot do that to yourself');
    if (method === 'DELETE' && !m[2]) {
      await DB.prepare('DELETE FROM users WHERE id = ?').bind(id).run();
      await audit(env, req, me.id, `user_delete:${id}`);
      return json({ ok: true });
    }
    if (method === 'POST' && m[2]) {
      // Forgotten password: wipe their keys; they re-enroll and an admin re-grants.
      await DB.batch([
        DB.prepare(`UPDATE users SET active = 0, kdf_salt = NULL, auth_hash = NULL, totp_enc = NULL, public_key = NULL,
                    private_key_enc = NULL, failed = 0, locked_until = 0 WHERE id = ?`).bind(id),
        DB.prepare('UPDATE access SET key_wrapped = NULL WHERE user_id = ?').bind(id),
        DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id),
      ]);
      await audit(env, req, me.id, `user_reset:${id}`);
      return json({ invite: await newInvite(env, id) });
    }
  }

  if (method === 'POST' && path === '/api/admin/collections') {
    const r = await DB.prepare('INSERT INTO collections (name_enc) VALUES (?)').bind(str(body.name_enc, 1024)).run();
    const cid = r.meta.last_row_id;
    await DB.batch([
      DB.prepare('INSERT INTO access (user_id, collection_id, key_wrapped, can_write) VALUES (?, ?, ?, 1)').bind(me.id, cid, str(body.key_wrapped, 2048)),
      // other admins see it as pending until an admin device wraps the key for them
      DB.prepare('INSERT INTO access (user_id, collection_id, can_write) SELECT id, ?, 1 FROM users WHERE is_admin = 1 AND id != ?').bind(cid, me.id),
    ]);
    await audit(env, req, me.id, `collection_create:${cid}`);
    return json({ id: cid });
  }

  if ((m = path.match(/^\/api\/admin\/collections\/(\d+)$/)) && method === 'DELETE') {
    const cid = +m[1];
    const files = await DB.prepare('SELECT id FROM items WHERE collection_id = ? AND has_file > 0').bind(cid).all();
    for (const f of files.results) await dropFiles(env, f.id);
    await DB.prepare('DELETE FROM collections WHERE id = ?').bind(cid).run();
    await audit(env, req, me.id, `collection_delete:${cid}`);
    return json({ ok: true });
  }

  if (path === '/api/admin/access') {
    const { user_id, collection_id } = body || {};
    if (!Number.isInteger(user_id) || !Number.isInteger(collection_id)) err(400, 'Bad request');
    if (method === 'PUT') {
      const wrapped = body.key_wrapped == null ? null : str(body.key_wrapped, 2048);
      await DB.prepare(`INSERT INTO access (user_id, collection_id, key_wrapped, can_write) VALUES (?, ?, ?, ?)
        ON CONFLICT (user_id, collection_id) DO UPDATE SET can_write = excluded.can_write,
        key_wrapped = COALESCE(excluded.key_wrapped, access.key_wrapped)`)
        .bind(user_id, collection_id, wrapped, body.can_write ? 1 : 0).run();
      await audit(env, req, me.id, `grant:${user_id}:${collection_id}:${body.can_write ? 'rw' : 'r'}`);
      return json({ ok: true });
    }
    if (method === 'DELETE') {
      await DB.prepare('DELETE FROM access WHERE user_id = ? AND collection_id = ?').bind(user_id, collection_id).run();
      await audit(env, req, me.id, `revoke:${user_id}:${collection_id}`);
      return json({ ok: true });
    }
  }

  if (method === 'GET' && path === '/api/admin/audit') {
    const r = await DB.prepare(`SELECT a.ts, a.action, a.ip, u.name FROM audit a LEFT JOIN users u ON u.id = a.user_id
      ORDER BY a.id DESC LIMIT 200`).all();
    return json(r.results);
  }

  err(404, 'Not found');
}

const SECURITY_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'strict-transport-security': 'max-age=63072000; includeSubDomains',
};

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = req.headers.get('origin');
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
    const cors = origin && allowed.includes(origin)
      ? { 'access-control-allow-origin': origin, 'access-control-allow-headers': 'authorization, content-type',
          'access-control-allow-methods': 'GET, POST, PUT, DELETE', 'access-control-max-age': '600', vary: 'origin' }
      : {};
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    let res;
    try {
      res = await route(req, env, url.pathname, req.method);
    } catch (e) {
      if (!(e instanceof HttpError)) console.error(e);
      res = Response.json({ error: e instanceof HttpError ? e.message : 'Server error' }, { status: e.status || 500 });
    }
    const h = new Headers(res.headers);
    for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...cors })) h.set(k, v);
    return new Response(res.body, { status: res.status, headers: h });
  },
};
