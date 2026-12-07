// node test/selftest.mjs                       -> crypto + TOTP checks
// API=http://localhost:8787 SETUP_TOKEN=... node test/selftest.mjs  -> also full flow against a fresh local DB
import assert from 'node:assert/strict';
globalThis.window = {};
const C = await import('../app/crypto.js');
const { totp, base32 } = await import('../worker/src/totp.js');

// RFC 6238 vector (SHA-1, secret "12345678901234567890", T=59s -> 94287082, last 6 digits)
assert.equal(await totp(new TextEncoder().encode('12345678901234567890'), 1), '287082');
assert.equal(base32(new TextEncoder().encode('foobar')), 'MZXW6YTBOI');

// crypto round trip: two people, one shared collection key
const salt = C.b64(C.rand(16));
const a = await C.deriveKeys('correct horse battery staple', salt);
const a2 = await C.deriveKeys('correct horse battery staple', salt);
const bad = await C.deriveKeys('wrong password', salt);
assert.equal(a.authKey, a2.authKey);
assert.notEqual(a.authKey, bad.authKey);
const kp = await C.newKeyPair(a.encKey);
await assert.rejects(C.loadPrivateKey(bad.encKey, kp.privateKeyEnc)); // wrong password can't open private key
const priv = await C.loadPrivateKey(a2.encKey, kp.privateKeyEnc);
const raw = C.rand(32);
const got = await C.unwrapKey(priv, await C.wrapKey(kp.publicKey, raw));
assert.deepEqual(got, raw);
const k = await C.aesKey(got);
assert.deepEqual(await C.openJson(k, await C.sealJson(k, { pin: '1234' })), { pin: '1234' });
const tampered = C.unb64(await C.sealJson(k, { x: 1 })); tampered[20] ^= 1;
await assert.rejects(C.open(k, tampered)); // GCM detects tampering
assert.match(C.generatePassword(), /^[A-Za-z0-9_-]{20}$/);
assert.match(await C.fingerprint(kp.publicKey), /^[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
console.log('crypto + totp: ok');

// phone numbers: Indian numbers without a country code, other countries with +
const { normPhone } = await import('../app/phone.js');
for (const [input, want] of [
  ['9876543210', '+919876543210'], ['98765 43210', '+919876543210'], ['098765-43210', '+919876543210'],
  ['919876543210', '+919876543210'], ['+91 98765 43210', '+919876543210'], ['+91 098765 43210', '+919876543210'],
  ['0091 98765 43210', '+919876543210'], ['(+91) 98765-43210', '+919876543210'],
  ['+1 415 555 0132', '+14155550132'], ['+44 7700 900123', '+447700900123'], ['001 415 555 0132', '+14155550132'],
]) assert.equal(normPhone(input), want, input);
for (const bad of ['', '12345', '98765 4321', 'abc', '+12']) assert.throws(() => normPhone(bad), bad);
console.log('phone: ok');

if (!process.env.API) process.exit(0);

// ---------------- end-to-end against a running worker ----------------
const API = process.env.API;
const unb32 = (s) => { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, v = 0; const out = []; for (const ch of s) { v = (v << 5) | A.indexOf(ch); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); };
const step = () => Math.floor(Date.now() / 30000);
async function call(path, { token, method = 'GET', body, bytes } = {}) {
  const headers = {};
  if (token) headers.authorization = 'Bearer ' + token;
  if (body) headers['content-type'] = 'application/json';
  const r = await fetch(API + path, { method, headers, body: bytes ?? (body && JSON.stringify(body)) });
  const data = (r.headers.get('content-type') || '').includes('json') ? await r.json() : new Uint8Array(await r.arrayBuffer());
  return { status: r.status, data };
}
async function enroll(phone, invite, password) {
  const kdfSalt = C.b64(C.rand(16));
  const { encKey, authKey } = await C.deriveKeys(password, kdfSalt);
  const kp = await C.newKeyPair(encKey);
  const r = await call('/api/enroll', { method: 'POST', body: { phone, invite, kdfSalt, authKey, ...kp } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const secret = unb32(r.data.totpSecret);
  assert.equal((await call('/api/enroll/confirm', { method: 'POST', body: { phone, invite, code: '000000' } })).status, 401);
  assert.equal((await call('/api/enroll/confirm', { method: 'POST', body: { phone, invite, code: await totp(secret, step()) } })).status, 200);
  return { secret, ...kp };
}
async function login(phone, password, secret, s) {
  const { kdfSalt } = (await call('/api/prelogin', { method: 'POST', body: { phone } })).data;
  const { encKey, authKey } = await C.deriveKeys(password, kdfSalt);
  const r = await call('/api/login', { method: 'POST', body: { phone, authKey, code: await totp(secret, s) } });
  return { ...r, encKey };
}

const ADMIN = '+919800000001', MEMBER = '+919800000002';
assert.equal((await call('/api/setup', { method: 'POST', body: { token: 'nope-nope-nope-nope', phone: ADMIN, name: 'Admin' } })).status, 403);
const setup = await call('/api/setup', { method: 'POST', body: { token: process.env.SETUP_TOKEN, phone: ADMIN, name: 'Admin' } });
assert.equal(setup.status, 200, 'setup needs an empty DB: ' + JSON.stringify(setup.data));
assert.equal((await call('/api/setup', { method: 'POST', body: { token: process.env.SETUP_TOKEN, phone: ADMIN, name: 'X' } })).status, 403);
const admin = await enroll(ADMIN, setup.data.invite, 'admin master password');

// confirm used the current step: same code can't be replayed, next one works
assert.equal((await login(ADMIN, 'admin master password', admin.secret, step())).status, 401);
const al = await login(ADMIN, 'admin master password', admin.secret, step() + 1);
assert.equal(al.status, 200);
const T = al.data.token;
const adminPriv = await C.loadPrivateKey(al.encKey, admin.privateKeyEnc);

// two collections, one item with a file in "Bank"
const mk = async (name) => {
  const raw = C.rand(32), key = await C.aesKey(raw);
  const r = await call('/api/admin/collections', { token: T, method: 'POST', body: { name_enc: await C.sealJson(key, { name }), key_wrapped: await C.wrapKey(admin.publicKey, raw) } });
  return { id: r.data.id, raw, key };
};
const bank = await mk('Bank'), medical = await mk('Medical');
const item = await call('/api/items', { token: T, method: 'POST', body: { collection_id: bank.id, data_enc: await C.sealJson(bank.key, { title: 'SBI', password: 's3cret' }) } });
assert.equal(item.status, 200);
const doc = new TextEncoder().encode('pretend this is a PDF');
assert.equal((await call(`/api/items/${item.data.id}/file`, { token: T, method: 'PUT', bytes: await C.seal(bank.key, doc) })).status, 200);
await call('/api/items', { token: T, method: 'POST', body: { collection_id: medical.id, data_enc: await C.sealJson(medical.key, { title: 'Insurance' }) } });

// invite member, grant Bank (view only) before they enroll -> pending -> admin wraps after
const inv = await call('/api/admin/invite', { token: T, method: 'POST', body: { phone: MEMBER, name: 'Mummy' } });
assert.equal(inv.status, 200);
await call('/api/admin/access', { token: T, method: 'PUT', body: { user_id: inv.data.id, collection_id: bank.id, can_write: false } });
const member = await enroll(MEMBER, inv.data.invite, 'member master password');
const users = (await call('/api/admin/users', { token: T })).data;
const mu = users.users.find((u) => u.id === inv.data.id);
assert.equal(mu.public_key, member.publicKey);
assert.equal(users.access.find((x) => x.user_id === mu.id).wrapped, 0);
const adminVault = (await call('/api/vault', { token: T })).data;
const bankRaw = await C.unwrapKey(adminPriv, adminVault.collections.find((c) => c.collection_id === bank.id).key_wrapped);
await call('/api/admin/access', { token: T, method: 'PUT', body: { user_id: mu.id, collection_id: bank.id, can_write: false, key_wrapped: await C.wrapKey(mu.public_key, bankRaw) } });

// member sees only Bank, can decrypt item + file, cannot write, cannot touch admin
const ml = await login(MEMBER, 'member master password', member.secret, step() + 1);
assert.equal(ml.status, 200);
const M = ml.data.token;
const mv = (await call('/api/vault', { token: M })).data;
assert.deepEqual(mv.collections.map((c) => c.collection_id), [bank.id]);
assert.equal(mv.items.length, 1);
const mpriv = await C.loadPrivateKey(ml.encKey, member.privateKeyEnc);
const mkey = await C.aesKey(await C.unwrapKey(mpriv, mv.collections[0].key_wrapped));
assert.equal((await C.openJson(mkey, mv.items[0].data_enc)).password, 's3cret');
const file = await call(`/api/items/${item.data.id}/file`, { token: M });
assert.deepEqual(await C.open(mkey, file.data), doc);
assert.equal((await call(`/api/items/${item.data.id}`, { token: M, method: 'PUT', body: { data_enc: 'x' } })).status, 404);
assert.equal((await call('/api/items', { token: M, method: 'POST', body: { collection_id: medical.id, data_enc: 'x' } })).status, 404);
assert.equal((await call('/api/admin/users', { token: M })).status, 403);

// revoke -> gone
await call('/api/admin/access', { token: T, method: 'DELETE', body: { user_id: mu.id, collection_id: bank.id } });
assert.equal((await call('/api/vault', { token: M })).data.items.length, 0);
assert.equal((await call(`/api/items/${item.data.id}/file`, { token: M })).status, 404);

// enumeration: unknown phone gets a stable fake salt
const s1 = (await call('/api/prelogin', { method: 'POST', body: { phone: '+919811111111' } })).data.kdfSalt;
assert.equal(s1, (await call('/api/prelogin', { method: 'POST', body: { phone: '+919811111111' } })).data.kdfSalt);

// lockout: 5 wrong passwords, then even the right one is refused
for (let i = 0; i < 5; i++) assert.equal((await login(MEMBER, 'wrong', member.secret, step() + 1)).status, 401);
assert.equal((await login(MEMBER, 'member master password', member.secret, step() + 1)).status, 401);
assert.equal((await call('/api/vault')).status, 401);
console.log('end-to-end API: ok');
