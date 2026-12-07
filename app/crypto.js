// All vault encryption happens here, on the device. Native WebCrypto only — no crypto libraries.
//
// master password --PBKDF2-SHA256 600k--> master --HKDF--> encKey (never leaves device)
//                                                   \---> authKey (sent to server as login proof)
// each person: RSA-OAEP-4096 keypair; private key stored encrypted with encKey
// each collection: random AES-256-GCM key, wrapped with the public key of every person allowed in it
// each item / file: AES-256-GCM with its collection key
const S = crypto.subtle;
const te = new TextEncoder(), td = new TextDecoder();

export const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
export function b64(buf) {
  const u = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export const KDF_ITER = 600000;
export async function deriveKeys(password, saltB64) {
  const base = await S.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await S.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: KDF_ITER }, base, 256);
  const hk = await S.importKey('raw', master, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const info = (s) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode(s) });
  return {
    encKey: await S.deriveKey(info('family-vault enc'), hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    authKey: b64(await S.deriveBits(info('family-vault auth'), hk, 256)),
  };
}

export const aesKey = (raw) => S.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
export async function seal(key, bytes) {
  const iv = rand(12);
  const ct = new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv }, key, bytes));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return out;
}
export async function open(key, data) {
  data = new Uint8Array(data);
  return new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12) }, key, data.subarray(12)));
}
export const sealJson = async (key, obj) => b64(await seal(key, te.encode(JSON.stringify(obj))));
export const openJson = async (key, s) => JSON.parse(td.decode(await open(key, unb64(s))));

const RSA = { name: 'RSA-OAEP', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
export async function newKeyPair(encKey) {
  const kp = await S.generateKey(RSA, true, ['encrypt', 'decrypt']);
  return {
    publicKey: b64(await S.exportKey('spki', kp.publicKey)),
    privateKeyEnc: b64(await seal(encKey, new Uint8Array(await S.exportKey('pkcs8', kp.privateKey)))),
  };
}
export async function loadPrivateKey(encKey, privateKeyEnc) {
  return S.importKey('pkcs8', await open(encKey, unb64(privateKeyEnc)), RSA, false, ['decrypt']);
}
export async function wrapKey(publicKeyB64, raw) {
  const pk = await S.importKey('spki', unb64(publicKeyB64), RSA, false, ['encrypt']);
  return b64(await S.encrypt({ name: 'RSA-OAEP' }, pk, raw));
}
export async function unwrapKey(privateKey, wrapped) {
  return new Uint8Array(await S.decrypt({ name: 'RSA-OAEP' }, privateKey, unb64(wrapped)));
}
// Short code people compare in person, so a tampered server can't slip in its own public key.
export async function fingerprint(publicKeyB64) {
  const h = new Uint8Array(await S.digest('SHA-256', unb64(publicKeyB64)));
  return [...h.subarray(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{4}/g).join('-');
}
export function generatePassword(len = 20) {
  const cs = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'; // 64 chars: no modulo bias
  return [...rand(len)].map((b) => cs[b & 63]).join('');
}
