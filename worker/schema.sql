-- The server only ever stores ciphertext for vault data. See README "Security model".
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  phone TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 0,
  kdf_salt TEXT,              -- client PBKDF2 salt (not secret)
  auth_salt TEXT,
  auth_hash TEXT,             -- sha256(auth_salt + authKey); authKey is itself PBKDF2(600k)+HKDF derived
  totp_enc TEXT,              -- TOTP secret, AES-GCM encrypted with SERVER_SECRET
  totp_last INTEGER NOT NULL DEFAULT 0,  -- last accepted step: blocks code replay
  public_key TEXT,            -- RSA-OAEP-4096 SPKI
  private_key_enc TEXT,       -- private key encrypted with the user's master-password key
  invite_hash TEXT,
  invite_expires INTEGER,
  failed INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS collections (
  id INTEGER PRIMARY KEY,
  name_enc TEXT NOT NULL      -- encrypted with the collection key
);

-- Role-based access: a row = this person may use this collection.
-- key_wrapped NULL = granted, waiting for an admin device to wrap the key for them.
CREATE TABLE IF NOT EXISTS access (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
  key_wrapped TEXT,
  can_write INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, collection_id)
);

CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY,
  collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
  data_enc TEXT NOT NULL,
  has_file INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  user_id INTEGER,
  action TEXT NOT NULL,
  ip TEXT
);
