# Dew Vault

One private, end-to-end encrypted vault for your family's documents, bank logins and IDs.
It runs on the Cloudflare free tier: one Worker, D1 for rows and R2 for files. There is one
codebase for the browser, Android, Mac and Windows.

```
app/          the client (all encryption happens here) — also served as an installable web app
worker/       the API: Cloudflare Worker + D1 schema
src-tauri/    native wrapper → .dmg (Mac), .msi/.exe (Windows), .apk (Android)
test/         self-test: crypto, TOTP and the full API flow
```

## Security model (what "can't be hacked" means here)

**The server never holds anything it could leak.** Each device encrypts data before upload.
If someone steals the D1 database, the R2 bucket or your Cloudflare account, they get only
ciphertext.

| Layer | What protects it |
|---|---|
| Master password | Never leaves the device. PBKDF2-SHA256 runs 600,000 rounds, then HKDF splits the result into an encryption key and a login key. |
| Login | Mobile number + the password-derived login key + a **TOTP 2FA code** (Google/Microsoft Authenticator, Authy). A used code can't be replayed. After 5 failures the account locks for 15 min, and each further lock doubles, up to 24 h. |
| Data | Each collection (Bank, Medical, …) has its own random AES-256-GCM key. Every item and file is encrypted with that key. GCM also detects tampering. |
| Role-based access | A collection key is wrapped with the RSA-4096 public key of **each person allowed in that collection**. The server also refuses to send ciphertext to anyone without a grant. Access levels: none, *View*, *View + edit*. Admins manage people. |
| Key substitution | Before an admin shares a key with someone, they compare that person's **key fingerprint** in person or on a call. A tampered server therefore can't insert its own key. |
| Server secrets | TOTP secrets are encrypted at rest with `SERVER_SECRET`. Sessions are stored only as hashes and last 30 min. Unknown numbers get fake salts, so nobody can probe which numbers are members. |
| Client | Strict CSP with no inline script and no third-party code. Data is rendered with `textContent` only. The app auto-locks after 5 min idle and keeps no keys on disk. A copied password clears from the clipboard after 30 s. |
| Audit | The admin screen logs every login, failed login, read of a file, change and grant, with IP. |

**Honest limits.** No system is "unhackable". These are the remaining risks and how to handle them:
- **Forgotten master password = that person's data is lost to them.** That is the price of zero-knowledge. An admin can *Reset* them, and they re-enroll and get access again. If **every admin** forgets, everything is gone. Print a recovery sheet (phone number + master password + TOTP setup key) and keep it in a locker.
- **A hacked phone or laptop** (malware, keylogger) can see what you see. Keep devices updated and use a screen lock.
- **"Remember me" trades some safety for convenience.** It keeps the password-derived keys on that device (as a key the browser will not export), so after a refresh or Lock only the authenticator code is needed. Anyone holding the unlocked device and the authenticator can then open the vault. Untick it on shared computers, and use "Forget this device" on one you stop using.
- **The browser version** loads its code from your Worker. If your Cloudflare account were taken over, an attacker could serve tampered code. The **native apps bundle the code**, so they don't have this risk. Prefer the apps, and protect your Cloudflare account with a hardware key or TOTP.
- **Revoking access** stops the server from sending the data. If that person had already saved a copy, it stays readable to them. For full revocation, create a new collection and move the items into it.
- There is no SMS OTP, because no free SMS provider exists. Authenticator-app 2FA is also stronger than SMS, since SMS can be SIM-swapped.

## Deploy (about 15 minutes, free)

You need Node 20+ and a free Cloudflare account. R2 asks for a card on file, but it stays free under 10 GB.

```bash
npm install
```
```bash
npx wrangler login
```
```bash
cd worker && npx wrangler d1 create dew-vault
```
Paste the printed `database_id` into `worker/wrangler.toml`.
```bash
npx wrangler r2 bucket create dew-vault-files
```
```bash
npx wrangler d1 execute dew-vault --remote --file=schema.sql
```
```bash
openssl rand -hex 32 | npx wrangler secret put SERVER_SECRET
```
```bash
openssl rand -hex 16 | tee /dev/tty | npx wrangler secret put SETUP_TOKEN
```
```bash
npx wrangler deploy
```

Open the printed `https://dew-vault.<you>.workers.dev` and choose **First-time setup**. Enter the
setup token, your name and your number, then set a master password and scan the 2FA key. Once you
are in, open **Admin** to create collections, invite people and set who sees what.

**Adding a parent:** In Admin, use *Invite someone*. Give them the invite code in person or by
phone. They install the app, tap *I have an invite code*, set a password and add 2FA. Their app
shows a fingerprint. Back in Admin, set their access per collection and confirm that the
fingerprint matches.

### Extra hardening in the Cloudflare dashboard (free)
- **Security → WAF → Rate limiting rule:** limit `/api/login` and `/api/enroll*` to 10 requests per minute per IP.
- Put the Worker on your own domain and turn on **Always Use HTTPS**.
- Turn on 2FA for your Cloudflare account. It is the master key to this whole setup.
- Optional: **Zero Trust → Access** (free for up to 50 users) can restrict the web version to your family's emails.

## Apps

**Browser / quick install:** Open the URL in Chrome or Edge and choose *Install app* (Android:
*Add to Home screen*). This works immediately.

**Android APK (simplest):** `android/` is a Trusted Web Activity: it opens the live site full screen in
Chrome, so site updates reach the app without a new APK. `app/.well-known/assetlinks.json` holds the
signing key's SHA-256 fingerprint, which is what hides the address bar. Build with JDK 17 and the
Android SDK (`platforms;android-36`, `build-tools;35.0.0`): `./gradlew assembleRelease` in `android/`,
then `zipalign` and `apksigner sign` with the keystore. Keep the keystore and its password backed up
outside the repo: an installed app only accepts updates signed with the same key.

**Native apps:** First set your Worker URL in `app/config.js` and in the `connect-src`
of `src-tauri/tauri.conf.json`. Then install the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)
(Rust; Android Studio + NDK for Android) and run:

```bash
npm run icons
```
```bash
npm run app:build
```
For Android:
```bash
npm run android:init && npm run android:build
```

Build the Mac app on a Mac and the Windows app on Windows. GitHub Actions can build both for you
with `tauri-apps/tauri-action`.

## Test

```bash
npm test
```
To also test the full API locally (start with a fresh local DB):
```bash
cd worker && cp /dev/null .dev.vars && echo "SERVER_SECRET=$(openssl rand -hex 32)" >> .dev.vars && echo "SETUP_TOKEN=$(openssl rand -hex 16)" >> .dev.vars && cd .. && npm run dev
```
```bash
set -a && . worker/.dev.vars && set +a && API=http://localhost:8787 npm test
```

## Free-tier headroom
For one family, usage stays far below the free limits: Workers 100k requests/day, D1 5 GB, R2 10 GB
with 1M writes per month. Files are limited to 20 MB each.
