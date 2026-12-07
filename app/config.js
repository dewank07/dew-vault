// Browser/PWA: talk to the Worker that served this page. Desktop/Android app: set your Worker URL here.
export const API = window.__TAURI_INTERNALS__ ? 'https://dew-vault.dewankrastogi007.workers.dev' : '';
