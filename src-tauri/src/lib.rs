// The app is just the bundled ../app folder in a native window. Bundling the UI (instead of
// loading it from the server) means a compromised server can't ship tampered crypto code.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Dew Vault");
}
