// Prevents additional console window on Windows in release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! BTPView GUI — entry point.
//!
//! Starts the Tauri runtime, registers the small set of commands that
//! the frontend (HTML/JS in `ui/`) is allowed to invoke, and hands off
//! control to the webview. The frontend has zero direct filesystem or
//! network access; everything routes through these commands.
//!
//! Command surface (kept deliberately small for auditability):
//!
//!   fetch_btp(url, fingerprint?)  -> RenderedDoc
//!   render_local(path)            -> RenderedDoc
//!   history_list()                -> Vec<HistoryEntry>
//!   history_add(entry)            -> ()
//!   app_info()                    -> AppInfo
//!
//! Adding a new command requires editing both this file and the
//! frontend's `app.js`. There is intentionally no `eval`-style escape
//! hatch.

mod btp_bridge;
mod commands;
mod history;
mod render;

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::fetch_btp,
            commands::render_local,
            commands::history_list,
            commands::history_add,
            commands::history_clear,
            commands::app_info,
        ])
        .run(tauri::generate_context!())
        .expect("error while running BTPView");
}
