//! Tauri commands exposed to the frontend.
//!
//! These are the *only* operations the HTML/JS side of the app can
//! perform that touch the host. Each command is `#[tauri::command]`,
//! which produces a stub on the JS side and validates argument types
//! at the boundary.
//!
//! Anything not listed here is unreachable from the webview.

use crate::btp_bridge::{fetch_and_verify, load_local, FetchedDoc};
use crate::history::{self, HistoryEntry};
use crate::render;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// Rendered document returned to the frontend.
#[derive(Serialize)]
pub struct RenderedDoc {
    pub html: String,
    pub title: String,
    pub fingerprint_hex: String,
    pub origin: String,
    pub block_count: usize,
}

impl RenderedDoc {
    fn from_fetched(fd: FetchedDoc) -> Self {
        let html = render::document_to_html(&fd.doc);
        let origin = if fd.origin_port == 0 {
            fd.origin_host.clone()
        } else {
            format!("{}:{}", fd.origin_host, fd.origin_port)
        };
        RenderedDoc {
            html,
            title: fd.doc.manifest.title.clone(),
            fingerprint_hex: fd.fingerprint_hex,
            origin,
            block_count: fd.doc.manifest.blocks.len(),
        }
    }
}

#[tauri::command]
pub fn fetch_btp(url: String, fingerprint: Option<String>) -> Result<RenderedDoc, String> {
    let expected = fingerprint.as_deref().filter(|s| !s.trim().is_empty());
    let fd = fetch_and_verify(&url, expected)?;
    Ok(RenderedDoc::from_fetched(fd))
}

#[tauri::command]
pub fn render_local(path: String) -> Result<RenderedDoc, String> {
    let fd = load_local(std::path::Path::new(&path))?;
    Ok(RenderedDoc::from_fetched(fd))
}

#[tauri::command]
pub fn history_list() -> Vec<HistoryEntry> {
    history::load().entries
}

#[tauri::command]
pub fn history_add(entry: HistoryEntry) {
    let mut h = history::load();
    history::add(&mut h, entry);
    history::save(&h);
}

#[tauri::command]
pub fn history_clear() {
    let mut h = history::load();
    history::clear(&mut h);
    history::save(&h);
}

#[derive(Serialize)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub project_url: String,
    pub repo_url: String,
    pub contact_email: String,
}

#[tauri::command]
pub fn app_info() -> AppInfo {
    AppInfo {
        name: String::from("BTPView"),
        version: String::from(env!("CARGO_PKG_VERSION")),
        project_url: String::from("https://btp.securityops.co"),
        repo_url: String::from("https://git.securityops.com.br/cristiancmoises/btp"),
        contact_email: String::from("sac@securityops.co"),
    }
}

/// Helper for the frontend: produce a unix-seconds timestamp.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
