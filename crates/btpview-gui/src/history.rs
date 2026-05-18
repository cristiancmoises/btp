//! Local history of visited BTP origins.
//!
//! Stored as JSON in the OS-standard config directory. Each entry
//! pins one origin's fingerprint, so if a future visit returns a
//! different fingerprint for the same name, the GUI can show a
//! warning ("the key changed since last visit").
//!
//! This is a deliberately simple store. It is not encrypted on disk
//! beyond the OS-level file permissions; v0.1 of the GUI does not aim
//! to defend against an attacker with read access to the user's home
//! directory. A future revision can switch to an OS-keyring-backed
//! store if there is demand.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub fingerprint_hex: String,
    pub visited_unix: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct History {
    pub entries: Vec<HistoryEntry>,
}

fn history_path() -> Option<PathBuf> {
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library").join("Application Support"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("btpview").join("history.json"))
}

/// Load the history file. Missing file = empty history (not an error).
pub fn load() -> History {
    let Some(path) = history_path() else {
        return History::default();
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return History::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// Save the history. Best-effort: if the disk write fails, the error
/// is logged but the caller is not told. History loss on disk error
/// is acceptable; refusing a fetch because history can't be written
/// is not.
pub fn save(history: &History) {
    let Some(path) = history_path() else {
        eprintln!("btpview: no config dir; history not persisted");
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json = match serde_json::to_vec_pretty(history) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("btpview: history serialize: {e}");
            return;
        }
    };
    if let Err(e) = std::fs::write(&path, json) {
        eprintln!("btpview: history write {}: {e}", path.display());
    }
}

/// Add or refresh an entry. Capped at 200 entries (LRU); fingerprint
/// changes are kept as separate entries so the user can see the
/// rotation.
pub fn add(history: &mut History, entry: HistoryEntry) {
    // De-dup on (url, fingerprint) — same origin + same key = update.
    if let Some(existing) = history
        .entries
        .iter_mut()
        .find(|e| e.url == entry.url && e.fingerprint_hex == entry.fingerprint_hex)
    {
        existing.visited_unix = entry.visited_unix;
        existing.title = entry.title;
    } else {
        history.entries.push(entry);
    }
    // Most-recent-first.
    history
        .entries
        .sort_by(|a, b| b.visited_unix.cmp(&a.visited_unix));
    history.entries.truncate(200);
}

pub fn clear(history: &mut History) {
    history.entries.clear();
}
