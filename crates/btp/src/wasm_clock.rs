//! `wasm_clock` — timestamp shim for `wasm32-unknown-unknown` targets.
//!
//! `wasm32-unknown-unknown` has no system clock. The standard library's
//! `SystemTime::now()` panics. For the `btplib-js` SDK to produce
//! documents with sensible `created_unix` values, JS-side code sets a
//! timestamp via `set_current(...)` immediately before invoking
//! `Document::build`; the build call reads it via `current()`.
//!
//! This module compiles to a no-op on non-wasm targets so it can live
//! in the core `btp` crate without dragging wasm-specific dependencies
//! into native builds.

#[cfg(target_arch = "wasm32")]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "wasm32")]
static CURRENT: AtomicU64 = AtomicU64::new(0);

/// Set the current Unix timestamp (seconds). The JS binding calls
/// this with `Math.floor(Date.now() / 1000)` before `Document::build`.
#[cfg(target_arch = "wasm32")]
pub fn set_current(seconds: u64) {
    CURRENT.store(seconds, Ordering::Relaxed);
}

/// Read the current Unix timestamp set by JS, or 0 if unset.
#[cfg(target_arch = "wasm32")]
pub fn current() -> u64 {
    CURRENT.load(Ordering::Relaxed)
}

// Non-wasm builds: no-op stubs, so SDK crates that call into this
// module (btplib-js) still compile and test natively.
#[cfg(not(target_arch = "wasm32"))]
pub fn set_current(_seconds: u64) {}

#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn current() -> u64 {
    0
}
