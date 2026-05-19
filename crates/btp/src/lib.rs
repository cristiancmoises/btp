//! # BTP
//!
//! BTP is a post-quantum web protocol designed to supersede HTTP and TLS.
//! It runs on top of the Evelin transport (ML-KEM-1024 + ML-DSA-87 +
//! ChaCha20-Poly1305) and provides:
//!
//! - Content-addressed responses (BLAKE3-256)
//! - Capability-based authorization (macaroon-style, no cookies)
//! - Mandatory key transparency (Merkle log inclusion required)
//! - A binary, signed document format (`.btp`)
//!
//! See `SPEC.md` in the repository root for the normative specification.
//!
//! ## Status
//!
//! Experimental. This crate ships the protocol primitives — frame codec,
//! capabilities, document format, and a transport abstraction so the Evelin
//! implementation can be plugged in. A loopback transport is provided for
//! tests and the `echo` example.
//!
//! ## Layering
//!
//! ```text
//!  +----------------------------------+
//!  |  .btp document format            |
//!  +----------------------------------+
//!  |  BTP application protocol     |
//!  +----------------------------------+
//!  |  Evelin transport (PQ secure)    |
//!  +----------------------------------+
//!  |  UDP / IP                        |
//!  +----------------------------------+
//! ```

#![doc(html_root_url = "https://docs.rs/btp/0.1.0")]

pub mod cap;
pub mod crypto;
pub mod cwm;
pub mod demux;
pub mod dns;
pub mod doc;
pub mod error;
pub mod evelin_transport;
pub mod frame;
pub mod html_sandbox;
pub mod keepalive;
pub mod ktlog;
pub mod pqtransport;
pub mod proto;
pub mod stream;
pub mod transport;
pub mod trust;
pub mod url;
pub mod varint;
pub mod wasm_clock;
pub mod witness;

// Kani formal-verification proofs. Compiled only under `cargo kani`.
#[cfg(kani)]
mod kani_proofs;

pub use error::{Error, Result};

/// Protocol version. Encoded in every packet header.
pub const VERSION: u8 = 1;

/// URL scheme this protocol uses.
pub const SCHEME: &str = "btp";

/// Default UDP port (IANA registration pending; reserved here).
pub const DEFAULT_PORT: u16 = 4434;
