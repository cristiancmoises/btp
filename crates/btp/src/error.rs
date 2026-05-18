//! Error and result types for the BTP protocol.

use thiserror::Error;

/// Crate-wide result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// Top-level error type for BTP protocol operations.
///
/// Variants are stable in semantics; their numeric `code()` corresponds to
/// `CLOSE` frame reason codes (see `SPEC.md` §6.5).
#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("buffer underflow at offset {0}")]
    Underflow(usize),

    #[error("buffer overflow: needed {needed}, had {had}")]
    Overflow { needed: usize, had: usize },

    #[error("unknown frame type 0x{0:02x}")]
    UnknownFrame(u8),

    #[error("varint too large")]
    VarintOverflow,

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("signature verification failed")]
    BadSignature,

    #[error("transparency log proof missing or invalid")]
    NoTransparencyProof,

    #[error("content digest mismatch (expected {expected}, got {got})")]
    DigestMismatch { expected: String, got: String },

    #[error("capability rejected: {0}")]
    CapabilityRejected(&'static str),

    #[error("document format invalid: {0}")]
    BadDocument(&'static str),

    #[error("cbor: {0}")]
    Cbor(String),

    #[error("transport: {0}")]
    Transport(String),

    #[error("protocol violation: {0}")]
    Protocol(&'static str),

    /// Sequence counter overflow. In a 64-bit counter at realistic frame
    /// rates this is effectively impossible (~585k years at 1M frames/sec),
    /// so encountering it indicates either an adversarial state-machine
    /// manipulation or an internal bug. Distinguished from `Protocol` so
    /// log analysis can flag it for incident response (Session-C M-4).
    #[error("sequence counter overflow on {direction} (state corruption)")]
    SeqOverflow { direction: &'static str },

    // ─── Sprint 7 — Evelin transport errors ──────────────────────
    /// AEAD authentication failure during record decryption.
    /// Indicates either tampering in transit or a key/nonce
    /// derivation bug. Either way, the session is terminated.
    #[error("AEAD authentication failed (tampering or key mismatch)")]
    AeadFailure,

    /// Replay window detected a record that was already decrypted
    /// successfully, or whose sequence number is outside the sliding
    /// window.
    #[error("replay detected: record seq {seq} already seen or out of window")]
    ReplayDetected { seq: u64 },

    /// Handshake-time downgrade attempt: peer offered a suite weaker
    /// than the policy minimum (e.g. classical-only when the local
    /// policy requires post-quantum). Session aborts before any
    /// record is exchanged.
    #[error("downgrade rejected: peer offered '{offered}', minimum is '{minimum}'")]
    DowngradeRejected {
        offered: &'static str,
        minimum: &'static str,
    },

    /// Evelin session-layer error wrapper. Internal subtypes from
    /// Evelin are normalized into this variant with a human-readable
    /// message; production code should match by `code()`, not by
    /// string content.
    #[error("evelin: {0}")]
    Evelin(String),
}

impl Error {
    /// CLOSE frame reason code corresponding to this error.
    /// See SPEC.md §6.5 for the registry.
    pub fn code(&self) -> u16 {
        match self {
            Self::Io(_) | Self::Transport(_) => 0x0001,
            Self::Underflow(_) | Self::Overflow { .. } | Self::VarintOverflow => 0x0002,
            Self::UnknownFrame(_) | Self::Protocol(_) | Self::SeqOverflow { .. } => 0x0003,
            Self::UnsupportedVersion(_) => 0x0004,
            Self::BadSignature => 0x0010,
            Self::NoTransparencyProof => 0x0011,
            Self::DigestMismatch { .. } => 0x0012,
            Self::CapabilityRejected(_) => 0x0020,
            Self::BadDocument(_) | Self::Cbor(_) => 0x0030,
            // Sprint 7 — Evelin transport reason codes
            Self::AeadFailure => 0x0040,
            Self::ReplayDetected { .. } => 0x0041,
            Self::DowngradeRejected { .. } => 0x0042,
            Self::Evelin(_) => 0x0043,
        }
    }
}

impl<E: std::fmt::Debug> From<ciborium::ser::Error<E>> for Error {
    fn from(e: ciborium::ser::Error<E>) -> Self {
        Self::Cbor(format!("{e:?}"))
    }
}

impl<E: std::fmt::Debug> From<ciborium::de::Error<E>> for Error {
    fn from(e: ciborium::de::Error<E>) -> Self {
        Self::Cbor(format!("{e:?}"))
    }
}
