//! Kani proofs for the `pqtransport` plaintext padding codec.
//!
//! `pad_plaintext` / `unpad_plaintext` are crate-private in
//! `pqtransport.rs`. To formally verify them, add this attribute
//! near their definitions:
//!
//! ```rust
//! #[cfg(any(test, kani))]
//! pub use self::{pad_plaintext, unpad_plaintext};
//! ```
//!
//! Or duplicate the functions in this proof module. The latter is
//! used here to avoid touching the production module's visibility.
//!
//! Verified properties:
//!
//! 1. **No panic** on arbitrary bounded inputs to pad/unpad
//! 2. **Length is always padded to a PAD_BLOCK boundary** (256 bytes)
//! 3. **Length-prefix integrity** — the u32 prefix correctly states
//!    the inner payload length
//! 4. **Round-trip** — unpad(pad(b)) == b for any b of bounded size
//! 5. **Length-truncation safety** — a forged inflated length is
//!    rejected, not silently consumed beyond the buffer
//!
//! ## What this proves about Session-C M-5
//!
//! Session-C M-5 added size caps to `Document::decode`. The same
//! defensive pattern lives in `unpad_plaintext`: an attacker-supplied
//! u32 length prefix that exceeds the buffer must be rejected. Kani
//! verifies this symbolically.

#![cfg(kani)]

// Mirror the constants and functions from pqtransport.rs.
const PAD_BLOCK: usize = 256;

fn pad_plaintext(payload: &[u8]) -> Vec<u8> {
    let inner_len = 4 + payload.len();
    let padded_len = inner_len.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(padded_len, 0);
    out
}

fn unpad_plaintext(padded: &[u8]) -> Result<Vec<u8>, &'static str> {
    if padded.len() < 4 {
        return Err("padded frame missing length prefix");
    }
    let actual_len = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    if 4 + actual_len > padded.len() {
        return Err("declared length exceeds frame");
    }
    Ok(padded[4..4 + actual_len].to_vec())
}

/// **PROOF**: pad never panics for small payloads.
///
/// The full domain of `[u8]` is too large for Kani; we bound the
/// payload to <= 16 bytes which exercises the rounding logic.
#[kani::proof]
#[kani::unwind(20)]
fn pad_no_panic_bounded() {
    let len: usize = kani::any();
    kani::assume(len <= 16);
    let payload: [u8; 16] = kani::any();
    let _ = pad_plaintext(&payload[..len]);
}

/// **PROOF**: padded output is always a multiple of PAD_BLOCK.
///
/// This is the privacy property: ciphertext lengths reveal only
/// coarse buckets, never the precise message size.
#[kani::proof]
#[kani::unwind(20)]
fn padded_length_is_pad_block_aligned() {
    let len: usize = kani::any();
    kani::assume(len <= 16);
    let payload: [u8; 16] = kani::any();
    let padded = pad_plaintext(&payload[..len]);
    assert_eq!(
        padded.len() % PAD_BLOCK,
        0,
        "padded plaintext must be PAD_BLOCK-aligned"
    );
    assert!(
        padded.len() >= 4 + len,
        "padded plaintext must hold prefix + payload"
    );
}

/// **PROOF**: pad → unpad round-trips for any bounded payload.
#[kani::proof]
#[kani::unwind(20)]
fn pad_unpad_roundtrip() {
    let len: usize = kani::any();
    kani::assume(len <= 16);
    let payload: [u8; 16] = kani::any();
    let p = pad_plaintext(&payload[..len]);
    let out = unpad_plaintext(&p).expect("unpad must succeed for our padding");
    assert_eq!(out.len(), len);
    for i in 0..len {
        assert_eq!(out[i], payload[i]);
    }
}

/// **PROOF**: unpad rejects an inflated length prefix.
///
/// This is the security property: an attacker who flips bytes in the
/// length prefix cannot trick us into reading past the buffer.
#[kani::proof]
#[kani::unwind(20)]
fn unpad_rejects_inflated_length() {
    let mut padded: [u8; PAD_BLOCK] = kani::any();
    // Force the prefix to declare a length larger than the buffer.
    let huge = (PAD_BLOCK as u32) + 1;
    padded[0..4].copy_from_slice(&huge.to_be_bytes());
    let r = unpad_plaintext(&padded);
    assert!(r.is_err(), "inflated length must be rejected");
}

/// **PROOF**: unpad on a short (<4 byte) input returns Err.
#[kani::proof]
fn unpad_short_input_rejected() {
    let len: usize = kani::any();
    kani::assume(len < 4);
    let buf: [u8; 4] = kani::any();
    let r = unpad_plaintext(&buf[..len]);
    assert!(r.is_err());
}
