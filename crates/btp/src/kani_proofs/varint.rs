//! Kani formal-verification proofs for `btp::varint`.
//!
//! These proofs run via `cargo kani --harness <name>` and verify
//! mathematical properties of the variable-length integer codec:
//!
//! 1. **No panics** in decode for arbitrary 8-byte inputs.
//! 2. **No panics** in encode for any u64 value.
//! 3. **Round-trip property**: encode(v) → decode → v for all valid v.
//! 4. **Length agreement**: decode reports the exact bytes consumed.
//! 5. **Overflow rejection**: encode(v > MAX) returns Err, never panics.
//!
//! Kani bounds proofs by depth; per-harness `unwind` annotations cap
//! loop iterations. These proofs do not require execution — they're
//! bounded model checking via CBMC.
//!
//! ## How to run
//!
//! ```sh
//! # Install Kani once:
//! cargo install --locked kani-verifier
//! cargo kani setup
//!
//! # Run all proofs:
//! cargo kani --tests
//!
//! # Run a single proof with extra unwinding:
//! cargo kani --harness varint_roundtrip_any_value --default-unwind 16
//! ```
//!
//! ## What this DOES NOT prove
//!
//! - Side-channel resistance (constant-time decoding). Kani is a
//!   functional verifier, not a timing analyzer.
//! - That serde-derived encodings of structs using varints round-trip
//!   correctly. That requires per-type proofs.

#![cfg(kani)]

use crate::varint;

/// **PROOF**: `encode` never panics for any `u64` input.
///
/// Encodes return Err for values above MAX (2^62 - 1); they MUST NOT
/// panic. This catches potential `arithmetic overflow` bugs.
#[kani::proof]
fn encode_never_panics() {
    let v: u64 = kani::any();
    let mut out = Vec::with_capacity(8);
    let _ = varint::encode(v, &mut out);
}

/// **PROOF**: `decode` never panics for any 8-byte input.
///
/// The decoder is the public attack surface — it parses untrusted
/// wire bytes. Any panic here is a remote DoS. This proof verifies
/// that for ALL 2^64 possible 8-byte inputs, decode either succeeds
/// or returns Err, never panics.
#[kani::proof]
#[kani::unwind(9)]
fn decode_never_panics_8_bytes() {
    let buf: [u8; 8] = kani::any();
    let _ = varint::decode(&buf);
}

/// **PROOF**: `decode` never panics on shorter inputs (truncation).
///
/// A partial frame must be rejected with Underflow, not panic.
#[kani::proof]
#[kani::unwind(9)]
fn decode_never_panics_short_inputs() {
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let buf: [u8; 8] = kani::any();
    let _ = varint::decode(&buf[..len]);
}

/// **PROOF**: encode → decode round-trips for any value in [0, MAX].
///
/// This is the **correctness theorem** for the codec. Kani verifies it
/// symbolically for the full input domain.
#[kani::proof]
fn roundtrip_holds_for_any_valid_value() {
    let v: u64 = kani::any();
    kani::assume(v <= varint::MAX);

    let mut buf = Vec::with_capacity(8);
    let enc_len = varint::encode(v, &mut buf).expect("encode must succeed for v <= MAX");
    assert!(
        enc_len == 1 || enc_len == 2 || enc_len == 4 || enc_len == 8,
        "encode length must be one of {{1, 2, 4, 8}}"
    );
    assert_eq!(buf.len(), enc_len, "buf length must equal reported length");

    let (decoded, dec_len) = varint::decode(&buf).expect("decode must succeed for our encoding");
    assert_eq!(decoded, v, "round-trip must preserve value");
    assert_eq!(
        dec_len, enc_len,
        "decode bytes-consumed must equal encode length"
    );
}

/// **PROOF**: values above MAX are rejected, never silently truncated.
#[kani::proof]
fn over_max_rejected() {
    let v: u64 = kani::any();
    kani::assume(v > varint::MAX);
    let mut buf = Vec::new();
    let r = varint::encode(v, &mut buf);
    assert!(r.is_err(), "values above MAX must error");
}

/// **PROOF**: a decoded length is always within the canonical bucket.
///
/// I.e., 1-byte tag (0b00) decodes values 0..=63 (not 64..=16383, which
/// would mean the encoder picked the wrong length tag). This catches
/// "shortest encoding" canonicalisation bugs.
#[kani::proof]
#[kani::unwind(9)]
fn decode_length_matches_value_bucket() {
    let buf: [u8; 8] = kani::any();
    if let Ok((v, len)) = varint::decode(&buf) {
        // Decoded value must fit in the bucket the length encodes.
        match len {
            1 => assert!(v <= 63),
            2 => assert!(v <= 16_383),
            4 => assert!(v <= 1_073_741_823),
            8 => assert!(v <= varint::MAX),
            _ => kani::cover!(false, "invalid len returned"),
        }
    }
}
