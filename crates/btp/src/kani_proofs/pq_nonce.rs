//! Kani proofs for `pqtransport::nonce_from` — the function that
//! constructs the 12-byte ChaCha20-Poly1305 nonce from a direction
//! byte and a 64-bit sequence counter.
//!
//! **Property under verification:** for fixed `direction`, the
//! mapping `counter -> nonce` is injective. Two distinct counter
//! values MUST produce distinct nonces. This is the precondition
//! that makes ChaCha20-Poly1305 safe under our key — nonce reuse
//! within the same key would catastrophically leak plaintext.
//!
//! Why this matters: catastrophic nonce reuse is the most common
//! AEAD failure mode in practice. Self-review (Session C) showed
//! the construction looks right, but Kani can prove injectivity
//! over the entire 2^64 counter space.

#![cfg(kani)]

/// Build the 12-byte ChaCha20-Poly1305 nonce from a direction byte
/// and 64-bit counter. Mirrors `pqtransport::nonce_from` exactly.
/// Local copy here because the original is `pub(crate)`.
fn nonce_from(direction: u8, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3] = direction;
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// **PROOF**: distinct counters → distinct nonces, for any fixed direction.
///
/// Kani explores all pairs `(c1, c2)` with `c1 != c2` (bounded
/// symbolically over u64) and shows the resulting nonces differ.
#[kani::proof]
fn nonce_uniqueness_within_direction() {
    let dir: u8 = kani::any();
    let c1: u64 = kani::any();
    let c2: u64 = kani::any();
    kani::assume(c1 != c2);
    let n1 = nonce_from(dir, c1);
    let n2 = nonce_from(dir, c2);
    assert!(n1 != n2, "nonces must differ when counters differ");
}

/// **PROOF**: distinct directions → distinct nonces, for any
/// counter. This is the cross-direction separation property: even
/// with the same counter, c2s and s2c nonces never collide.
#[kani::proof]
fn nonce_separation_across_directions() {
    let d1: u8 = kani::any();
    let d2: u8 = kani::any();
    kani::assume(d1 != d2);
    let counter: u64 = kani::any();
    let n1 = nonce_from(d1, counter);
    let n2 = nonce_from(d2, counter);
    assert!(n1 != n2, "nonces must differ when directions differ");
}

/// **PROOF**: nonce length is always 12 bytes.
/// Trivial but proves the size invariant for the AEAD.
#[kani::proof]
fn nonce_length_is_twelve() {
    let dir: u8 = kani::any();
    let counter: u64 = kani::any();
    let n = nonce_from(dir, counter);
    assert!(n.len() == 12);
}

/// **PROOF**: the first 3 bytes are always zero (BTP convention).
#[kani::proof]
fn nonce_prefix_is_zero() {
    let dir: u8 = kani::any();
    let counter: u64 = kani::any();
    let n = nonce_from(dir, counter);
    assert!(n[0] == 0);
    assert!(n[1] == 0);
    assert!(n[2] == 0);
}

/// **PROOF**: the direction byte is at position 3.
#[kani::proof]
fn nonce_direction_at_byte_3() {
    let dir: u8 = kani::any();
    let counter: u64 = kani::any();
    let n = nonce_from(dir, counter);
    assert!(n[3] == dir);
}

/// **PROOF**: counter bytes are big-endian in positions 4-11.
#[kani::proof]
fn nonce_counter_be_layout() {
    let dir: u8 = kani::any();
    let counter: u64 = kani::any();
    let n = nonce_from(dir, counter);
    let recovered = u64::from_be_bytes([n[4], n[5], n[6], n[7], n[8], n[9], n[10], n[11]]);
    assert!(recovered == counter, "counter must round-trip");
}
