//! Kani proofs for sequence counter overflow detection (Session-C M-4).
//!
//! Property: the checked_add pattern in pqtransport::send/recv
//! detects overflow at u64::MAX and returns Error::SeqOverflow
//! rather than wrapping around to 0 (which would reuse nonces).
//!
//! This is the mathematical invariant that prevents catastrophic
//! AEAD nonce reuse after 2^64 - 1 records.

#![cfg(kani)]

/// Local replica of the counter-bump logic in pqtransport.rs:355-365
/// (and the recv counterpart). Returns (new_counter, overflowed).
fn bump_counter(current: u64) -> (u64, bool) {
    match current.checked_add(1) {
        Some(next) => (next, false),
        None => (current, true),
    }
}

/// **PROOF**: counter at u64::MAX overflows; no wrap-around.
#[kani::proof]
fn counter_at_max_overflows() {
    let cur = u64::MAX;
    let (next, ov) = bump_counter(cur);
    assert!(ov, "u64::MAX must overflow");
    assert!(next == u64::MAX, "must not wrap to 0");
}

/// **PROOF**: any counter < u64::MAX increments without overflow.
#[kani::proof]
fn counter_under_max_does_not_overflow() {
    let cur: u64 = kani::any();
    kani::assume(cur < u64::MAX);
    let (next, ov) = bump_counter(cur);
    assert!(!ov, "no overflow before MAX");
    assert!(next == cur + 1, "must increment by exactly 1");
}

/// **PROOF**: bump_counter is monotonic — next > current (unless overflow).
#[kani::proof]
fn counter_monotonic() {
    let cur: u64 = kani::any();
    let (next, ov) = bump_counter(cur);
    if !ov {
        assert!(next > cur, "non-overflow path strictly increases");
    }
}
