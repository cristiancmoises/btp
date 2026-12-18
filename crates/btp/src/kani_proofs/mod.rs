//! Kani formal-verification proofs for `btp`.
//!
//! These modules are conditionally compiled only when running under
//! Kani (`cargo kani --tests`). They prove security properties of
//! the production code by bounded model checking.
//!
//! See `scripts/verify.sh --with-kani` and `README.md` for details
//! on running Kani proofs and interpreting results.

#![cfg(kani)]

pub mod doc_caps;
pub mod frame;
pub mod pq_nonce;
pub mod pq_padding;
pub mod seq_counter;
pub mod varint;
