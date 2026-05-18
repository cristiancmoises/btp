//! Kani formal-verification proofs for `btp`.
//!
//! These modules are conditionally compiled only when running under
//! Kani (`cargo kani --tests`). They prove security properties of
//! the production code by bounded model checking.
//!
//! See `FORMAL-VERIFICATION.md` at the repository root for details
//! on running, interpreting failures, and the scope of what Kani
//! does and does not prove.

#![cfg(kani)]

pub mod doc_caps;
pub mod frame;
pub mod pq_nonce;
pub mod pq_padding;
pub mod seq_counter;
pub mod varint;
