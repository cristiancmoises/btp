#![no_main]
//! Fuzz the SPEC-HTML-PROFILE v1 validator. The validator parses
//! arbitrary attacker bytes and must:
//! - never panic
//! - never overrun memory (bounded by §5.4's 64 KB limit)
//! - never infinite-loop (bounded by §5.3's depth-32 limit and the
//!   monotonic position-advancing scanner)
//!
//! All we assert is that the validator returns. libFuzzer's timeout
//! catches infinite loops; oom-detection catches runaway allocations.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = btp::html_sandbox::validate_v1(data);
});
