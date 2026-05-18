#![no_main]
//! Fuzz the SPEC-HTML-PROFILE v1 canonicalizer. Critical properties:
//!
//! 1. **Never panics.** Canonicalize on arbitrary bytes returns Result.
//! 2. **Fixpoint.** If `canonicalize_v1(x)` succeeds, then
//!    `canonicalize_v1(canonicalize_v1(x))` must succeed and produce
//!    the same bytes. This is the property the block-digest scheme
//!    depends on — two encodings of the same canonical form must
//!    digest identically.
//! 3. **Idempotent validation.** A successfully-canonicalized output
//!    must pass `validate_v1` (the canonical form is, by construction,
//!    profile-conforming).
//!
//! Violating any of these would break content-addressable storage of
//! sandboxed-HTML blocks.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(canon1) = btp::html_sandbox::canonicalize_v1(data) else { return; };

    // Property 3: canonical form passes the validator.
    btp::html_sandbox::validate_v1(&canon1)
        .expect("canonical form must validate");

    // Property 2: fixpoint.
    let canon2 = btp::html_sandbox::canonicalize_v1(&canon1)
        .expect("canonicalizing canonical form must succeed");
    assert_eq!(canon1, canon2,
        "canonicalize_v1 is not a fixpoint — block digest stability broken");
});
