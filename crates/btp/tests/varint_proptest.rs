//! Property-based tests for `btp::varint` using `proptest`.
//!
//! These complement the Kani proofs:
//!
//! - **Kani** proves properties for all 2^64 inputs symbolically,
//!   bounded by unwinding limits.
//! - **proptest** runs concrete random inputs through real
//!   execution. Catches bugs that depend on runtime behavior
//!   (allocator, real CBOR codec) that Kani can't model.
//!
//! Run with:
//! ```sh
//! cargo test -p btp --features dev-ed25519 --lib proptest
//! ```
//!
//! Add `proptest = "1.5"` to dev-dependencies in `crates/btp/Cargo.toml`:
//! ```toml
//! [dev-dependencies]
//! proptest = "1.5"
//! ```

#![cfg(test)]
#![cfg(feature = "dev-ed25519")] // proptest gated on dev features for now

#[cfg(test)]
mod tests {
    use ::btp::varint;
    use proptest::prelude::*;

    proptest! {
        /// **Property**: encode never panics for any u64.
        #[test]
        fn encode_never_panics(v: u64) {
            let mut buf = Vec::new();
            let _ = varint::encode(v, &mut buf);
            // no assertion: surviving without panic IS the property
        }

        /// **Property**: encode-decode round-trips for any valid value.
        #[test]
        fn roundtrip_valid_values(v in 0u64..=varint::MAX) {
            let mut buf = Vec::new();
            let n_enc = varint::encode(v, &mut buf).expect("v <= MAX");
            let (decoded, n_dec) = varint::decode(&buf).expect("our own encoding decodes");
            prop_assert_eq!(decoded, v);
            prop_assert_eq!(n_enc, n_dec);
            prop_assert_eq!(buf.len(), n_enc);
        }

        /// **Property**: arbitrary input bytes never cause decode to panic.
        #[test]
        fn decode_never_panics(buf in proptest::collection::vec(any::<u8>(), 0..=16)) {
            let _ = varint::decode(&buf);
        }

        /// **Property**: values above MAX always return Err.
        #[test]
        fn over_max_always_errors(v in (varint::MAX + 1)..=u64::MAX) {
            let mut buf = Vec::new();
            let r = varint::encode(v, &mut buf);
            prop_assert!(r.is_err());
        }

        /// **Property**: encode is canonical — same length tag picks the
        /// minimal bucket. This catches encoder bugs that pad to a
        /// longer length.
        #[test]
        fn encode_is_canonical_length(v in 0u64..=varint::MAX) {
            let mut buf = Vec::new();
            let n = varint::encode(v, &mut buf).expect("v <= MAX");
            let expected_min = match v {
                0..=63 => 1,
                64..=16_383 => 2,
                16_384..=1_073_741_823 => 4,
                _ => 8,
            };
            prop_assert_eq!(n, expected_min);
        }
    }
}
