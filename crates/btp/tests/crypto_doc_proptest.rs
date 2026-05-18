//! Property-based tests for `crypto` and `doc` modules.
//!
//! Uses proptest to generate randomized inputs and assert
//! security/correctness properties hold for all of them.
//!
//! Run with:
//!     cargo test --features dev-ed25519 --test crypto_doc_proptest
//!
//! Properties verified:
//!   1. Round-trip: sign → verify always succeeds for matching key
//!   2. Tamper: any single-byte mutation of a body invalidates sig
//!   3. Cross-key: sig under K1 doesn't verify under K2
//!   4. Encode → decode is lossless (idempotent for valid input)
//!   5. Decode rejects oversized titles/langs/blocks (Session-C M-5)

#![cfg(feature = "dev-ed25519")]

use btp::crypto::{ClassicalEd25519, Signer, UniversalVerifier, Verifier};
use btp::doc::{BlockType, Document, MAX_BLOCKS, MAX_LANG_BYTES, MAX_TITLE_BYTES};
use proptest::prelude::*;

// Use a small, deterministic test signer reused across cases —
// generating a fresh ML-DSA key per prop case is too slow.
// ClassicalEd25519 is fast (~1ms per sign).

proptest! {
    /// **Property:** signed documents always verify.
    /// For any title, lang, and block content within caps, the
    /// build → verify pipeline succeeds.
    #[test]
    fn sign_verify_round_trip(
        title in "[ -~]{1,200}",  // ASCII printable, bounded
        lang in "[a-z]{2,5}",
        body in proptest::collection::vec(any::<u8>(), 0..1024),
    ) {
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            title.clone(),
            lang.clone(),
            &signer,
            vec![(BlockType::TextPlain, body)],
        ).expect("build");
        doc.verify().expect("freshly-built doc must verify");
        prop_assert_eq!(doc.manifest.title, title);
        prop_assert_eq!(doc.manifest.lang, lang);
    }

    /// **Property:** tampering with the body invalidates the sig.
    /// For ANY single byte flip in body, verify must fail.
    #[test]
    fn body_tamper_rejected(
        body in proptest::collection::vec(any::<u8>(), 1..256),
        flip_idx in 0usize..256,
    ) {
        let signer = ClassicalEd25519::generate();
        let mut doc = Document::build(
            "tamper",
            "en",
            &signer,
            vec![(BlockType::TextPlain, body.clone())],
        ).expect("build");
        let flip = flip_idx % doc.bodies[0].len();
        doc.bodies[0][flip] ^= 0x80;
        prop_assert!(doc.verify().is_err(), "tampered body must fail verify");
    }

    /// **Property:** signature under key K1 doesn't verify under K2.
    /// Critical for impersonation resistance.
    #[test]
    fn cross_key_rejected(
        body in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let k1 = ClassicalEd25519::generate();
        let k2 = ClassicalEd25519::generate();
        let mut doc = Document::build(
            "x", "en", &k1,
            vec![(BlockType::TextPlain, body)],
        ).expect("build");
        // Swap to k2's pk while keeping k1's signature.
        doc.manifest.author = k2.public_key();
        prop_assert!(doc.verify().is_err(), "wrong-pk verify must fail");
    }

    /// **Property:** encode → decode is lossless for valid docs.
    /// The round-trip preserves title, lang, blocks, and signature.
    #[test]
    fn encode_decode_lossless(
        title in "[ -~]{1,200}",
        lang in "[a-z]{2,5}",
        body in proptest::collection::vec(any::<u8>(), 0..1024),
    ) {
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            title.clone(), lang.clone(), &signer,
            vec![(BlockType::TextPlain, body.clone())],
        ).expect("build");
        let bytes = doc.encode().expect("encode");
        let doc2 = Document::decode(&bytes).expect("decode");
        prop_assert_eq!(&doc.manifest.title, &doc2.manifest.title);
        prop_assert_eq!(&doc.manifest.lang, &doc2.manifest.lang);
        prop_assert_eq!(doc.bodies.len(), doc2.bodies.len());
        doc2.verify().expect("decoded doc must verify");
    }

    /// **Property (Session-C M-5):** decode rejects any title beyond cap.
    #[test]
    fn decode_rejects_oversize_title(
        len in (MAX_TITLE_BYTES + 1)..(MAX_TITLE_BYTES + 100),
    ) {
        let title = "x".repeat(len);
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            title, "en", &signer,
            vec![(BlockType::TextPlain, b"body".to_vec())],
        ).expect("build");
        let bytes = doc.encode().expect("encode");
        prop_assert!(
            Document::decode(&bytes).is_err(),
            "decode must reject title > MAX_TITLE_BYTES"
        );
    }

    /// **Property (Session-C M-5):** decode rejects any lang beyond cap.
    #[test]
    fn decode_rejects_oversize_lang(
        len in (MAX_LANG_BYTES + 1)..(MAX_LANG_BYTES + 50),
    ) {
        let lang = "x".repeat(len);
        let signer = ClassicalEd25519::generate();
        let doc = Document::build(
            "ok", lang, &signer,
            vec![(BlockType::TextPlain, b"body".to_vec())],
        ).expect("build");
        let bytes = doc.encode().expect("encode");
        prop_assert!(
            Document::decode(&bytes).is_err(),
            "decode must reject lang > MAX_LANG_BYTES"
        );
    }

    /// **Property (Session-C M-5):** too many blocks rejected.
    #[test]
    fn decode_rejects_too_many_blocks(
        n in (MAX_BLOCKS + 1)..(MAX_BLOCKS + 10),
    ) {
        let signer = ClassicalEd25519::generate();
        let blocks: Vec<(BlockType, Vec<u8>)> = (0..n)
            .map(|i| (BlockType::TextPlain, format!("{i}").into_bytes()))
            .collect();
        let doc = Document::build("ok", "en", &signer, blocks).expect("build");
        let bytes = doc.encode().expect("encode");
        prop_assert!(
            Document::decode(&bytes).is_err(),
            "decode must reject doc with too many blocks"
        );
    }

    /// **Property:** Document::decode never panics on random input.
    /// Garbage in → Err out, never panic.
    #[test]
    fn decode_no_panic_on_random_input(
        data in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        let _ = Document::decode(&data);
        // No assertion needed — proptest fails if this panics.
    }
}
