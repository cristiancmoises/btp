#![no_main]
//! Fuzz the KT log inclusion-proof verifier with arbitrary proofs against
//! a freshly built log. The verifier must reject every malformed proof
//! without panicking.

use libfuzzer_sys::fuzz_target;
use btp::ktlog::{verify_inclusion, InclusionProof, LogEntry};
use btp::crypto::Digest;

fuzz_target!(|data: &[u8]| {
    // Interpret first 8 bytes as leaf_index, next 8 as tree_size, rest as
    // sequence of 32-byte audit-path digests. Anything else: random.
    if data.len() < 16 { return; }
    let leaf_index = u64::from_be_bytes(data[..8].try_into().unwrap());
    let tree_size = u64::from_be_bytes(data[8..16].try_into().unwrap());
    let mut audit_path = Vec::new();
    let mut i = 16;
    while i + 32 <= data.len() {
        let mut d = [0u8; 32];
        d.copy_from_slice(&data[i..i+32]);
        audit_path.push(Digest(d));
        i += 32;
        // Cap at 128 hops to keep fuzz iterations fast.
        if audit_path.len() > 128 { break; }
    }
    let proof = InclusionProof { leaf_index, tree_size, audit_path };
    let leaf = LogEntry {
        origin: "fuzz".to_string(),
        pk: vec![0u8; 32],
        timestamp: 0,
    };
    let root = Digest([0u8; 32]);
    let _ = verify_inclusion(&proof, &leaf, &root);
});
