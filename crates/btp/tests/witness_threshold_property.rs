//! The witness cosignature is a transitive operator-signature check.
//!
//! Sprint 43 examined whether the bundle client needs to *directly*
//! verify the operator's signature on the STH inside the assembled
//! anchor. Conclusion: no — the witness cosignatures already provide
//! that guarantee transitively, because:
//!
//! 1. The witness daemon (SPEC §4.2 + crates/btp-witness) verifies the
//!    operator's signature before cosigning. An STH the operator did
//!    not validly sign is never cosigned.
//!
//! 2. The witness cosignature is over `Sth::signing_bytes()`, so it
//!    binds *this specific* STH. A witness cosig can't be replayed
//!    against any other STH.
//!
//! 3. The bundle client verifies witness cosignatures (via
//!    `TrustPolicy::anchor` → `WitnessedSth::verify`) against the
//!    accepted witness set with a threshold. Therefore a `(sth,
//!    cosigs)` pair that the bundle client accepts implies ≥ threshold
//!    witnesses *each independently verified* the operator's signature
//!    on this STH.
//!
//! This test mechanizes the argument: a fake STH with no valid
//! operator signature, plus a "cosignature" that signs the STH-bytes
//! (just from an unknown attacker key, NOT an accepted witness), must
//! be rejected by `TrustPolicy::anchor` because the cosig isn't from
//! an accepted witness.

use btp::crypto::{Digest, MlDsa87Signer, Signer};
use btp::ktlog::{InclusionProof, LogEntry, Sth};
use btp::trust::{OriginAnchor, TrustPolicy};
use btp::witness::{Cosignature, WitnessedSth};
use std::collections::HashSet;

#[test]
fn unsigned_sth_with_bogus_cosig_rejected() {
    // Set up a valid origin entry + matching size-1 inclusion proof.
    let entry = LogEntry {
        origin: "victim.btp".to_string(),
        pk: vec![0xAB; 32],
        timestamp: 1_700_000_000,
    };
    let leaf_hash = entry.leaf_hash();
    let inclusion = InclusionProof {
        leaf_index: 0,
        tree_size: 1,
        audit_path: vec![],
    };

    // A fake STH whose root_hash matches the leaf_hash (so the
    // inclusion-proof check passes structurally).
    let sth = Sth {
        tree_size: 1,
        root_hash: leaf_hash,
        timestamp: 1_700_000_000,
    };

    // Forge a "cosignature" by an attacker key. The cosig is over
    // sth.signing_bytes() (so it's structurally a real signature),
    // but the witness_pk is the attacker's, NOT an accepted witness.
    let attacker = MlDsa87Signer::generate();
    let sig = attacker.sign(&sth.signing_bytes());
    let forged_cosig = Cosignature {
        witness_pk: attacker.public_key(),
        signature: sig,
    };

    let ws = WitnessedSth {
        sth,
        cosigs: vec![forged_cosig],
    };

    // Set up a TrustPolicy with a DIFFERENT accepted witness — the
    // attacker is not in this set.
    let real_witness = MlDsa87Signer::generate();
    let mut accepted: HashSet<Digest> = HashSet::new();
    accepted.insert(real_witness.public_key().fingerprint());
    let mut policy = TrustPolicy::new(accepted, 1);

    let anchor = OriginAnchor {
        entry,
        inclusion,
        witnessed_sth: ws,
    };

    let result = policy.anchor(anchor);
    match result {
        Ok(()) => panic!("TrustPolicy accepted an anchor with no accepted-witness cosignature — security regression"),
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                msg.contains("threshold") || msg.contains("witness"),
                "expected a witness-threshold rejection, got: {msg}"
            );
            eprintln!("✓ TrustPolicy correctly rejected forged-witness anchor: {msg}");
        }
    }
}

#[test]
fn accepted_witness_cosig_required_for_acceptance() {
    // Same setup, but this time the cosig is from a key the policy
    // accepts. Verify the anchor accepts cleanly.
    let entry = LogEntry {
        origin: "honest.btp".to_string(),
        pk: vec![0x11; 32],
        timestamp: 1_700_000_000,
    };
    let leaf_hash = entry.leaf_hash();
    let inclusion = InclusionProof {
        leaf_index: 0,
        tree_size: 1,
        audit_path: vec![],
    };
    let sth = Sth {
        tree_size: 1,
        root_hash: leaf_hash,
        timestamp: 1_700_000_000,
    };

    let witness = MlDsa87Signer::generate();
    let sig = witness.sign(&sth.signing_bytes());
    let cosig = Cosignature {
        witness_pk: witness.public_key(),
        signature: sig,
    };
    let ws = WitnessedSth {
        sth,
        cosigs: vec![cosig],
    };

    let mut accepted: HashSet<Digest> = HashSet::new();
    accepted.insert(witness.public_key().fingerprint());
    let mut policy = TrustPolicy::new(accepted, 1);

    let anchor = OriginAnchor {
        entry,
        inclusion,
        witnessed_sth: ws,
    };

    policy
        .anchor(anchor)
        .expect("anchor with valid accepted-witness cosig must be accepted");
    eprintln!("✓ TrustPolicy accepted anchor with valid cosig from accepted witness");
}
