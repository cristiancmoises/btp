//! Witness cosigning for the Key Transparency log.
//!
//! A log operator publishes Signed Tree Heads (STHs). Without external
//! witnesses, an operator can equivocate — show `STH_A` (containing entry
//! `E_a`) to victim `V_a` and `STH_B` (containing a different entry `E_b` at the
//! same index) to victim `V_b`. Both STHs verify under the operator's
//! signature, both victims accept, neither sees the other's view.
//!
//! Witnesses defeat this by gossip: independent third parties watch the
//! log, refuse to co-sign an STH that is inconsistent with the previous
//! STH they signed for that log, and publish their cosignatures. Clients
//! then require an STH to carry at least *threshold* witness cosignatures
//! from a known witness set before trusting it.
//!
//! This module provides the cosignature primitive plus the
//! [`WitnessedSth`] aggregation and verification logic. Real witness
//! deployments add a gossip/consistency-check stage (which calls into
//! [`crate::ktlog::verify_consistency`]) — that stage is delegated to
//! operators and is outside this module's scope.

use crate::crypto::{PublicKey, Signature, Signer, UniversalVerifier, Verifier};
use crate::ktlog::Sth;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// A single witness's cosignature over an STH.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cosignature {
    /// The witness's public key (its identity in the witness set).
    pub witness_pk: PublicKey,
    /// Witness's signature over `Sth::signing_bytes()`.
    pub signature: Signature,
}

impl Cosignature {
    /// Produce a cosignature using the given signer for the given STH.
    pub fn issue(signer: &dyn Signer, sth: &Sth) -> Self {
        Self {
            witness_pk: signer.public_key(),
            signature: signer.sign(&sth.signing_bytes()),
        }
    }

    /// Verify this cosignature against the STH's signing bytes.
    pub fn verify(&self, sth: &Sth) -> Result<()> {
        UniversalVerifier.verify(&self.witness_pk, &sth.signing_bytes(), &self.signature)
    }
}

/// An STH together with its set of witness cosignatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessedSth {
    pub sth: Sth,
    pub cosigs: Vec<Cosignature>,
}

impl WitnessedSth {
    /// Verify that this STH has at least `threshold` valid cosignatures
    /// from witnesses in `accepted`. Each accepted witness is identified
    /// by the BLAKE3 fingerprint of its public key.
    ///
    /// Returns the set of accepted-witness fingerprints whose
    /// cosignatures verified, so callers can log which witnesses backed
    /// the decision.
    pub fn verify(
        &self,
        accepted: &HashSet<crate::crypto::Digest>,
        threshold: usize,
    ) -> Result<HashSet<crate::crypto::Digest>> {
        if threshold == 0 {
            return Err(Error::Protocol("witness: threshold must be >= 1"));
        }
        if threshold > accepted.len() {
            return Err(Error::Protocol(
                "witness: threshold exceeds accepted set size",
            ));
        }

        let mut seen_witnesses = HashSet::new();
        for cs in &self.cosigs {
            let fpr = cs.witness_pk.fingerprint();
            if !accepted.contains(&fpr) {
                // An unknown witness; ignore but don't fail the whole STH.
                continue;
            }
            if seen_witnesses.contains(&fpr) {
                // A single witness signing twice does NOT count twice —
                // this prevents threshold inflation by a single party.
                continue;
            }
            if cs.verify(&self.sth).is_ok() {
                seen_witnesses.insert(fpr);
            }
        }

        if seen_witnesses.len() < threshold {
            return Err(Error::Protocol("witness: threshold not met"));
        }
        Ok(seen_witnesses)
    }
}

#[cfg(all(test, feature = "dev-ed25519"))]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::crypto::{ClassicalEd25519, Digest, MlDsa87Signer};
    use crate::ktlog::Log;

    fn fpr_of(signer: &dyn Signer) -> Digest {
        signer.public_key().fingerprint()
    }

    fn fresh_sth() -> Sth {
        let mut log = Log::new();
        for i in 0..3 {
            log.append(crate::ktlog::LogEntry {
                origin: format!("o-{i}"),
                pk: vec![i as u8; 32],
                timestamp: 1_700_000_000 + i,
            });
        }
        log.sth_unsigned(1_700_000_100)
    }

    #[test]
    fn cosignature_round_trip() {
        let w = ClassicalEd25519::generate();
        let sth = fresh_sth();
        let cs = Cosignature::issue(&w, &sth);
        cs.verify(&sth).expect("witness cosig must verify");
    }

    #[test]
    fn cosignature_rejects_modified_sth() {
        let w = ClassicalEd25519::generate();
        let sth = fresh_sth();
        let cs = Cosignature::issue(&w, &sth);
        let mut tampered = sth.clone();
        tampered.tree_size += 1;
        assert!(cs.verify(&tampered).is_err());
    }

    #[test]
    fn threshold_requires_n_distinct_witnesses() {
        let w1 = ClassicalEd25519::generate();
        let w2 = ClassicalEd25519::generate();
        let w3 = ClassicalEd25519::generate();
        let sth = fresh_sth();

        let mut accepted = HashSet::new();
        accepted.insert(fpr_of(&w1));
        accepted.insert(fpr_of(&w2));
        accepted.insert(fpr_of(&w3));

        let two_sigs = WitnessedSth {
            sth: sth.clone(),
            cosigs: vec![Cosignature::issue(&w1, &sth), Cosignature::issue(&w2, &sth)],
        };
        // threshold=2 OK
        assert!(two_sigs.verify(&accepted, 2).is_ok());
        // threshold=3 fails (only 2 distinct cosigs present)
        assert!(two_sigs.verify(&accepted, 3).is_err());
    }

    #[test]
    fn unknown_witness_does_not_count() {
        let known = ClassicalEd25519::generate();
        let stranger = ClassicalEd25519::generate();
        let sth = fresh_sth();

        let mut accepted = HashSet::new();
        accepted.insert(fpr_of(&known));
        // stranger is NOT in accepted set

        let ws = WitnessedSth {
            sth: sth.clone(),
            cosigs: vec![
                Cosignature::issue(&known, &sth),
                Cosignature::issue(&stranger, &sth),
            ],
        };
        // Only 1 accepted-set cosig is present.
        assert!(ws.verify(&accepted, 1).is_ok());
        assert!(ws.verify(&accepted, 2).is_err());
    }

    #[test]
    fn duplicate_witness_counted_once() {
        let w = ClassicalEd25519::generate();
        let sth = fresh_sth();
        let mut accepted = HashSet::new();
        accepted.insert(fpr_of(&w));

        // Same witness signing twice (could happen during retry or attack).
        let ws = WitnessedSth {
            sth: sth.clone(),
            cosigs: vec![Cosignature::issue(&w, &sth), Cosignature::issue(&w, &sth)],
        };
        // Counts as exactly 1.
        assert!(ws.verify(&accepted, 1).is_ok());
        assert!(ws.verify(&accepted, 2).is_err());
    }

    #[test]
    fn forged_cosignature_rejected() {
        let real = ClassicalEd25519::generate();
        let attacker = ClassicalEd25519::generate();
        let sth = fresh_sth();
        let mut accepted = HashSet::new();
        accepted.insert(fpr_of(&real));

        // Attacker signs but with their own key, then claims real's pk.
        let mut forged = Cosignature::issue(&attacker, &sth);
        forged.witness_pk = real.public_key(); // splice the real witness's pk

        let ws = WitnessedSth {
            sth,
            cosigs: vec![forged],
        };
        // verify() of cosig will fail (sig doesn't match the spliced pk),
        // so threshold is not met.
        assert!(ws.verify(&accepted, 1).is_err());
    }

    #[test]
    fn mldsa_witness_works() {
        // ML-DSA-87 witness — production-grade signature suite.
        let w = MlDsa87Signer::generate();
        let sth = fresh_sth();
        let cs = Cosignature::issue(&w, &sth);
        cs.verify(&sth).expect("ML-DSA witness cosig must verify");

        let mut accepted = HashSet::new();
        accepted.insert(fpr_of(&w));
        let ws = WitnessedSth {
            sth,
            cosigs: vec![cs],
        };
        assert!(ws.verify(&accepted, 1).is_ok());
    }
}
