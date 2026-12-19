//! Client-side trust policy.
//!
//! Without a trust policy, a BTP client will accept any signed document
//! whose embedded signature verifies — but a valid signature only proves
//! the document was signed by the holder of *some* ML-DSA-87 key. It
//! does not prove that key is the legitimate origin's key.
//!
//! [`TrustPolicy`] closes the gap. Before accepting a document, the
//! client requires:
//!
//! 1. The document's `manifest.author` fingerprint appears in a
//!    [`crate::ktlog::LogEntry`] the client has on hand.
//! 2. That entry's tree position carries an [`InclusionProof`] valid
//!    against an STH the client trusts.
//! 3. The trusted STH carries at least `witness_threshold` valid
//!    [`Cosignature`](crate::witness::Cosignature)s from the client's
//!    [`TrustPolicy::accepted_witnesses`] set.
//!
//! Failure at any step is a hard error before bytes reach the caller.

use crate::crypto::{Digest, PublicKey};
use crate::ktlog::{verify_inclusion, InclusionProof, LogEntry};
use crate::witness::WitnessedSth;
use crate::{Error, Result};
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

/// What the client knows about a single anchored origin: the log entry
/// (origin id, pk, timestamp), the inclusion proof against a witnessed
/// STH, and the witnessed STH itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OriginAnchor {
    pub entry: LogEntry,
    pub inclusion: InclusionProof,
    pub witnessed_sth: WitnessedSth,
}

/// Client-side trust policy.
pub struct TrustPolicy {
    /// Fingerprints of witnesses this client accepts cosignatures from.
    pub accepted_witnesses: HashSet<Digest>,
    /// Minimum distinct accepted-witness cosignatures required per STH.
    pub witness_threshold: usize,
    /// Anchored origins, keyed by author fingerprint.
    anchors: HashMap<Digest, OriginAnchor>,
}

impl TrustPolicy {
    pub fn new(accepted: HashSet<Digest>, threshold: usize) -> Self {
        Self {
            accepted_witnesses: accepted,
            witness_threshold: threshold,
            anchors: HashMap::new(),
        }
    }

    /// Anchor an origin. The anchor's witnessed STH must verify under the
    /// current threshold and the inclusion proof must verify against the
    /// STH's `root_hash`. Both checks happen here so a bad anchor never
    /// makes it into the map.
    pub fn anchor(&mut self, a: OriginAnchor) -> Result<()> {
        a.witnessed_sth
            .verify(&self.accepted_witnesses, self.witness_threshold)?;
        verify_inclusion(&a.inclusion, &a.entry, &a.witnessed_sth.sth.root_hash)?;
        // Bind by fingerprint of the recorded pk.
        let pk = PublicKey {
            // suite is whatever the application uses; for trust we only
            // care about the fingerprint, which depends on suite + bytes.
            // The caller is responsible for ensuring suite matches what
            // the corresponding document declares.
            suite: crate::crypto::Suite::MlDsa87,
            bytes: a.entry.pk.clone(),
        };
        self.anchors.insert(pk.fingerprint(), a);
        Ok(())
    }

    /// Check whether a document's author is anchored. Returns the
    /// anchor if so, else an error.
    pub fn check_author(&self, author: &PublicKey) -> Result<&OriginAnchor> {
        let fp = author.fingerprint();
        self.anchors
            .get(&fp)
            .ok_or(Error::Protocol("trust: author not in any anchored origin"))
    }

    /// Convenience: anchored-origin count, useful for diagnostics.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{MlDsa87Signer, Signer};
    use crate::ktlog::Log;
    use crate::witness::Cosignature;

    /// Run a test body on a 16 MiB stack. ML-DSA verification in debug
    /// mode allocates large arrays on the stack; the default test stack
    /// (~2 MiB) can overflow.
    fn on_big_stack(name: &str, f: impl FnOnce() + Send + 'static) {
        let h = std::thread::Builder::new()
            .name(name.to_string())
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .unwrap();
        h.join().unwrap();
    }

    fn build_anchor(threshold: usize) -> (TrustPolicy, OriginAnchor, MlDsa87Signer) {
        let origin_signer = MlDsa87Signer::generate();
        let pk = origin_signer.public_key();

        // KT log with origin at index 0 plus some chaff.
        let mut log = Log::new();
        let entry = LogEntry {
            origin: pk.fingerprint().hex(),
            pk: pk.bytes.clone(),
            timestamp: 1_700_000_000,
        };
        log.append(entry.clone());
        for i in 1..4u8 {
            log.append(LogEntry {
                origin: format!("chaff-{i}"),
                pk: vec![i; 32],
                timestamp: 1_700_000_000 + u64::from(i),
            });
        }
        let proof = log.prove_inclusion(0).unwrap();
        let sth = log.sth_unsigned(1_700_000_100);

        // Two witnesses cosign.
        let w1 = MlDsa87Signer::generate();
        let w2 = MlDsa87Signer::generate();
        let mut accepted = HashSet::new();
        accepted.insert(w1.public_key().fingerprint());
        accepted.insert(w2.public_key().fingerprint());

        let ws = WitnessedSth {
            sth,
            cosigs: vec![
                Cosignature::issue(&w1, &log.sth_unsigned(1_700_000_100)),
                Cosignature::issue(&w2, &log.sth_unsigned(1_700_000_100)),
            ],
        };
        let anchor = OriginAnchor {
            entry,
            inclusion: proof,
            witnessed_sth: ws,
        };
        let policy = TrustPolicy::new(accepted, threshold);
        (policy, anchor, origin_signer)
    }

    #[test]
    fn good_anchor_accepted() {
        on_big_stack("good_anchor_accepted", || {
            let (mut p, a, s) = build_anchor(2);
            p.anchor(a).unwrap();
            assert_eq!(p.len(), 1);
            p.check_author(&s.public_key()).unwrap();
        });
    }

    #[test]
    fn anchor_rejected_when_threshold_unmet() {
        on_big_stack("anchor_rejected_when_threshold_unmet", || {
            let (mut p, mut a, _s) = build_anchor(2);
            a.witnessed_sth.cosigs.pop();
            assert!(p.anchor(a).is_err());
            assert_eq!(p.len(), 0);
        });
    }

    #[test]
    fn anchor_rejected_when_inclusion_proof_tampered() {
        on_big_stack("anchor_rejected_when_inclusion_proof_tampered", || {
            let (mut p, mut a, _s) = build_anchor(2);
            if let Some(d) = a.inclusion.audit_path.get_mut(0) {
                d.0[0] ^= 0xFF;
            }
            assert!(p.anchor(a).is_err());
        });
    }

    #[test]
    fn check_author_rejects_unanchored() {
        on_big_stack("check_author_rejects_unanchored", || {
            let (mut p, a, _s) = build_anchor(2);
            p.anchor(a).unwrap();
            let stranger = MlDsa87Signer::generate();
            assert!(p.check_author(&stranger.public_key()).is_err());
        });
    }

    #[test]
    fn anchor_rejected_when_witness_set_excludes_signers() {
        on_big_stack("anchor_rejected_when_witness_set_excludes_signers", || {
            let origin = MlDsa87Signer::generate();
            let pk = origin.public_key();
            let mut log = Log::new();
            let entry = LogEntry {
                origin: pk.fingerprint().hex(),
                pk: pk.bytes.clone(),
                timestamp: 0,
            };
            log.append(entry.clone());
            let proof = log.prove_inclusion(0).unwrap();
            let sth = log.sth_unsigned(0);

            let unknown_w = MlDsa87Signer::generate();
            let ws = WitnessedSth {
                sth,
                cosigs: vec![Cosignature::issue(&unknown_w, &log.sth_unsigned(0))],
            };

            let real_w = MlDsa87Signer::generate();
            let mut accepted = HashSet::new();
            accepted.insert(real_w.public_key().fingerprint());

            let mut p = TrustPolicy::new(accepted, 1);
            let r = p.anchor(OriginAnchor {
                entry,
                inclusion: proof,
                witnessed_sth: ws,
            });
            assert!(
                r.is_err(),
                "must reject anchor whose cosigners aren't accepted"
            );
        });
    }
}
