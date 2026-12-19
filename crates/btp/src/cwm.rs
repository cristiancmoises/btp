//! Compiled-in Witness Manifest (CWM) — the trust root.
//!
//! See `SPEC-WITNESS-BOOTSTRAP.md` in the repository root. This module
//! provides the wire types only; producing a real CWM, signing it with
//! super-witness keys, and embedding it in the release binary is an
//! ecosystem-level operation outside the scope of the protocol library.
//!
//! ## What this module does provide
//!
//! - [`WitnessEntry`] and [`CompiledManifest`] CBOR types.
//! - Decoder + validator that returns an error if the manifest is past
//!   its `not_after`, has duplicate keys, or contains entries with
//!   invalid role bytes.
//! - Helper to extract the [`CompiledManifest::accepted_witnesses`] set of
//!   STH-cosigning fingerprints in a form [`crate::trust::TrustPolicy`]
//!   can consume directly.
//! - Helper to extract the super-witness fingerprint set (used by the
//!   WMUR verifier — planned for a future `wmur` module).
//!
//! ## What this module deliberately does NOT do
//!
//! - It does not ship a default CWM. There is no `const CWM: ...` here.
//!   A production deployment bakes its own manifest into the binary,
//!   typically via `build.rs` reading a CBOR file. Shipping a default
//!   would create a deceptive trust root that looks legitimate but
//!   isn't.
//! - It does not implement WMUR verification or merge logic. That
//!   belongs in a sibling `wmur` module once super-witness operational
//!   practices are ratified.

use crate::crypto::{Digest, PublicKey};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

// Constants emitted by build.rs: `EMBEDDED_CWM_BYTES` and `EMBEDDED_CWM_SOURCE`.
// When `BTP_CWM_PATH` is unset at build time these are empty/empty-string,
// and `embedded()` returns `None` — the binary cannot serve as a trust
// client until a CWM is supplied at runtime.
include!(concat!(env!("OUT_DIR"), "/cwm_embedded.rs"));

/// Decode the build-time-embedded CWM, if any. Returns `Ok(None)` if no
/// CWM was embedded (i.e., the binary was built without `BTP_CWM_PATH`).
/// Returns `Err` if a CWM was embedded but fails validation against
/// `now_unix` (expired, malformed, etc.).
pub fn embedded(now_unix: u64) -> Result<Option<CompiledManifest>> {
    if EMBEDDED_CWM_BYTES.is_empty() {
        return Ok(None);
    }
    CompiledManifest::decode_and_validate(EMBEDDED_CWM_BYTES, now_unix).map(Some)
}

/// Provenance string for the embedded CWM (the original
/// `BTP_CWM_PATH` value), or empty string if no CWM was embedded.
pub fn embedded_source() -> &'static str {
    EMBEDDED_CWM_SOURCE
}

/// Witness role bits. Stored as a `u8` in [`WitnessEntry::role`].
pub mod role {
    pub const STH_COSIGNER: u8 = 0x01;
    pub const SUPER_WITNESS: u8 = 0x02;
    /// Witness is both an STH cosigner and a super-witness. **Discouraged**
    /// per SPEC-WITNESS-BOOTSTRAP §3 (separation of duty).
    pub const BOTH: u8 = STH_COSIGNER | SUPER_WITNESS;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessEntry {
    /// Human-readable identity. SHOULD include legal-entity name.
    pub name: String,
    /// ISO 3166-1 alpha-2 jurisdiction code.
    pub jurisdiction: String,
    /// Bitmask from [`role`].
    pub role: u8,
    pub pk: PublicKey,
    pub not_before: u64,
    pub not_after: u64,
}

/// A compiled-in witness manifest. Distributed inside the client binary;
/// rotated by accepting a Witness Manifest Update Record (WMUR) signed
/// by a quorum of super-witnesses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompiledManifest {
    /// Manifest format version; currently 1.
    pub format_version: u16,
    /// When this manifest was built. Used for diagnostic display.
    pub built_unix: u64,
    /// When clients must refuse to operate on this manifest alone.
    /// Past this time, a WMUR is required.
    pub expiry_unix: u64,
    /// Witness entries.
    pub entries: Vec<WitnessEntry>,
    /// Required threshold of distinct accepted-witness cosigs per STH.
    pub witness_threshold: u32,
    /// Required threshold of super-witness signatures per WMUR.
    pub super_witness_threshold: u32,
}

impl CompiledManifest {
    /// Decode a CBOR-encoded CWM from bytes and validate it.
    pub fn decode_and_validate(bytes: &[u8], now_unix: u64) -> Result<Self> {
        let m: Self = ciborium::de::from_reader(bytes)?;
        m.validate(now_unix)?;
        Ok(m)
    }

    /// Validate structural invariants. Caller is responsible for
    /// signature checking on the binary that *delivered* this manifest
    /// (the OS package manager, the GPG-signed release tarball, etc.).
    pub fn validate(&self, now_unix: u64) -> Result<()> {
        if self.format_version != 1 {
            return Err(Error::Protocol("cwm: unsupported format_version"));
        }
        if now_unix > self.expiry_unix {
            return Err(Error::Protocol("cwm: expired; WMUR required"));
        }
        if self.entries.is_empty() {
            return Err(Error::Protocol("cwm: empty witness set"));
        }
        if self.witness_threshold == 0 {
            return Err(Error::Protocol("cwm: witness_threshold must be >= 1"));
        }
        if self.super_witness_threshold == 0 {
            return Err(Error::Protocol("cwm: super_witness_threshold must be >= 1"));
        }
        // No duplicate fingerprints.
        let mut seen = HashSet::new();
        for e in &self.entries {
            if !seen.insert(e.pk.fingerprint()) {
                return Err(Error::Protocol("cwm: duplicate witness pk"));
            }
            if e.role == 0 || (e.role & !role::BOTH) != 0 {
                return Err(Error::Protocol("cwm: invalid role bits"));
            }
            if e.not_after <= e.not_before {
                return Err(Error::Protocol("cwm: entry not_after <= not_before"));
            }
            // Country code: exactly 2 ASCII letters (relaxed: allow "XX"
            // for testing).
            let jc = e.jurisdiction.as_bytes();
            if jc.len() != 2 || !jc.iter().all(u8::is_ascii_alphabetic) {
                return Err(Error::Protocol(
                    "cwm: jurisdiction must be ISO-3166-1 alpha-2",
                ));
            }
        }
        // Threshold sanity: cannot demand more witnesses than exist.
        let sth_count = self
            .entries
            .iter()
            .filter(|e| e.role & role::STH_COSIGNER != 0)
            .count();
        if (self.witness_threshold as usize) > sth_count {
            return Err(Error::Protocol(
                "cwm: witness_threshold exceeds STH-cosigner count",
            ));
        }
        let super_count = self
            .entries
            .iter()
            .filter(|e| e.role & role::SUPER_WITNESS != 0)
            .count();
        if (self.super_witness_threshold as usize) > super_count {
            return Err(Error::Protocol(
                "cwm: super_witness_threshold exceeds super-witness count",
            ));
        }
        // SPEC-WITNESS-BOOTSTRAP §3.2: T_super MUST be >= ceil(N_super * 2/3).
        // A super-witness quorum below this is rejected because WMUR
        // updates with a weak quorum would let a minority of compromised
        // super-witnesses rewrite the trust root. Closes audit INFO-2.
        if super_count > 0 {
            // ceil(2*super_count/3) without floating point: (2*n + 2) / 3
            let required = (2 * super_count).div_ceil(3);
            if (self.super_witness_threshold as usize) < required {
                return Err(Error::Protocol(
                    "cwm: super_witness_threshold below 2/3 of super-witness count (spec §3.2)",
                ));
            }
        }
        Ok(())
    }

    /// Fingerprints of entries whose role grants STH cosigning, valid
    /// at `now_unix`. Feed to [`crate::trust::TrustPolicy::new`].
    pub fn accepted_witnesses(&self, now_unix: u64) -> HashSet<Digest> {
        self.entries
            .iter()
            .filter(|e| e.role & role::STH_COSIGNER != 0)
            .filter(|e| e.not_before <= now_unix && now_unix <= e.not_after)
            .map(|e| e.pk.fingerprint())
            .collect()
    }

    /// Fingerprints of super-witnesses valid at `now_unix`.
    pub fn super_witnesses(&self, now_unix: u64) -> HashSet<Digest> {
        self.entries
            .iter()
            .filter(|e| e.role & role::SUPER_WITNESS != 0)
            .filter(|e| e.not_before <= now_unix && now_unix <= e.not_after)
            .map(|e| e.pk.fingerprint())
            .collect()
    }
}

#[cfg(all(test, feature = "dev-ed25519"))]
mod tests {
    use super::*;
    use crate::crypto::{ClassicalEd25519, Signer};

    fn entry(name: &str, role: u8, when: u64) -> WitnessEntry {
        let signer = ClassicalEd25519::generate();
        WitnessEntry {
            name: name.to_string(),
            jurisdiction: "US".to_string(),
            role,
            pk: signer.public_key(),
            not_before: when,
            not_after: when + 365 * 24 * 3600,
        }
    }

    fn mk(now: u64) -> CompiledManifest {
        CompiledManifest {
            format_version: 1,
            built_unix: now,
            expiry_unix: now + 365 * 24 * 3600,
            entries: vec![
                entry("w1", role::STH_COSIGNER, now),
                entry("w2", role::STH_COSIGNER, now),
                entry("w3", role::STH_COSIGNER, now),
                entry("sw1", role::SUPER_WITNESS, now),
                entry("sw2", role::SUPER_WITNESS, now),
            ],
            witness_threshold: 2,
            super_witness_threshold: 2,
        }
    }

    #[test]
    fn valid_cwm_validates() {
        let now = 1_700_000_000;
        mk(now).validate(now).unwrap();
    }

    #[test]
    fn expired_cwm_rejected() {
        let now = 1_700_000_000;
        let m = mk(now);
        let later = m.expiry_unix + 1;
        assert!(m.validate(later).is_err());
    }

    #[test]
    fn duplicate_witness_rejected() {
        let now = 1_700_000_000;
        let mut m = mk(now);
        m.entries.push(m.entries[0].clone());
        assert!(m.validate(now).is_err());
    }

    #[test]
    fn invalid_role_rejected() {
        let now = 1_700_000_000;
        let mut m = mk(now);
        m.entries[0].role = 0xFF;
        assert!(m.validate(now).is_err());
        m.entries[0].role = 0;
        assert!(m.validate(now).is_err());
    }

    #[test]
    fn invalid_jurisdiction_rejected() {
        let now = 1_700_000_000;
        let mut m = mk(now);
        m.entries[0].jurisdiction = "USA".to_string();
        assert!(m.validate(now).is_err());
        m.entries[0].jurisdiction = "U1".to_string();
        assert!(m.validate(now).is_err());
    }

    #[test]
    fn threshold_exceeds_set_rejected() {
        let now = 1_700_000_000;
        let mut m = mk(now);
        m.witness_threshold = 99;
        assert!(m.validate(now).is_err());
    }

    #[test]
    fn super_threshold_below_two_thirds_rejected() {
        // mk() builds 2 super-witnesses with threshold=2 (100%, fine).
        // Lower the threshold to 1 of 2 = 50%, which is < ceil(2*2/3)=2.
        // Per SPEC-WITNESS-BOOTSTRAP §3.2, this MUST be rejected
        // (closes audit INFO-2).
        let now = 1_700_000_000;
        let mut m = mk(now);
        m.super_witness_threshold = 1;
        assert!(
            m.validate(now).is_err(),
            "super_witness_threshold < 2/3 must be rejected"
        );
    }

    #[test]
    fn super_threshold_at_two_thirds_accepted() {
        // Add a third super-witness so we have N=3; threshold=2 is
        // exactly ceil(2*3/3)=2, which is the minimum allowed.
        let now = 1_700_000_000;
        let mut m = mk(now);
        // Promote the third entry to super-witness too (it's currently
        // STH-cosigner only).
        m.entries[2].role |= role::SUPER_WITNESS;
        m.super_witness_threshold = 2;
        assert!(
            m.validate(now).is_ok(),
            "threshold == ceil(2*N/3) must be accepted"
        );
    }

    #[test]
    fn accepted_witnesses_filters_by_role_and_time() {
        let now = 1_700_000_000;
        let m = mk(now);
        let acc = m.accepted_witnesses(now);
        // 3 STH cosigners
        assert_eq!(acc.len(), 3);
        let sup = m.super_witnesses(now);
        // 2 super-witnesses
        assert_eq!(sup.len(), 2);
    }

    #[test]
    fn cbor_round_trip() {
        let now = 1_700_000_000;
        let m = mk(now);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&m, &mut buf).unwrap();
        let m2 = CompiledManifest::decode_and_validate(&buf, now).unwrap();
        assert_eq!(m.entries.len(), m2.entries.len());
        assert_eq!(m.witness_threshold, m2.witness_threshold);
    }
}
