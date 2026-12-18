//! Key Transparency Log for BTP origin identities.
//!
//! An append-only Merkle log binding `(origin, public_key)` pairs to a
//! monotonically growing tree size. Operators publish a Signed Tree Head
//! (STH) at every append; clients require an *inclusion proof* against an
//! STH they trust before accepting a server's public key, and *consistency
//! proofs* between STHs to detect log rewrites.
//!
//! The hashing scheme follows RFC 6962, substituting BLAKE3-256 for SHA-256
//! to keep the protocol on a single hash primitive:
//!
//! - Leaf hash:  `H(0x00 || serialize(entry))`
//! - Inner hash: `H(0x01 || left || right)`
//! - Empty tree: `H(b"")`
//!
//! These domain separators prevent second-preimage attacks across leaf
//! and inner nodes.
//!
//! ## What this module provides
//!
//! - [`Log`] — an in-memory append-only log holding leaf hashes plus the
//!   entries themselves.
//! - [`Sth`] — Signed Tree Head: `(tree_size, root_hash, timestamp)`. The
//!   signature itself is produced by an operator key external to this
//!   module; see [`Log::sth_unsigned`].
//! - [`InclusionProof`] — audit path proving a leaf is in the tree.
//! - [`ConsistencyProof`] — proof that an old root is a prefix of a new
//!   root (no rewrites).
//! - Verification functions that work *without* trusting the log operator
//!   (they only trust the STH).
//!
//! ## What this module does NOT do
//!
//! - Persistence to disk (callers wrap with their store of choice).
//! - Gossip / log auditing (out of scope; see SPEC §10).
//! - Witnessing across multiple logs.
//!
//! ## Threat model
//!
//! Assumes the log operator may be compromised. The Merkle structure
//! prevents an operator from claiming inclusion of an entry that was
//! never inserted, and the consistency proof prevents an operator from
//! ever serving a tree that is not an extension of a previously
//! published one. Clients gossip STHs across independent witnesses to
//! detect equivocation; that mechanism is in the spec, not in this file.

use crate::crypto::Digest;
use crate::{Error, Result};
use blake3::Hasher;
use serde::{Deserialize, Serialize};

/// A single (origin, key) binding stored in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Origin identifier — typically the BLAKE3 fingerprint hex of the
    /// authoritative ML-DSA-87 public key, or the human-readable origin
    /// name (`example.btp`).
    pub origin: String,
    /// The public key bytes being bound. Opaque to the log.
    #[serde(with = "serde_bytes")]
    pub pk: Vec<u8>,
    /// Unix seconds when the operator received this entry.
    pub timestamp: u64,
}

impl LogEntry {
    /// Canonical serialization for hashing. Stable across versions.
    fn canonical(&self) -> Vec<u8> {
        // Length-prefixed framing — no ambiguity across fields.
        let mut out = Vec::with_capacity(32 + self.origin.len() + self.pk.len());
        let o = self.origin.as_bytes();
        // Origins are bounded to 253 bytes by the URL parser (DNS
        // limit), and pks are bounded by their suite (max ~2.6 KB for
        // ML-DSA-87). Both are far below u32::MAX; the conversions
        // are total. We use try_from to express the invariant in
        // code rather than silently truncating.
        let o_len = u32::try_from(o.len()).expect("origin len bounded by URL parser");
        out.extend_from_slice(&o_len.to_be_bytes());
        out.extend_from_slice(o);
        let pk_len = u32::try_from(self.pk.len()).expect("pk len bounded by suite");
        out.extend_from_slice(&pk_len.to_be_bytes());
        out.extend_from_slice(&self.pk);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out
    }

    pub fn leaf_hash(&self) -> Digest {
        leaf_hash(&self.canonical())
    }
}

/// Signed Tree Head — operator-issued commitment. The `signature` is
/// produced externally over `(tree_size || root_hash || timestamp)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sth {
    pub tree_size: u64,
    pub root_hash: Digest,
    pub timestamp: u64,
}

impl Sth {
    /// Canonical bytes to sign / verify a signature over.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&self.tree_size.to_be_bytes());
        out.extend_from_slice(&self.root_hash.0);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out
    }
}

/// Proof that a particular leaf at `leaf_index` is included in a tree
/// of size `tree_size` whose root is some asserted `root_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub audit_path: Vec<Digest>,
}

/// Proof that a tree of size `second_size` is an append-only extension
/// of a tree of size `first_size`. Sizes are encoded; the path is the
/// minimal set of sibling hashes needed to re-derive both roots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub first_size: u64,
    pub second_size: u64,
    pub path: Vec<Digest>,
}

// ============================================================================
// Hashing primitives — RFC 6962 with BLAKE3
// ============================================================================

fn h(prefix: u8, parts: &[&[u8]]) -> Digest {
    let mut hasher = Hasher::new();
    hasher.update(&[prefix]);
    for p in parts {
        hasher.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(hasher.finalize().as_bytes());
    Digest(out)
}

fn leaf_hash(canonical_entry: &[u8]) -> Digest {
    h(0x00, &[canonical_entry])
}

fn inner_hash(left: &Digest, right: &Digest) -> Digest {
    h(0x01, &[&left.0, &right.0])
}

/// Empty-tree root: `H(b"")` — distinguishable from any leaf or inner hash
/// because no domain-separation prefix is applied.
fn empty_root() -> Digest {
    let hasher = Hasher::new();
    let mut out = [0u8; 32];
    out.copy_from_slice(hasher.finalize().as_bytes());
    Digest(out)
}

/// Largest power of 2 strictly less than n, for n >= 2.
/// (When n is itself a power of 2, this returns n/2.)
fn split_point(n: u64) -> u64 {
    debug_assert!(n >= 2);
    // next_power_of_two(2) = 2, /2 = 1. next_power_of_two(4) = 4, /2 = 2. ✓
    n.next_power_of_two() / 2
}

/// Merkle Tree Hash over leaf-hash slice `[lo, hi)`.
fn mth(leaves: &[Digest]) -> Digest {
    let n = leaves.len();
    if n == 0 {
        return empty_root();
    }
    if n == 1 {
        return leaves[0];
    }
    // split_point operates on u64 to match the STH algebra; convert
    // back via try_from. Total because split_point(n) ≤ n ≤ leaves.len().
    let k = usize::try_from(split_point(n as u64)).expect("split_point ≤ leaves.len()");
    inner_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
}

// ============================================================================
// The log
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct Log {
    entries: Vec<LogEntry>,
    leaves: Vec<Digest>,
}

impl Log {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read-only access to a leaf entry by index, for operator HTTP
    /// API §3.3 (`GET /v1/log/entry?index=...`). Returns None if idx
    /// exceeds `usize::MAX` (defends 32-bit targets against an attacker
    /// truncating a large idx to a small one).
    pub fn entry(&self, idx: u64) -> Option<&LogEntry> {
        let i = usize::try_from(idx).ok()?;
        self.entries.get(i)
    }

    /// Append a leaf. Returns its zero-based index.
    pub fn append(&mut self, entry: LogEntry) -> u64 {
        let lh = entry.leaf_hash();
        let idx = self.entries.len() as u64;
        self.entries.push(entry);
        self.leaves.push(lh);
        idx
    }

    pub fn root(&self) -> Digest {
        mth(&self.leaves)
    }

    /// Build an (unsigned) STH for the current tree. The caller wraps this
    /// with an external operator signature.
    pub fn sth_unsigned(&self, timestamp: u64) -> Sth {
        Sth {
            tree_size: self.len(),
            root_hash: self.root(),
            timestamp,
        }
    }

    /// Generate an inclusion proof for leaf at `m` against the current tree.
    pub fn prove_inclusion(&self, m: u64) -> Result<InclusionProof> {
        let n = self.len();
        if m >= n {
            return Err(Error::Protocol("leaf index out of range"));
        }
        let m_idx = usize::try_from(m)
            .map_err(|_| Error::Protocol("leaf index exceeds usize on this target"))?;
        let mut audit = Vec::new();
        path_for_inclusion(&self.leaves, m_idx, &mut audit);
        Ok(InclusionProof {
            leaf_index: m,
            tree_size: n,
            audit_path: audit,
        })
    }

    /// Generate a consistency proof between tree of size `m` and the
    /// current tree (size `n`). Requires `1 <= m <= n`.
    pub fn prove_consistency(&self, m: u64) -> Result<ConsistencyProof> {
        let n = self.len();
        if m == 0 || m > n {
            return Err(Error::Protocol("consistency: 1 <= m <= n required"));
        }
        let mut p = Vec::new();
        if m < n {
            let m_idx = usize::try_from(m)
                .map_err(|_| Error::Protocol("consistency: m exceeds usize on this target"))?;
            subproof(m_idx, &self.leaves, true, &mut p);
        }
        Ok(ConsistencyProof {
            first_size: m,
            second_size: n,
            path: p,
        })
    }
}

// RFC 6962 PATH(m, D[n])
fn path_for_inclusion(leaves: &[Digest], m: usize, out: &mut Vec<Digest>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = usize::try_from(split_point(n as u64)).expect("split point is below n");
    if m < k {
        path_for_inclusion(&leaves[..k], m, out);
        out.push(mth(&leaves[k..]));
    } else {
        path_for_inclusion(&leaves[k..], m - k, out);
        out.push(mth(&leaves[..k]));
    }
}

// RFC 6962 SUBPROOF(m, D[n], b) — `b` true at the top, false after we've
// descended into a right subtree (which means the corresponding root
// needs to be emitted).
fn subproof(m: usize, leaves: &[Digest], b: bool, out: &mut Vec<Digest>) {
    let n = leaves.len();
    if m == n {
        if !b {
            out.push(mth(leaves));
        }
        return;
    }
    let k = usize::try_from(split_point(n as u64)).expect("split point is below n");
    if m <= k {
        subproof(m, &leaves[..k], b, out);
        out.push(mth(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(mth(&leaves[..k]));
    }
}

// ============================================================================
// Verification (no access to the log — uses only the proof and the STH)
// ============================================================================

/// Verify an inclusion proof against a known `root_hash`. The caller must
/// have an STH (from gossip / trust on first use) whose `tree_size` matches
/// the proof's `tree_size` and whose `root_hash` we re-derive.
pub fn verify_inclusion(proof: &InclusionProof, leaf: &LogEntry, root_hash: &Digest) -> Result<()> {
    if proof.leaf_index >= proof.tree_size {
        return Err(Error::Protocol("inclusion: leaf_index >= tree_size"));
    }
    let mut fn_n = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut r = leaf.leaf_hash();

    for sibling in &proof.audit_path {
        if sn == 0 {
            return Err(Error::Protocol("inclusion: audit path too long"));
        }
        if fn_n & 1 == 1 || fn_n == sn {
            r = inner_hash(sibling, &r);
            if fn_n & 1 == 0 {
                // Edge of the tree: shift up until we're an odd index.
                while fn_n & 1 == 0 {
                    fn_n >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = inner_hash(&r, sibling);
        }
        fn_n >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(Error::Protocol("inclusion: audit path too short"));
    }
    if r == *root_hash {
        Ok(())
    } else {
        Err(Error::Protocol("inclusion: root mismatch"))
    }
}

/// Verify a consistency proof linking `first_root` (tree size m) and
/// `second_root` (tree size n). Both roots come from STHs the caller
/// has obtained independently.
pub fn verify_consistency(
    proof: &ConsistencyProof,
    first_root: &Digest,
    second_root: &Digest,
) -> Result<()> {
    let m = proof.first_size;
    let n = proof.second_size;
    if m == 0 || m > n {
        return Err(Error::Protocol("consistency: 1 <= m <= n required"));
    }
    if m == n {
        // Trivially consistent — both trees identical; path must be empty.
        if !proof.path.is_empty() {
            return Err(Error::Protocol("consistency: m == n needs empty path"));
        }
        return if first_root == second_root {
            Ok(())
        } else {
            Err(Error::Protocol(
                "consistency: equal sizes but unequal roots",
            ))
        };
    }

    // RFC 6962 §2.1.2 verification.
    let path = if m == m.next_power_of_two() {
        // m is a power of 2 — the old root is a node on the path; prepend it.
        let mut v = Vec::with_capacity(proof.path.len() + 1);
        v.push(*first_root);
        v.extend_from_slice(&proof.path);
        v
    } else {
        proof.path.clone()
    };

    let mut fn_n = m - 1;
    let mut sn = n - 1;
    while fn_n & 1 == 1 {
        fn_n >>= 1;
        sn >>= 1;
    }

    let mut iter = path.into_iter();
    let mut sr = iter
        .next()
        .ok_or(Error::Protocol("consistency: empty path"))?;
    let mut fr = sr;

    for c in iter {
        if sn == 0 {
            return Err(Error::Protocol("consistency: path too long"));
        }
        if fn_n & 1 == 1 || fn_n == sn {
            fr = inner_hash(&c, &fr);
            sr = inner_hash(&c, &sr);
            if fn_n & 1 == 0 {
                while fn_n & 1 == 0 {
                    fn_n >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = inner_hash(&sr, &c);
        }
        fn_n >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(Error::Protocol("consistency: path too short"));
    }
    if fr != *first_root {
        return Err(Error::Protocol("consistency: derived first_root mismatch"));
    }
    if sr != *second_root {
        return Err(Error::Protocol("consistency: derived second_root mismatch"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
mod tests {
    use super::*;

    fn mk(origin: &str, n: u8) -> LogEntry {
        LogEntry {
            origin: origin.to_string(),
            pk: vec![n; 32],
            timestamp: 1_700_000_000 + u64::from(n),
        }
    }

    fn populated(n: usize) -> Log {
        let mut log = Log::new();
        for i in 0..n {
            log.append(mk(&format!("origin-{i}"), i as u8));
        }
        log
    }

    #[test]
    fn empty_root_is_blake3_of_empty() {
        let log = Log::new();
        assert_eq!(log.len(), 0);
        let r = log.root();
        // Independent BLAKE3 of empty input — sanity check the empty case.
        let h = blake3::Hasher::new();
        let mut want = [0u8; 32];
        want.copy_from_slice(h.finalize().as_bytes());
        assert_eq!(r.0, want);
    }

    #[test]
    fn single_leaf_root_equals_leaf_hash() {
        let mut log = Log::new();
        let e = mk("a", 1);
        log.append(e.clone());
        assert_eq!(log.root(), e.leaf_hash());
    }

    #[test]
    fn inclusion_round_trip_small() {
        let log = populated(1);
        let p = log.prove_inclusion(0).unwrap();
        verify_inclusion(&p, &mk("origin-0", 0), &log.root()).unwrap();
    }

    #[test]
    fn inclusion_round_trip_many_sizes() {
        // Cover a range of tree sizes including non-powers-of-2.
        for n in 1..=17 {
            let log = populated(n);
            let root = log.root();
            for i in 0..n {
                let entry = mk(&format!("origin-{i}"), i as u8);
                let p = log.prove_inclusion(i as u64).unwrap();
                verify_inclusion(&p, &entry, &root)
                    .unwrap_or_else(|e| panic!("inclusion failed: n={n} i={i}: {e}"));
            }
        }
    }

    #[test]
    fn inclusion_rejects_wrong_root() {
        let log = populated(5);
        let p = log.prove_inclusion(2).unwrap();
        let mut bad = log.root();
        bad.0[0] ^= 0xFF;
        let r = verify_inclusion(&p, &mk("origin-2", 2), &bad);
        assert!(r.is_err());
    }

    #[test]
    fn inclusion_rejects_wrong_leaf() {
        let log = populated(5);
        let p = log.prove_inclusion(2).unwrap();
        let r = verify_inclusion(&p, &mk("origin-99", 99), &log.root());
        assert!(r.is_err());
    }

    #[test]
    fn inclusion_rejects_tampered_audit_path() {
        let log = populated(7);
        let mut p = log.prove_inclusion(3).unwrap();
        if let Some(d) = p.audit_path.get_mut(0) {
            d.0[0] ^= 0xFF;
        }
        let r = verify_inclusion(&p, &mk("origin-3", 3), &log.root());
        assert!(r.is_err());
    }

    #[test]
    fn consistency_round_trip_many_sizes() {
        // For each pair (m, n) with 1 <= m <= n <= 16, build the smaller and
        // larger trees, generate a proof, and verify it.
        for n in 1..=16u64 {
            let log_n = populated(n as usize);
            let root_n = log_n.root();
            for m in 1..=n {
                let log_m = populated(m as usize);
                let root_m = log_m.root();
                let proof = log_n.prove_consistency(m).unwrap();
                verify_consistency(&proof, &root_m, &root_n)
                    .unwrap_or_else(|e| panic!("consistency failed: m={m} n={n}: {e}"));
            }
        }
    }

    #[test]
    fn consistency_rejects_forked_tree() {
        // Build two trees of the same size whose contents diverge — they
        // share no common prefix, so no consistency proof can link them.
        let a = populated(5);
        let mut b = Log::new();
        for i in 0..5 {
            // Different origin string at position 2 — forks the tree.
            let origin = if i == 2 {
                format!("FORK-{i}")
            } else {
                format!("origin-{i}")
            };
            b.append(LogEntry {
                origin,
                pk: vec![i as u8; 32],
                timestamp: 1_700_000_000 + i,
            });
        }
        let proof = a.prove_consistency(3).unwrap();
        // A proof generated from `a` will NOT verify against b's root.
        let mut log_a3 = Log::new();
        for i in 0..3 {
            log_a3.append(mk(&format!("origin-{i}"), i as u8));
        }
        let res = verify_consistency(&proof, &log_a3.root(), &b.root());
        assert!(res.is_err(), "must reject a proof bridging unrelated trees");
    }

    #[test]
    fn sth_signing_bytes_stable() {
        let log = populated(3);
        let s = log.sth_unsigned(1_700_000_100);
        assert_eq!(s.signing_bytes().len(), 48);
        // Same inputs → identical signing bytes (determinism check).
        let s2 = log.sth_unsigned(1_700_000_100);
        assert_eq!(s.signing_bytes(), s2.signing_bytes());
    }

    #[test]
    fn leaf_hash_is_domain_separated_from_inner() {
        // Hash a 64-byte buffer two ways: once as a leaf canonical
        // payload, once as a concatenation of two 32-byte inner inputs.
        // Domain separation must make these distinct.
        let lh = leaf_hash(&[0u8; 64]);
        let a = Digest([0u8; 32]);
        let b = Digest([0u8; 32]);
        let ih = inner_hash(&a, &b);
        assert_ne!(lh, ih, "leaf and inner hashes must not collide");
    }

    // ── Sprint 71/72 32-bit truncation regression tests ──
    //
    // These tests pin the checked-conversion behavior. Before the
    // Sprint 71 fixes, `idx as usize` and `m as usize` would silently
    // truncate on 32-bit targets, allowing an attacker to provide a
    // u64 > usize::MAX that aliases a small index.
    //
    // On 64-bit hosts (the typical CI environment) u64::MAX > usize::MAX
    // is false, so we can't directly trigger truncation in the test.
    // Instead, we test that the new code paths return the expected
    // error/None for cases at the boundary — and document that on
    // 32-bit targets the same path activates for values > 2^32.

    #[test]
    fn entry_returns_none_on_idx_overflow() {
        // On a 64-bit target this passes trivially because every u64
        // fits in usize. We still exercise the path. On a 32-bit
        // target, u64::MAX > usize::MAX and the try_from path fires.
        let log = Log::new();
        assert!(
            log.entry(u64::MAX).is_none(),
            "entry(u64::MAX) must return None, not truncate"
        );
    }

    #[test]
    fn prove_inclusion_rejects_oversize_index() {
        // m exceeds the current tree size, regardless of platform
        // — the bounds check fires before the conversion. This pins
        // the invariant that out-of-range inputs produce a Result
        // error rather than panicking.
        let log = Log::new();
        let r = log.prove_inclusion(u64::MAX);
        assert!(
            r.is_err(),
            "prove_inclusion(u64::MAX) on empty log must error"
        );
    }

    #[test]
    fn prove_consistency_rejects_oversize_m() {
        let log = Log::new();
        let r = log.prove_consistency(u64::MAX);
        assert!(
            r.is_err(),
            "prove_consistency(u64::MAX) on empty log must error"
        );
    }
}
