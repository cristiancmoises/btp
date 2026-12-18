//! BTP capabilities — a macaroon-style authorization token.
//!
//! See `SPEC.md` §8 for the normative description. Summary:
//!
//! A capability is a token bearing typed caveats (predicates the holder
//! commits to) chained under HMAC-BLAKE3 keyed by a server-only root key.
//! Anyone holding a capability may **attenuate** it — append a new caveat
//! and extend the HMAC chain — but cannot weaken existing caveats nor
//! forge new ones, because they don't possess the root key.
//!
//! Verification:
//! 1. Recompute the HMAC chain over the caveat list with the server root key.
//! 2. Compare against the trailing tag (constant-time).
//! 3. Evaluate every caveat predicate against the request context.
//! 4. Reject if any caveat fails.

use crate::crypto::Digest;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Caveats are typed — no string predicates that need a server-side parser.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Caveat {
    /// Holder may only access paths beginning with `prefix`.
    PathPrefix { prefix: String },
    /// Capability is invalid after this unix timestamp (seconds).
    Before { unix_secs: u64 },
    /// Capability is invalid before this unix timestamp (seconds).
    After { unix_secs: u64 },
    /// Audience must equal this string (the server's identity fingerprint hex).
    Audience { id: String },
    /// Each method must be in the allowlist.
    Methods { allow: Vec<u8> },
    /// Nonce — uniqueness marker, server may track for replay defense.
    Nonce { nonce: [u8; 16] },
    /// Maximum bytes the bearer may receive under this cap.
    MaxBytes { bytes: u64 },
}

/// Wire form of a capability — root-id, caveats, trailing HMAC tag.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Capability {
    /// Identifier the server uses to look up the root key. Public.
    pub root_id: String,
    /// Ordered caveats.
    pub caveats: Vec<Caveat>,
    /// Trailing HMAC tag (BLAKE3 keyed).
    #[serde(with = "serde_bytes")]
    pub tag: Vec<u8>,
}

fn keyed_mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let h = blake3::keyed_hash(key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes());
    out
}

/// Canonical CBOR encoding of a Caveat, used as the input to the
/// HMAC chain. ALL cap-MAC sites MUST route through this helper so
/// the encoding stays canonical even if `Caveat` grows new variants
/// in the future. Closes audit LOW-4.
///
/// Canonicality property: every legal Caveat value has exactly one
/// byte representation, so `verify(issue(c)) == Ok` cannot be
/// satisfied by two distinct byte sequences. Enforced for the
/// current variant set by `Caveat`'s primitive-only fields (String,
/// integers, fixed-size arrays, byte vectors — all of which ciborium
/// serializes deterministically). Any future variant introducing a
/// map or set MUST sort keys before encoding here, or the MAC chain
/// becomes forgeable via reordering.
fn canonical_caveat_bytes(c: &Caveat) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(c, &mut buf)?;
    Ok(buf)
}

impl Capability {
    /// Create a fresh capability rooted at `root_key` with optional initial caveats.
    pub fn issue(
        root_id: impl Into<String>,
        root_key: &[u8; 32],
        caveats: Vec<Caveat>,
    ) -> Result<Self> {
        // Initial tag = MAC(root_key, root_id)
        let root_id = root_id.into();
        let mut tag = keyed_mac(root_key, root_id.as_bytes());
        // Then for each caveat, tag = MAC(tag, canonical-cbor(caveat))
        for c in &caveats {
            let buf = canonical_caveat_bytes(c)?;
            tag = keyed_mac(&tag, &buf);
        }
        Ok(Self {
            root_id,
            caveats,
            tag: tag.to_vec(),
        })
    }

    /// Attenuate this capability by appending a new caveat. The new bearer
    /// will be able to verify, but the original `root_key` is not required.
    pub fn attenuate(&self, c: Caveat) -> Result<Self> {
        let mut tag: [u8; 32] = self
            .tag
            .as_slice()
            .try_into()
            .map_err(|_| Error::CapabilityRejected("bad tag length"))?;
        let buf = canonical_caveat_bytes(&c)?;
        tag = keyed_mac(&tag, &buf);
        let mut caveats = self.caveats.clone();
        caveats.push(c);
        Ok(Self {
            root_id: self.root_id.clone(),
            caveats,
            tag: tag.to_vec(),
        })
    }

    /// Compute the cap's content digest — used as the `capability` field
    /// in REQUEST frames (cap body sent separately, e.g. via `CAP_OFFER`).
    pub fn digest(&self) -> Result<Digest> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(self, &mut buf)?;
        Ok(Digest::of(&buf))
    }
}

/// Verifier state — holds the server's root keys indexed by `root_id`.
pub struct CapVerifier<'a> {
    pub root_keys: &'a dyn Fn(&str) -> Option<[u8; 32]>,
}

/// Context of a request against which caveats are evaluated.
#[derive(Clone, Debug)]
pub struct ReqCtx<'a> {
    pub method: u8,
    pub path: &'a str,
    pub audience: &'a str,
    pub now_unix_secs: u64,
}

impl CapVerifier<'_> {
    /// Recompute the HMAC chain and evaluate caveats against `ctx`.
    pub fn verify(&self, cap: &Capability, ctx: &ReqCtx<'_>) -> Result<()> {
        // 1. Recompute MAC chain.
        let root_key =
            (self.root_keys)(&cap.root_id).ok_or(Error::CapabilityRejected("unknown root id"))?;
        let mut tag = keyed_mac(&root_key, cap.root_id.as_bytes());
        for c in &cap.caveats {
            let buf = canonical_caveat_bytes(c)?;
            tag = keyed_mac(&tag, &buf);
        }
        // 2. Constant-time compare.
        let expected = &cap.tag[..];
        if expected.len() != 32 {
            return Err(Error::CapabilityRejected("bad tag length"));
        }
        if tag.as_slice().ct_eq(expected).unwrap_u8() != 1 {
            return Err(Error::CapabilityRejected("tag mismatch"));
        }
        // 3. Evaluate caveats.
        for c in &cap.caveats {
            check_caveat(c, ctx)?;
        }
        Ok(())
    }
}

fn check_caveat(c: &Caveat, ctx: &ReqCtx<'_>) -> Result<()> {
    match c {
        Caveat::PathPrefix { prefix } => {
            if !ctx.path.starts_with(prefix.as_str()) {
                return Err(Error::CapabilityRejected("path prefix"));
            }
        }
        Caveat::Before { unix_secs } => {
            if ctx.now_unix_secs >= *unix_secs {
                return Err(Error::CapabilityRejected("expired"));
            }
        }
        Caveat::After { unix_secs } => {
            if ctx.now_unix_secs < *unix_secs {
                return Err(Error::CapabilityRejected("not-yet-valid"));
            }
        }
        Caveat::Audience { id } => {
            if id != ctx.audience {
                return Err(Error::CapabilityRejected("audience"));
            }
        }
        Caveat::Methods { allow } => {
            if !allow.contains(&ctx.method) {
                return Err(Error::CapabilityRejected("method"));
            }
        }
        // Nonce uniqueness is enforced by the server's replay store; this
        // caveat alone is informational. The server SHOULD record the
        // nonce and reject reuse within the cap's validity window.
        // MaxBytes is enforced by the transport, not evaluated here.
        Caveat::Nonce { .. } | Caveat::MaxBytes { .. } => {}
    }
    Ok(())
}

/// Convenience for tests/examples. Returns Unix timestamp in seconds.
///
/// ## Platform notes
///
/// On `wasm32-unknown-unknown` targets, `SystemTime::now()` is not
/// available (the standard library returns an `Err` that panics in
/// `unwrap`). Detect wasm via cfg and fall back to a synthetic clock
/// derived from `Date.now()` via the `web_time` crate, which transparently
/// uses the appropriate API for each platform. We avoid taking a direct
/// `js-sys` dependency in the core `btp` crate (which would force every
/// downstream consumer to link wasm-bindgen); instead, on wasm we return
/// a constant 0 and rely on consumers (e.g. `btplib-js`) to supply the
/// real timestamp via `Document::build_with_timestamp` — see issue tracker.
///
/// The constant-0 fallback is safe because the `created_unix` field is
/// metadata, not load-bearing for signature verification: a verifier
/// checks the signature over the canonical manifest, which includes
/// the timestamp the signer chose; the field is not compared against
/// any external clock.
pub fn now_unix() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
    #[cfg(target_arch = "wasm32")]
    {
        // The js binding (`btplib-js`) sets `BTP_JS_TIMESTAMP` via a
        // static AtomicU64 before calling into Document::build, so the
        // manifest carries a meaningful timestamp instead of 0.
        crate::wasm_clock::current()
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
mod tests {
    use super::*;

    fn fixed_root() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    fn keys_fn(id: &str) -> Option<[u8; 32]> {
        if id == "kid-1" {
            Some(fixed_root())
        } else {
            None
        }
    }

    #[test]
    fn issue_and_verify() {
        let root = fixed_root();
        let cap = Capability::issue(
            "kid-1",
            &root,
            vec![
                Caveat::PathPrefix {
                    prefix: "/blog/".into(),
                },
                Caveat::Before {
                    unix_secs: u64::MAX,
                },
            ],
        )
        .unwrap();
        let v = CapVerifier {
            root_keys: &keys_fn,
        };
        let ctx = ReqCtx {
            method: 1,
            path: "/blog/post-1.btp",
            audience: "*",
            now_unix_secs: 1_000,
        };
        v.verify(&cap, &ctx).unwrap();
    }

    #[test]
    fn path_prefix_enforced() {
        let root = fixed_root();
        let cap = Capability::issue(
            "kid-1",
            &root,
            vec![Caveat::PathPrefix {
                prefix: "/blog/".into(),
            }],
        )
        .unwrap();
        let v = CapVerifier {
            root_keys: &keys_fn,
        };
        let ctx = ReqCtx {
            method: 1,
            path: "/admin",
            audience: "*",
            now_unix_secs: 1,
        };
        assert!(v.verify(&cap, &ctx).is_err());
    }

    #[test]
    fn attenuation_preserves_validity() {
        let root = fixed_root();
        let cap = Capability::issue(
            "kid-1",
            &root,
            vec![Caveat::PathPrefix { prefix: "/".into() }],
        )
        .unwrap();
        let attenuated = cap
            .attenuate(Caveat::PathPrefix {
                prefix: "/docs/".into(),
            })
            .unwrap();
        let v = CapVerifier {
            root_keys: &keys_fn,
        };
        let ok_ctx = ReqCtx {
            method: 1,
            path: "/docs/x.btp",
            audience: "*",
            now_unix_secs: 1,
        };
        let bad_ctx = ReqCtx {
            method: 1,
            path: "/elsewhere",
            audience: "*",
            now_unix_secs: 1,
        };
        v.verify(&attenuated, &ok_ctx).unwrap();
        assert!(v.verify(&attenuated, &bad_ctx).is_err());
    }

    #[test]
    fn tampering_breaks_tag() {
        let root = fixed_root();
        let mut cap = Capability::issue(
            "kid-1",
            &root,
            vec![Caveat::PathPrefix {
                prefix: "/blog/".into(),
            }],
        )
        .unwrap();
        // Tamper with the caveat without recomputing the tag.
        cap.caveats[0] = Caveat::PathPrefix {
            prefix: "/admin/".into(),
        };
        let v = CapVerifier {
            root_keys: &keys_fn,
        };
        let ctx = ReqCtx {
            method: 1,
            path: "/admin/x",
            audience: "*",
            now_unix_secs: 1,
        };
        assert!(v.verify(&cap, &ctx).is_err());
    }

    #[test]
    fn mac_uses_server_canonical_not_wire_bytes() {
        // Audit finding LOW-4 asked whether the MAC chain
        // computation is vulnerable to non-canonical CBOR encodings.
        // It isn't: verify() re-encodes each caveat from the decoded
        // struct via ciborium, then HMACs that re-encoding. The
        // attacker-supplied bytes never reach the MAC.
        //
        // This test proves the property by round-tripping: encode a
        // capability, decode it, re-encode, and confirm verify()
        // accepts the round-tripped form. If the MAC were tied to
        // the original byte form, the round-trip would fail.
        let root = fixed_root();
        let cap = Capability::issue(
            "kid-1",
            &root,
            vec![
                Caveat::PathPrefix {
                    prefix: "/blog/".into(),
                },
                Caveat::Before {
                    unix_secs: 1_000_000_000,
                },
                Caveat::Nonce { nonce: [0x42; 16] },
            ],
        )
        .unwrap();

        // Encode the whole capability, decode, re-encode.
        let mut wire1 = Vec::new();
        ciborium::ser::into_writer(&cap, &mut wire1).unwrap();
        let cap2: Capability = ciborium::de::from_reader(wire1.as_slice()).unwrap();
        let mut wire2 = Vec::new();
        ciborium::ser::into_writer(&cap2, &mut wire2).unwrap();
        // ciborium's encoding is deterministic for our types: wire1 == wire2.
        assert_eq!(
            wire1, wire2,
            "ciborium encoding of Capability must be deterministic for canonical MAC"
        );

        // Verifier accepts the round-tripped capability.
        let v = CapVerifier {
            root_keys: &keys_fn,
        };
        let ctx = ReqCtx {
            method: 1,
            path: "/blog/x",
            audience: "*",
            now_unix_secs: 1,
        };
        v.verify(&cap2, &ctx)
            .expect("round-tripped capability must verify");
    }

    #[test]
    fn canonical_caveat_bytes_is_deterministic_per_variant() {
        // Closes audit LOW-4 in test form: every Caveat variant
        // encodes to the same bytes on repeated calls, and decode→
        // re-encode round-trips canonically. This pins the property
        // that the cap-MAC chain rests on.
        let cases = vec![
            Caveat::PathPrefix {
                prefix: "/a/b".into(),
            },
            Caveat::Before {
                unix_secs: 1_700_000_000,
            },
            Caveat::After { unix_secs: 0 },
            Caveat::Audience {
                id: "deadbeef".into(),
            },
            Caveat::Methods {
                allow: vec![1, 2, 3],
            },
            Caveat::Nonce { nonce: [0xAB; 16] },
            Caveat::MaxBytes { bytes: 65536 },
        ];
        for c in &cases {
            let e1 = canonical_caveat_bytes(c).unwrap();
            let e2 = canonical_caveat_bytes(c).unwrap();
            assert_eq!(e1, e2, "encoding must be idempotent for {c:?}");
            let decoded: Caveat = ciborium::de::from_reader(e1.as_slice()).unwrap();
            let e3 = canonical_caveat_bytes(&decoded).unwrap();
            assert_eq!(e1, e3, "encode(decode(encode(c))) != encode(c) for {c:?}");
        }
    }
}
