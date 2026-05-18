//! DNS BTP resource record.
//!
//! BTP origins are advertised in DNS using a private-use RR type
//! (provisionally `TYPE65500` until IANA assignment). The RDATA carries:
//!
//! ```text
//!   ┌─────────────────────┬───────────────────┬───────────────────────────┐
//!   │  port (u16 BE)      │  fpr_len (u8)     │   origin_fingerprint…     │
//!   │   2 bytes           │   1 byte          │   `fpr_len` bytes (32)    │
//!   ├─────────────────────┼───────────────────┴───────────────────────────┤
//!   │  host_len (u8)      │   target_host (ASCII, no trailing dot) …      │
//!   └─────────────────────┴───────────────────────────────────────────────┘
//! ```
//!
//! The `origin_fingerprint` is the BLAKE3-256 fingerprint of the
//! authoritative ML-DSA-87 public key (the value returned by
//! [`crate::crypto::PublicKey::fingerprint`]). Clients MUST verify that
//! every fetched `.btp` document carries an `author` whose fingerprint
//! equals this value, and that this value appears in a trusted Key
//! Transparency Log inclusion proof. Without both checks DNS is just a
//! routing hint, not an identity claim.
//!
//! ## Resolution algorithm
//!
//! ```text
//!   resolve(name) -> Endpoint:
//!     rrs = dns_query(name, TYPE_BTP)
//!     if rrs.is_empty(): return error "no BTP origin for name"
//!     rr  = rrs.first()                    # multi-answer policy is out of scope
//!     return Endpoint {
//!       host:        rr.target_host,
//!       port:        rr.port,
//!       fingerprint: rr.origin_fingerprint,
//!     }
//! ```
//!
//! The resolver itself is parametric over a [`Resolver`] trait so it can
//! be backed by:
//! - a real DNS stub (production)
//! - a static in-memory map (tests, isolated networks)
//! - a hosts-file-style override (development)
//!
//! Only the static map is implemented in-tree; a real-DNS adapter is a
//! thin wrapper to be added when a DNS library lands in the workspace.

use crate::crypto::Digest;
use crate::{Error, Result};
use std::collections::HashMap;
use std::sync::RwLock;

/// IANA-pending RR type. Use a private-use code (RFC 6895 §3.1) until
/// assigned.
pub const RR_TYPE_BTP: u16 = 65_500;

/// Resolved endpoint for a BTP origin name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// BLAKE3 fingerprint of the authoritative ML-DSA-87 public key.
    pub fingerprint: Digest,
}

impl Endpoint {
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Encode a BTP RR's RDATA. See module docs for the wire format.
pub fn encode_rdata(ep: &Endpoint) -> Result<Vec<u8>> {
    let host = ep.host.as_bytes();
    if host.is_empty() || host.len() > 255 {
        return Err(Error::Protocol("dns: host length out of range"));
    }
    if !host.iter().all(|&b| b.is_ascii() && b != 0 && b != b' ') {
        return Err(Error::Protocol("dns: host contains illegal bytes"));
    }
    let mut out = Vec::with_capacity(2 + 1 + 32 + 1 + host.len());
    out.extend_from_slice(&ep.port.to_be_bytes());
    out.push(32); // fpr_len: BLAKE3 is 32 bytes, fixed.
    out.extend_from_slice(&ep.fingerprint.0);
    // host.len() ≤ 255 enforced above; the conversion is total.
    out.push(u8::try_from(host.len()).expect("host length bounded above"));
    out.extend_from_slice(host);
    Ok(out)
}

/// Decode a BTP RR's RDATA. Strict: every byte must be consumed.
pub fn decode_rdata(data: &[u8]) -> Result<Endpoint> {
    if data.len() < 2 + 1 + 32 + 1 {
        return Err(Error::Protocol("dns: rdata too short"));
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let fpr_len = data[2] as usize;
    if fpr_len != 32 {
        return Err(Error::Protocol("dns: fingerprint must be 32 bytes"));
    }
    let mut fpr = [0u8; 32];
    fpr.copy_from_slice(&data[3..3 + 32]);
    let host_len_off = 3 + 32;
    let host_len = data[host_len_off] as usize;
    let host_off = host_len_off + 1;
    if data.len() != host_off + host_len {
        return Err(Error::Protocol(
            "dns: rdata length mismatch (trailing bytes)",
        ));
    }
    let host_bytes = &data[host_off..host_off + host_len];
    if host_bytes.is_empty() {
        return Err(Error::Protocol("dns: host length must be > 0"));
    }
    if !host_bytes
        .iter()
        .all(|&b| b.is_ascii() && b != 0 && b != b' ')
    {
        return Err(Error::Protocol("dns: host contains illegal bytes"));
    }
    let host = std::str::from_utf8(host_bytes)
        .map_err(|_| Error::Protocol("dns: host not utf-8"))?
        .to_string();
    Ok(Endpoint {
        host,
        port,
        fingerprint: Digest(fpr),
    })
}

/// A pluggable DNS resolver. Production wires this to a real DNS stub;
/// tests wire it to [`StaticResolver`].
pub trait Resolver: Send + Sync {
    /// Resolve a name to its BTP endpoint. Returns `Err` if no BTP RR
    /// exists for the name or if validation fails.
    fn resolve(&self, name: &str) -> Result<Endpoint>;
}

/// In-memory map for tests and isolated deployments.
#[derive(Default)]
pub struct StaticResolver {
    map: RwLock<HashMap<String, Endpoint>>,
}

impl StaticResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, name: impl Into<String>, ep: Endpoint) {
        self.map.write().expect("poisoned").insert(name.into(), ep);
    }
}

impl Resolver for StaticResolver {
    fn resolve(&self, name: &str) -> Result<Endpoint> {
        self.map
            .read()
            .expect("poisoned")
            .get(name)
            .cloned()
            .ok_or(Error::Protocol("dns: no BTP RR for name"))
    }
}

/// Parse a hostname-form authority into resolver input + optional explicit
/// port. `"example.btp"` → `("example.btp", None)`; `"example.btp:14438"` →
/// `("example.btp", Some(14438))`. Explicit ports override DNS.
pub fn split_authority(s: &str) -> (&str, Option<u16>) {
    match s.rsplit_once(':') {
        Some((host, port_s)) if port_s.chars().all(|c| c.is_ascii_digit()) => {
            (host, port_s.parse().ok())
        }
        _ => (s, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep() -> Endpoint {
        Endpoint {
            host: "example.btp".into(),
            port: 4434,
            fingerprint: Digest([7u8; 32]),
        }
    }

    #[test]
    fn rdata_round_trip() {
        let e = ep();
        let enc = encode_rdata(&e).unwrap();
        let dec = decode_rdata(&enc).unwrap();
        assert_eq!(dec, e);
    }

    #[test]
    fn rdata_rejects_truncated() {
        let enc = encode_rdata(&ep()).unwrap();
        for cut in 0..enc.len() {
            assert!(
                decode_rdata(&enc[..cut]).is_err(),
                "must reject truncation at {cut}"
            );
        }
    }

    #[test]
    fn rdata_rejects_trailing_bytes() {
        let mut enc = encode_rdata(&ep()).unwrap();
        enc.push(0);
        assert!(decode_rdata(&enc).is_err());
    }

    #[test]
    fn rdata_rejects_wrong_fpr_len() {
        let mut enc = encode_rdata(&ep()).unwrap();
        enc[2] = 16; // pretend the fingerprint is 16 bytes
        assert!(decode_rdata(&enc).is_err());
    }

    #[test]
    fn rdata_rejects_illegal_host_bytes() {
        let mut e = ep();
        e.host = "bad host".into(); // space is illegal
        assert!(encode_rdata(&e).is_err());
        let mut e = ep();
        e.host = "bad\0name".into();
        assert!(encode_rdata(&e).is_err());
    }

    #[test]
    fn rdata_rejects_empty_host_on_decode() {
        // Hand-craft RDATA with host_len=0 to bypass encode (which
        // rejects empty hosts at line 71). Decoder must also reject.
        // Layout: port(2) + fpr_len(1)=32 + fpr(32) + host_len(1)=0
        let mut data = vec![0; 2 + 1 + 32 + 1];
        data[0] = 0x38;
        data[1] = 0x46; // port = 0x3846
        data[2] = 32; // fpr_len
                      // bytes 3..35 are zero fingerprint
        data[35] = 0; // host_len = 0
        assert!(
            decode_rdata(&data).is_err(),
            "empty host must be rejected at decode"
        );
    }

    #[test]
    fn static_resolver_round_trip() {
        let r = StaticResolver::new();
        r.insert("example.btp", ep());
        assert_eq!(r.resolve("example.btp").unwrap(), ep());
        assert!(r.resolve("missing.btp").is_err());
    }

    #[test]
    fn split_authority_modes() {
        assert_eq!(split_authority("example.btp"), ("example.btp", None));
        assert_eq!(
            split_authority("example.btp:14438"),
            ("example.btp", Some(14438))
        );
        // IPv4 literals with port.
        assert_eq!(
            split_authority("127.0.0.1:14438"),
            ("127.0.0.1", Some(14438))
        );
        // No-port form.
        assert_eq!(split_authority("127.0.0.1"), ("127.0.0.1", None));
    }
}
