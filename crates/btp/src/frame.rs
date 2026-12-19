//! BTP frame types and on-the-wire codec.
//!
//! See `SPEC.md` §6 for the normative frame registry.

use crate::crypto::{Digest, Signature};
use crate::{varint, Error, Result};
use serde::{Deserialize, Serialize};

// Frame type discriminants (also serve as CLOSE reason codes' upper bits, see SPEC §6.5).
pub const TY_REQUEST: u8 = 0x01;
pub const TY_RESPONSE: u8 = 0x02;
pub const TY_DATA: u8 = 0x03;
pub const TY_SIGCHAIN: u8 = 0x04;
pub const TY_CLOSE: u8 = 0x05;
pub const TY_CAP_OFFER: u8 = 0x06;
pub const TY_PING: u8 = 0x07;
pub const TY_ATTENUATE: u8 = 0x08;

/// HTTP methods — explicit allowlist. No PATCH soup, no method tunneling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Method {
    Get = 0x01,
    Put = 0x02,
    Delete = 0x03,
    Submit = 0x04, // form-style POST replacement, idempotency-keyed
}

impl Method {
    pub fn from_u8(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(Self::Get),
            0x02 => Ok(Self::Put),
            0x03 => Ok(Self::Delete),
            0x04 => Ok(Self::Submit),
            _ => Err(Error::Protocol("unknown method")),
        }
    }
}

/// Fixed-enum response status. No string reasons on the wire — they belong in the doc.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum Status {
    Ok = 200,
    Created = 201,
    NoContent = 204,
    Redirect = 301,
    NotModified = 304,
    BadRequest = 400,
    Unauthorized = 401, // capability missing
    Forbidden = 403,    // capability rejected
    NotFound = 404,
    Gone = 410,
    PayloadTooLarge = 413,
    TooManyRequests = 429,
    ServerError = 500,
    NotImplemented = 501,
    Unavailable = 503,
    CapabilityRequired = 511,
}

impl Status {
    pub fn from_u16(v: u16) -> Result<Self> {
        Ok(match v {
            200 => Self::Ok,
            201 => Self::Created,
            204 => Self::NoContent,
            301 => Self::Redirect,
            304 => Self::NotModified,
            400 => Self::BadRequest,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            410 => Self::Gone,
            413 => Self::PayloadTooLarge,
            429 => Self::TooManyRequests,
            500 => Self::ServerError,
            501 => Self::NotImplemented,
            503 => Self::Unavailable,
            511 => Self::CapabilityRequired,
            _ => return Err(Error::Protocol("unknown status")),
        })
    }
}

/// The frames carried inside a stream. Wire encoding is a varint type tag
/// followed by a varint length prefix and then a CBOR body. Type-prefixed CBOR
/// is used because BTP's spec deliberately constrains the schema — clients
/// MUST reject unknown CBOR keys (canonical CBOR + closed schema).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Frame {
    Request {
        method: Method,
        path: String,
        capability: Option<Digest>, // BLAKE3 of the macaroon
        if_none_match: Option<Digest>,
    },
    Response {
        status: Status,
        content_digest: Option<Digest>,
        content_type: Option<String>,
        length: Option<u64>,
    },
    Data {
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
        fin: bool,
    },
    SigChain {
        signature: Signature,
        /// Transparency log inclusion proof (Merkle path), opaque to the
        /// protocol — verified by the client against a known log root.
        #[serde(with = "serde_bytes")]
        log_proof: Vec<u8>,
    },
    Close {
        reason_code: u16,
        message: String,
    },
    CapOffer {
        #[serde(with = "serde_bytes")]
        macaroon: Vec<u8>,
    },
    Ping {
        #[serde(with = "serde_bytes")]
        nonce: Vec<u8>,
    },
    Attenuate {
        original: Digest,
        #[serde(with = "serde_bytes")]
        attenuated: Vec<u8>,
    },
}

impl Frame {
    pub fn type_tag(&self) -> u8 {
        match self {
            Self::Request { .. } => TY_REQUEST,
            Self::Response { .. } => TY_RESPONSE,
            Self::Data { .. } => TY_DATA,
            Self::SigChain { .. } => TY_SIGCHAIN,
            Self::Close { .. } => TY_CLOSE,
            Self::CapOffer { .. } => TY_CAP_OFFER,
            Self::Ping { .. } => TY_PING,
            Self::Attenuate { .. } => TY_ATTENUATE,
        }
    }

    /// Encode into `out`. Format: `[type:u8][len:varint][cbor body]`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut body = Vec::new();
        ciborium::ser::into_writer(self, &mut body)?;
        out.push(self.type_tag());
        varint::encode(body.len() as u64, out)?;
        out.extend_from_slice(&body);
        Ok(())
    }

    /// Decode a single frame from the front of `buf`, returning the frame and
    /// the number of bytes consumed.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            return Err(Error::Underflow(1));
        }
        let ty = buf[0];
        let (len, ln) = varint::decode(&buf[1..])?;
        let header = 1 + ln;
        let len_usize =
            usize::try_from(len).map_err(|_| Error::Protocol("frame: length exceeds usize"))?;
        let total = header
            .checked_add(len_usize)
            .ok_or(Error::Protocol("frame: length+header overflow"))?;
        if buf.len() < total {
            return Err(Error::Underflow(total));
        }
        let body = &buf[header..total];
        let frame: Frame = ciborium::de::from_reader(body)?;
        if frame.type_tag() != ty {
            return Err(Error::Protocol("type tag mismatch"));
        }
        Ok((frame, total))
    }
}

#[cfg(all(test, feature = "dev-ed25519"))]
mod tests {
    use super::*;
    use crate::crypto::{ClassicalEd25519, Signer};

    #[test]
    fn round_trip_request() {
        let f = Frame::Request {
            method: Method::Get,
            path: "/index.btp".to_string(),
            capability: None,
            if_none_match: None,
        };
        let mut buf = Vec::new();
        f.encode(&mut buf).unwrap();
        let (g, n) = Frame::decode(&buf).unwrap();
        assert_eq!(n, buf.len());
        assert_eq!(g.type_tag(), TY_REQUEST);
        match g {
            Frame::Request { method, path, .. } => {
                assert_eq!(method, Method::Get);
                assert_eq!(path, "/index.btp");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn round_trip_response_with_digest() {
        let d = Digest::of(b"body");
        let f = Frame::Response {
            status: Status::Ok,
            content_digest: Some(d),
            content_type: Some("application/btp".into()),
            length: Some(123),
        };
        let mut buf = Vec::new();
        f.encode(&mut buf).unwrap();
        let (g, _) = Frame::decode(&buf).unwrap();
        match g {
            Frame::Response { content_digest, .. } => {
                assert_eq!(content_digest, Some(d));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn round_trip_sigchain() {
        let signer = ClassicalEd25519::generate();
        let sig = signer.sign(b"x");
        let f = Frame::SigChain {
            signature: sig,
            log_proof: vec![1, 2, 3, 4],
        };
        let mut buf = Vec::new();
        f.encode(&mut buf).unwrap();
        let (g, _) = Frame::decode(&buf).unwrap();
        assert!(matches!(g, Frame::SigChain { .. }));
    }
}

#[cfg(test)]
mod frame_decode_safety_tests {
    use super::*;

    /// Sprint 71 regression: an attacker frame declaring length
    /// greater than `usize::MAX` (only reachable on 32-bit targets via
    /// u64 > 2^32) must not silently truncate. Before the fix, the
    /// `header + len as usize` arithmetic would wrap and the
    /// subsequent `buf.len() < total` check would pass for the
    /// wrong size, exposing a deserialization-confusion attack.
    ///
    /// On 64-bit this specific input cannot trigger truncation (no
    /// u64 exceeds usize), but the test still exercises the new
    /// checked-conversion path: it forces the addition to overflow
    /// by constructing a frame whose declared length, plus the
    /// header, exceeds `usize::MAX`. We use a varint encoding that
    /// declares a length of `u64::MAX`, then assert decode returns
    /// Err rather than panicking or reading past the buffer.
    #[test]
    fn decode_rejects_oversize_length_field() {
        // Build a malicious frame manually: tag byte + varint(u64::MAX) + nothing.
        // varint encoding of u64::MAX is 10 bytes (7-bit groups).
        let mut buf = vec![0u8]; // tag = 0 (any tag, will fail type-check, but length check fires first)
                                 // Encode u64::MAX as a varint.
        let mut v = u64::MAX;
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
                buf.push(b);
            } else {
                buf.push(b);
                break;
            }
        }
        // The frame is incomplete (no body) but that's fine — the
        // length check must fire before we try to slice. Decode
        // MUST return Err, not panic.
        let result = Frame::decode(&buf);
        assert!(
            result.is_err(),
            "decode must reject oversize length field; got {result:?}"
        );
    }
}
