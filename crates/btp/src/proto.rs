//! High-level BTP protocol: request/response semantics over a transport.
//!
//! This module wires `frame`, `stream`, and `transport` together into
//! something callable from application code. It's deliberately small —
//! BTP's spec is the protocol; this module is the reference glue.
//!
//! ## Client side
//! ```ignore
//! use btp::proto::Client;
//! let client = Client::new(transport);
//! let response = client.get("/index.btp", None)?;
//! ```
//!
//! ## Server side
//! ```ignore
//! use btp::proto::Server;
//! let server = Server::new(transport, handler);
//! server.run()?;
//! ```

use crate::frame::{Frame, Method, Status};
use crate::stream::{Allocator, Role, StreamId};
use crate::transport::Transport;
use crate::{crypto::Digest, Error, Result};
use std::sync::Mutex;

/// Application-side response handed to the client.
#[derive(Clone, Debug)]
pub struct Response {
    pub status: Status,
    pub content_digest: Option<Digest>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// BTP client. Owns one connection (one transport).
pub struct Client<T: Transport> {
    transport: T,
    alloc: Mutex<Allocator>,
    trust: Option<crate::trust::TrustPolicy>,
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            alloc: Mutex::new(Allocator::new(Role::Client)),
            trust: None,
        }
    }

    /// Construct a `Client` that gates accepted responses on a
    /// [`TrustPolicy`](crate::trust::TrustPolicy). Documents whose author isn't anchored, or
    /// whose embedded signature fails to verify, are rejected before
    /// the body is exposed to the caller via [`Self::get_trusted`].
    pub fn with_trust(transport: T, trust: crate::trust::TrustPolicy) -> Self {
        Self {
            transport,
            alloc: Mutex::new(Allocator::new(Role::Client)),
            trust: Some(trust),
        }
    }

    /// Like [`Self::get`] but additionally:
    ///   1. Decodes the response body as a `.btp` Document.
    ///   2. Verifies the document's signature.
    ///   3. Looks up the author fingerprint in the trust policy.
    ///
    /// Returns the decoded Document so callers can render block-by-block.
    pub fn get_trusted(
        &self,
        path: &str,
        capability: Option<Digest>,
    ) -> Result<crate::doc::Document> {
        let trust = self
            .trust
            .as_ref()
            .ok_or(Error::Protocol("client: no trust policy installed"))?;
        let resp = self.get(path, capability)?;
        let doc = crate::doc::Document::decode(&resp.body)?;
        doc.verify()?;
        trust.check_author(&doc.manifest.author)?;
        Ok(doc)
    }

    /// Issue a GET request and read the response body fully.
    pub fn get(&self, path: &str, capability: Option<Digest>) -> Result<Response> {
        let sid = self.alloc.lock().expect("poisoned").next_bidi();
        // Send REQUEST.
        let req = Frame::Request {
            method: Method::Get,
            path: path.to_string(),
            capability,
            if_none_match: None,
        };
        let mut buf = Vec::new();
        req.encode(&mut buf)?;
        self.transport.send(sid, &buf)?;

        // Read RESPONSE header.
        let mut status = None;
        let mut content_digest = None;
        let mut content_type = None;
        let mut body: Vec<u8> = Vec::new();

        loop {
            let (got_sid, bytes) = self.transport.recv()?;
            if got_sid != sid {
                // In a real impl we'd dispatch to other streams. For our
                // single-request demo we treat this as a violation.
                return Err(Error::Protocol("frame on unexpected stream"));
            }
            let (frame, _) = Frame::decode(&bytes)?;
            match frame {
                Frame::Response {
                    status: s,
                    content_digest: d,
                    content_type: ct,
                    ..
                } => {
                    status = Some(s);
                    content_digest = d;
                    content_type = ct;
                }
                Frame::Data { payload, fin } => {
                    body.extend_from_slice(&payload);
                    if fin {
                        break;
                    }
                }
                Frame::Close {
                    reason_code,
                    message,
                } => {
                    return Err(Error::Protocol(Box::leak(
                        format!("server closed: {reason_code} {message}").into_boxed_str(),
                    )));
                }
                other => {
                    return Err(Error::Protocol(Box::leak(
                        format!("unexpected frame: {:?}", other.type_tag()).into_boxed_str(),
                    )));
                }
            }
        }

        // Verify content digest if asserted.
        if let Some(want) = content_digest {
            let got = Digest::of(&body);
            if got != want {
                return Err(Error::DigestMismatch {
                    expected: want.hex(),
                    got: got.hex(),
                });
            }
        }

        Ok(Response {
            status: status.ok_or(Error::Protocol("no RESPONSE frame"))?,
            content_digest,
            content_type,
            body,
        })
    }
    /// Send a CLOSE frame on a fresh stream and forget the transport.
    /// Use this for graceful shutdown — the peer learns we are done.
    pub fn close(&self, reason_code: u16, message: &str) -> Result<()> {
        let sid = self.alloc.lock().expect("poisoned").next_uni();
        let f = Frame::Close {
            reason_code,
            message: message.to_string(),
        };
        let mut buf = Vec::new();
        f.encode(&mut buf)?;
        self.transport.send(sid, &buf)
    }

    /// Send a PING with a 16-byte random nonce, await the echoed nonce on
    /// the same stream. Returns the round-trip duration. Useful for
    /// liveness and as a keepalive driver.
    pub fn ping(&self) -> Result<std::time::Duration> {
        use rand::RngCore;
        let mut nonce = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let sid = self.alloc.lock().expect("poisoned").next_bidi();

        let f = Frame::Ping {
            nonce: nonce.clone(),
        };
        let mut buf = Vec::new();
        f.encode(&mut buf)?;
        let start = std::time::Instant::now();
        self.transport.send(sid, &buf)?;

        let (got_sid, bytes) = self.transport.recv()?;
        if got_sid != sid {
            return Err(Error::Protocol("ping: frame on wrong stream"));
        }
        let (frame, _) = Frame::decode(&bytes)?;
        match frame {
            Frame::Ping { nonce: echoed } if echoed == nonce => Ok(start.elapsed()),
            Frame::Ping { .. } => Err(Error::Protocol("ping: nonce mismatch")),
            _ => Err(Error::Protocol("ping: expected PING reply")),
        }
    }
}
pub type HandlerFn =
    Box<dyn Fn(&str) -> core::result::Result<(String, Vec<u8>), Status> + Send + Sync>;

/// Minimal BTP server. Single-threaded request loop; one transport per peer.
pub struct Server<T: Transport> {
    transport: T,
    handler: HandlerFn,
}

impl<T: Transport> Server<T> {
    pub fn new(transport: T, handler: HandlerFn) -> Self {
        Self { transport, handler }
    }

    /// Process exactly one request/response exchange. Returns when the
    /// stream's response is fully sent. Real servers spawn a task per
    /// stream; this method is for tests and the echo example.
    pub fn serve_once(&self) -> Result<()> {
        let (sid, bytes) = self.transport.recv()?;
        let (frame, _) = Frame::decode(&bytes)?;
        match frame {
            Frame::Request { method, path, .. } => {
                if method != Method::Get {
                    return self.send_status(sid, Status::NotImplemented);
                }
                self.handle_get(sid, &path)
            }
            Frame::Ping { nonce } => {
                // Echo the nonce on the same stream — RFC 9000-style.
                let reply = Frame::Ping { nonce };
                let mut buf = Vec::new();
                reply.encode(&mut buf)?;
                self.transport.send(sid, &buf)
            }
            Frame::Close {
                reason_code,
                message,
            } => {
                // Peer-initiated close. Bubble up as a typed error so the
                // outer connection loop can exit.
                Err(Error::Protocol(Box::leak(
                    format!("peer closed: {reason_code} {message}").into_boxed_str(),
                )))
            }
            other => Err(Error::Protocol(Box::leak(
                format!("unexpected frame on server: {:?}", other.type_tag()).into_boxed_str(),
            ))),
        }
    }

    fn handle_get(&self, sid: StreamId, path: &str) -> Result<()> {
        match (self.handler)(path) {
            Ok((ctype, body)) => {
                let digest = Digest::of(&body);
                let resp = Frame::Response {
                    status: Status::Ok,
                    content_digest: Some(digest),
                    content_type: Some(ctype),
                    length: Some(body.len() as u64),
                };
                let mut buf = Vec::new();
                resp.encode(&mut buf)?;
                self.transport.send(sid, &buf)?;

                // Chunk the body to demonstrate DATA framing.
                let chunk = 4096usize.min(body.len().max(1));
                let mut i = 0;
                while i < body.len() {
                    let end = (i + chunk).min(body.len());
                    let fin = end == body.len();
                    let f = Frame::Data {
                        payload: body[i..end].to_vec(),
                        fin,
                    };
                    let mut b = Vec::new();
                    f.encode(&mut b)?;
                    self.transport.send(sid, &b)?;
                    i = end;
                }
                // Empty body case — send FIN explicitly.
                if body.is_empty() {
                    let f = Frame::Data {
                        payload: vec![],
                        fin: true,
                    };
                    let mut b = Vec::new();
                    f.encode(&mut b)?;
                    self.transport.send(sid, &b)?;
                }
                Ok(())
            }
            Err(status) => self.send_status(sid, status),
        }
    }

    fn send_status(&self, sid: StreamId, status: Status) -> Result<()> {
        let resp = Frame::Response {
            status,
            content_digest: None,
            content_type: None,
            length: Some(0),
        };
        let fin = Frame::Data {
            payload: vec![],
            fin: true,
        };
        let mut buf = Vec::new();
        resp.encode(&mut buf)?;
        self.transport.send(sid, &buf)?;
        let mut buf = Vec::new();
        fin.encode(&mut buf)?;
        self.transport.send(sid, &buf)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Loopback;

    #[test]
    fn echo_round_trip() {
        let (a, b) = Loopback::pair();
        let handler: HandlerFn = Box::new(|path: &str| {
            if path == "/hello" {
                Ok(("text/plain".to_string(), b"hello from btp".to_vec()))
            } else {
                Err(Status::NotFound)
            }
        });
        let server = Server::new(b, handler);

        let server_thread = std::thread::spawn(move || {
            server.serve_once().unwrap();
        });

        let client = Client::new(a);
        let resp = client.get("/hello", None).unwrap();
        assert_eq!(resp.status, Status::Ok);
        assert_eq!(resp.body, b"hello from btp");
        assert_eq!(resp.content_type.as_deref(), Some("text/plain"));

        server_thread.join().unwrap();
    }

    #[test]
    fn not_found_status() {
        let (a, b) = Loopback::pair();
        let handler: HandlerFn = Box::new(|_: &str| Err(Status::NotFound));
        let server = Server::new(b, handler);

        let st = std::thread::spawn(move || server.serve_once().unwrap());
        let client = Client::new(a);
        let resp = client.get("/missing", None).unwrap();
        assert_eq!(resp.status, Status::NotFound);
        st.join().unwrap();
    }

    #[test]
    fn ping_round_trip() {
        let (a, b) = Loopback::pair();
        let server = Server::new(b, Box::new(|_: &str| Err(Status::NotFound)));
        let st = std::thread::spawn(move || server.serve_once().unwrap());
        let client = Client::new(a);
        let rtt = client.ping().expect("ping must round-trip");
        // Loopback RTT is microseconds; just confirm it returned something
        // reasonable (i.e., not zero, not absurd).
        assert!(rtt.as_nanos() > 0);
        assert!(rtt.as_secs() < 5);
        st.join().unwrap();
    }

    #[test]
    fn server_observes_peer_close() {
        let (a, b) = Loopback::pair();
        let server = Server::new(b, Box::new(|_: &str| Err(Status::NotFound)));
        let st = std::thread::spawn(move || server.serve_once());
        let client = Client::new(a);
        client.close(0, "client done").unwrap();
        let r = st.join().unwrap();
        match r {
            Err(Error::Protocol(s)) if s.contains("peer closed") => {}
            other => panic!("expected peer-closed error, got {other:?}"),
        }
    }
}
