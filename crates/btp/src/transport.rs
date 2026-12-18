//! Transport abstraction.
//!
//! BTP is layered on top of Evelin (the post-quantum secure transport).
//! This module defines the `Transport` trait BTP needs from its
//! underlying transport, and provides a `Loopback` implementation for
//! tests and the bundled `echo` example.
//!
//! ## Required guarantees
//!
//! - **Confidentiality and integrity** of each packet under a fresh AEAD
//!   key derived from a hybrid KEM exchange (ML-KEM-1024 + classical).
//! - **Replay protection** via a sliding-window sequence-number filter.
//! - **Stream multiplexing** with independent ordering per stream.
//! - **0-RTT support is OPTIONAL** and disabled by default.
//!
//! Evelin already provides these. The trait here is intentionally small so
//! it can be implemented by a test loopback as well.

use crate::stream::StreamId;
use crate::Result;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Send/receive primitives BTP needs from its transport.
pub trait Transport: Send + Sync {
    /// Send a frame payload on a stream. Bytes are already CBOR-encoded
    /// frames; transport adds confidentiality, integrity, ordering.
    fn send(&self, stream: StreamId, bytes: &[u8]) -> Result<()>;

    /// Block until a frame is available. Returns the stream and payload.
    fn recv(&self) -> Result<(StreamId, Vec<u8>)>;
}

type FrameQueue = Arc<Mutex<VecDeque<(StreamId, Vec<u8>)>>>;

/// In-memory loopback transport — two ends that swap sender/receiver.
/// Useful for tests and examples; **not** a substitute for Evelin.
pub struct Loopback {
    tx: FrameQueue, // we write here
    rx: FrameQueue, // we read here
}

impl Loopback {
    pub fn pair() -> (Self, Self) {
        let a_to_b = Arc::new(Mutex::new(VecDeque::new()));
        let b_to_a = Arc::new(Mutex::new(VecDeque::new()));
        let a = Loopback {
            tx: a_to_b.clone(),
            rx: b_to_a.clone(),
        };
        let b = Loopback {
            tx: b_to_a,
            rx: a_to_b,
        };
        (a, b)
    }
}

impl Transport for Loopback {
    fn send(&self, stream: StreamId, bytes: &[u8]) -> Result<()> {
        self.tx
            .lock()
            .expect("poisoned")
            .push_back((stream, bytes.to_vec()));
        Ok(())
    }

    fn recv(&self) -> Result<(StreamId, Vec<u8>)> {
        // Busy-poll for simplicity. Real impls use a notify primitive.
        loop {
            if let Some(item) = self.rx.lock().expect("poisoned").pop_front() {
                return Ok(item);
            }
            std::thread::yield_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::StreamId;

    #[test]
    fn loopback_round_trips() {
        let (a, b) = Loopback::pair();
        a.send(StreamId(0), b"hello").unwrap();
        let (sid, bytes) = b.recv().unwrap();
        assert_eq!(sid, StreamId(0));
        assert_eq!(&bytes, b"hello");
    }
}

// ============================================================================
// TCP transport — real network code
// ============================================================================
//
// Wire format (one frame, length-prefixed, big-endian throughout):
//
//   ┌───────────────────────┬───────────────────┬──────────────────┐
//   │ stream_id   (u64 BE)  │  length (u32 BE)  │   payload …      │
//   │  8 bytes              │   4 bytes         │   `length` bytes │
//   └───────────────────────┴───────────────────┴──────────────────┘
//
// `payload` is the already-encoded BTP Frame (CBOR). This is the bare wire
// transport — confidentiality, integrity, and replay protection are the
// responsibility of the secure-transport layer that will wrap this in the
// production stack (BTP rides on top of a PQ-secure transport).
//
// **Hard limit** on frame size: 16 MiB. Anything larger is a protocol error
// (frames are bounded by application convention; see SPEC §6).

use std::io::{Read, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream, ToSocketAddrs};
use std::sync::Mutex as StdMutex;

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// A real network transport over TCP. Each `TcpTransport` wraps a single
/// connected `TcpStream`. The send and recv halves are independently locked
/// so `send` and `recv` can be called concurrently from different threads.
pub struct TcpTransport {
    writer: StdMutex<TcpStream>,
    reader: StdMutex<TcpStream>,
}

impl TcpTransport {
    /// Dial a peer.
    pub fn connect<A: ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        let s = TcpStream::connect(addr)?;
        // TCP_NODELAY: avoid Nagle delays for small request/response traffic.
        s.set_nodelay(true)?;
        Self::from_stream(s)
    }

    /// Wrap an already-accepted `TcpStream` (server side).
    pub fn from_stream(s: TcpStream) -> std::io::Result<Self> {
        s.set_nodelay(true)?;
        let writer = s.try_clone()?;
        Ok(Self {
            writer: StdMutex::new(writer),
            reader: StdMutex::new(s),
        })
    }
}

impl Transport for TcpTransport {
    fn send(&self, stream: StreamId, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(crate::Error::Protocol("frame exceeds MAX_FRAME_BYTES"));
        }
        let mut header = [0u8; 12];
        header[..8].copy_from_slice(&stream.0.to_be_bytes());
        header[8..].copy_from_slice(
            &u32::try_from(bytes.len())
                .expect("bounded by MAX_FRAME_BYTES")
                .to_be_bytes(),
        );
        let mut w = self.writer.lock().expect("poisoned");
        w.write_all(&header)
            .map_err(|_| crate::Error::Protocol("tcp write failed"))?;
        w.write_all(bytes)
            .map_err(|_| crate::Error::Protocol("tcp write failed"))?;
        w.flush()
            .map_err(|_| crate::Error::Protocol("tcp flush failed"))?;
        Ok(())
    }

    fn recv(&self) -> Result<(StreamId, Vec<u8>)> {
        let mut r = self.reader.lock().expect("poisoned");
        let mut header = [0u8; 12];
        r.read_exact(&mut header)
            .map_err(|_| crate::Error::Protocol("tcp read failed"))?;
        let sid_bytes: [u8; 8] = header[..8].try_into().expect("slice 8");
        let len_bytes: [u8; 4] = header[8..].try_into().expect("slice 4");
        let sid = u64::from_be_bytes(sid_bytes);
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > MAX_FRAME_BYTES {
            return Err(crate::Error::Protocol("frame exceeds MAX_FRAME_BYTES"));
        }
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)
            .map_err(|_| crate::Error::Protocol("tcp read failed"))?;
        Ok((StreamId(sid), buf))
    }
}

/// Thin wrapper around `std::net::TcpListener` returning `TcpTransport`s.
pub struct TcpListener {
    inner: StdTcpListener,
}

impl TcpListener {
    pub fn bind<A: ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        Ok(Self {
            inner: StdTcpListener::bind(addr)?,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    /// Block waiting for the next connection.
    pub fn accept(&self) -> std::io::Result<(TcpTransport, std::net::SocketAddr)> {
        let (s, peer) = self.inner.accept()?;
        Ok((TcpTransport::from_stream(s)?, peer))
    }
}

#[cfg(test)]
mod tcp_tests {
    use super::*;
    use crate::stream::StreamId;

    #[test]
    fn tcp_round_trip_over_real_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Server thread: accept one connection, echo one frame back.
        let server = std::thread::spawn(move || {
            let (t, _peer) = listener.accept().unwrap();
            let (sid, payload) = t.recv().unwrap();
            t.send(sid, &payload).unwrap();
        });

        let client = TcpTransport::connect(addr).unwrap();
        client.send(StreamId(7), b"berkeley-over-the-wire").unwrap();
        let (sid, payload) = client.recv().unwrap();
        assert_eq!(sid, StreamId(7));
        assert_eq!(&payload, b"berkeley-over-the-wire");
        server.join().unwrap();
    }

    #[test]
    fn tcp_rejects_oversize_frame_header() {
        // Verify the 16 MiB cap is honored on send.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let client = TcpTransport::connect(addr).unwrap();
        let big = vec![0u8; MAX_FRAME_BYTES + 1];
        let err = client.send(StreamId(0), &big);
        assert!(err.is_err());
    }
}
