//! Post-quantum secure transport for BTP.
//!
//! Wraps any underlying byte-stream transport (currently [`TcpTransport`])
//! with:
//!
//! 1. An **ML-KEM-1024** key encapsulation handshake (FIPS 203) at
//!    connection setup, producing a 32-byte shared secret.
//! 2. **ChaCha20-Poly1305** AEAD for every frame after the handshake,
//!    with per-direction keys and explicit 64-bit sequence counters
//!    bound into the nonce to prevent replay and cross-direction reuse.
//!
//! This is the slot the **Evelin** crate plugs into. While Evelin is
//! being upstreamed into this workspace it is being held in a separate
//! repository; this module is a drop-in reference implementation using
//! the same primitives Evelin uses, so any BTP code calling
//! `PqTransport` will keep working when the swap happens.
//!
//! ## Wire layout (post-handshake)
//!
//! Each ciphertext record carries a length prefix from the inner
//! transport plus its own header:
//!
//! ```text
//! ┌─────────────────────┬────────────────────────────────────┐
//! │ stream_id  (u64 BE) │  ChaCha20-Poly1305 ciphertext …    │
//! │   8 bytes           │   (encrypted plaintext + 16-byte tag) │
//! └─────────────────────┴────────────────────────────────────┘
//! ```
//!
//! The sequence number is *implicit*: peers maintain monotonic counters
//! starting at 0 and use them to derive the nonce. The decryptor's
//! counter is updated only on successful authentication, so corrupted
//! or replayed records do not desynchronise the keystream.
//!
//! ## Handshake (client-initiated)
//!
//! ```text
//!   Client                              Server
//!   ──────                              ──────
//!   gen (dk, ek) ← ML-KEM-1024.KeyGen
//!   ──── ek (1568 B) ─────────────────►
//!                                       (ct, ss) ← Encapsulate(ek)
//!   ◄──── ct (1568 B) ─────────────────
//!   ss ← Decapsulate(dk, ct)
//!
//!   ──────────────────────────────────────────────────────────
//!   transcript = BLAKE3(ek || ct)
//!   k_c2s, k_s2c = HKDF(ss, transcript, "BTP/v1/pq-transport")
//! ```
//!
//! Key separation: client→server and server→client use different keys,
//! so nonce reuse is impossible across directions even with shared
//! counters. Counters are independent per direction.
//!
//! ## What this MODULE does NOT do
//!
//! - **Server authentication.** The KEM gives confidentiality and
//!   integrity for the channel but not identity. BTP application-level
//!   ML-DSA-87 signatures bind responses to a public key that the
//!   client must independently anchor via the Key Transparency Log
//!   ([`crate::ktlog`]). Without that anchor a passive eavesdropper
//!   cannot decrypt, but an active `MitM` can substitute its own KEM key.
//!   That's by design: identity belongs in the BTP layer, not here.
//! - **Forward secrecy across sessions.** Each connection uses a fresh
//!   ephemeral KEM keypair, so a compromise of long-term identity keys
//!   does not retroactively reveal traffic. There is no resumption
//!   ticket (deliberately — resumption is a privacy hazard).

use crate::stream::StreamId;
use crate::transport::{TcpTransport, Transport};
use crate::{Error, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key as AeadKey, Nonce,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    EncodedSizeUser, KemCore, MlKem1024,
};
use rand::rngs::OsRng;
use std::sync::Mutex;

/// Domain-separation context for HKDF-style key derivation.
const KDF_CONTEXT: &[u8] = b"BTP/v1/pq-transport";
const ROLE_C2S: &[u8] = b"c2s";
const ROLE_S2C: &[u8] = b"s2c";

// FIPS 203 sizes for ML-KEM-1024.
const EK_BYTES: usize = 1568;
const CT_BYTES: usize = 1568;
const SS_BYTES: usize = 32;

/// A PQ-secured transport. Implements [`Transport`] so it slots in
/// anywhere a [`Loopback`](crate::transport::Loopback) or
/// [`TcpTransport`] would.
pub struct PqTransport {
    inner: TcpTransport,
    /// AEAD key for traffic this peer sends.
    send_aead: ChaCha20Poly1305,
    /// AEAD key for traffic this peer receives.
    recv_aead: ChaCha20Poly1305,
    /// Direction byte mixed into outbound nonces (`DIR_C2S` on client, `DIR_S2C` on server).
    send_dir: u8,
    /// Direction byte mixed into inbound nonces.
    recv_dir: u8,
    /// Outbound sequence counter (monotonic, never reused for this key).
    send_seq: Mutex<u64>,
    /// Inbound sequence counter — tracks the highest valid sequence seen.
    recv_seq: Mutex<u64>,
}

impl PqTransport {
    /// Dial a peer with no origin-name binding. Equivalent to
    /// `connect_with_origin(addr, "")`. Suitable for local/dev use only;
    /// production callers SHOULD use [`Self::connect_with_origin`] so the
    /// handshake transcript is bound to the expected origin name.
    pub fn connect<A: std::net::ToSocketAddrs>(addr: A) -> Result<Self> {
        Self::connect_with_origin(addr, "")
    }

    /// Dial a peer and complete the PQ handshake, binding `origin_name`
    /// into the handshake transcript. The server side MUST present the
    /// same origin name during its handshake or both sides will derive
    /// different AEAD keys and the first authenticated record will fail.
    ///
    /// This closes audit MEDIUM-3: without origin-name binding, a
    /// captured handshake transcript could in principle be replayed
    /// against a different origin sharing infrastructure (same KEM keys
    /// fronted by multiple names). Binding the name makes the transcript
    /// non-portable.
    pub fn connect_with_origin<A: std::net::ToSocketAddrs>(
        addr: A,
        origin_name: &str,
    ) -> Result<Self> {
        let tcp =
            TcpTransport::connect(addr).map_err(|_| Error::Protocol("pq: tcp connect failed"))?;
        Self::client_handshake(tcp, origin_name)
    }

    /// Server side: accept a connection that did NOT bind an origin name.
    /// Equivalent to `accept_with_origin(tcp, "")`.
    pub fn accept(tcp: TcpTransport) -> Result<Self> {
        Self::accept_with_origin(tcp, "")
    }

    /// Server side: accept a connection and require the client to have
    /// bound the same `origin_name`. If the names disagree, the AEAD
    /// keys mismatch and the connection fails authentication.
    pub fn accept_with_origin(tcp: TcpTransport, origin_name: &str) -> Result<Self> {
        Self::server_handshake(tcp, origin_name)
    }

    fn client_handshake(tcp: TcpTransport, origin_name: &str) -> Result<Self> {
        let mut rng = OsRng;
        let (dk, ek) = MlKem1024::generate(&mut rng);

        // 0. Announce origin name on stream 0 first. The bytes are
        //    plaintext on the wire (an attacker can observe which origin
        //    you're connecting to via SNI-equivalent here), but they're
        //    bound into the transcript so substitution breaks AEAD.
        let on_bytes = origin_name.as_bytes();
        let on_len = u8::try_from(on_bytes.len())
            .map_err(|_| Error::Protocol("pq: origin_name too long (max 255 B)"))?;
        let mut hello = Vec::with_capacity(1 + on_bytes.len());
        hello.push(on_len);
        hello.extend_from_slice(on_bytes);
        tcp.send(StreamId(0), &hello)?;

        // 1. Send ek to the server on stream 0 (handshake stream).
        let ek_bytes = ek.as_bytes();
        // M-1 (Session-C): convert build-time invariant from panic to Error.
        if ek_bytes.len() != EK_BYTES {
            return Err(Error::Protocol("pq: ek size mismatch (build config?)"));
        }
        tcp.send(StreamId(0), &ek_bytes)?;

        // 2. Receive ciphertext.
        let (sid, ct_bytes) = tcp.recv()?;
        if sid != StreamId(0) || ct_bytes.len() != CT_BYTES {
            return Err(Error::Protocol("pq: malformed handshake response"));
        }
        let ct_arr = ml_kem::array::Array::<u8, <MlKem1024 as KemCore>::CiphertextSize>::try_from(
            ct_bytes.as_slice(),
        )
        .map_err(|_| Error::Protocol("pq: bad ciphertext size"))?;

        // 3. Decapsulate to recover shared secret.
        let ss = dk
            .decapsulate(&ct_arr)
            .map_err(|()| Error::Protocol("pq: decapsulation failed"))?;
        // M-1 (Session-C): defensive size check, never panic on cryptolib output.
        if ss.len() != SS_BYTES {
            return Err(Error::Protocol("pq: ss size invariant violated"));
        }

        // 4. Derive per-direction AEAD keys, transcript-bound (incl. origin).
        let (k_c2s, k_s2c) = derive_keys(&ss, on_bytes, &ek_bytes, &ct_bytes)?;
        // Client SENDS c2s, RECEIVES s2c.
        Ok(Self::new_with_roles(tcp, k_c2s, DIR_C2S, k_s2c, DIR_S2C))
    }

    fn server_handshake(tcp: TcpTransport, expected_origin: &str) -> Result<Self> {
        // 0. Receive origin-name hello.
        let (sid0, hello) = tcp.recv()?;
        if sid0 != StreamId(0) || hello.is_empty() {
            return Err(Error::Protocol("pq: malformed origin hello"));
        }
        let on_len = hello[0] as usize;
        if hello.len() != 1 + on_len {
            return Err(Error::Protocol("pq: origin hello length mismatch"));
        }
        let on_bytes = &hello[1..];

        // If the server was told to expect a specific origin name, require
        // it to match. The empty-string case (legacy `accept()`) accepts
        // any client-asserted name and binds whatever was sent into the
        // transcript — so the client and server still agree, but no
        // operator-side check happens.
        if !expected_origin.is_empty() && on_bytes != expected_origin.as_bytes() {
            return Err(Error::Protocol("pq: client origin name mismatch"));
        }

        // 1. Receive client's encapsulation key.
        let (sid, ek_bytes) = tcp.recv()?;
        if sid != StreamId(0) || ek_bytes.len() != EK_BYTES {
            return Err(Error::Protocol("pq: malformed client hello"));
        }
        let ek_enc = ml_kem::array::Array::<
            u8,
            <<MlKem1024 as KemCore>::EncapsulationKey as ml_kem::EncodedSizeUser>::EncodedSize,
        >::try_from(ek_bytes.as_slice())
        .map_err(|_| Error::Protocol("pq: bad ek size"))?;
        let ek_arr =
            <<MlKem1024 as KemCore>::EncapsulationKey as ml_kem::EncodedSizeUser>::from_bytes(
                &ek_enc,
            );

        // 2. Encapsulate, sending ct back, retaining shared secret.
        let mut rng = OsRng;
        let (ct, ss) = ek_arr
            .encapsulate(&mut rng)
            .map_err(|()| Error::Protocol("pq: encapsulation failed"))?;
        let ct_bytes = ct.to_vec();
        // M-1 (Session-C): defensive size check.
        if ct_bytes.len() != CT_BYTES {
            return Err(Error::Protocol("pq: ct size invariant violated"));
        }
        tcp.send(StreamId(0), &ct_bytes)?;

        // 3. Derive identical key schedule on the server side, with the
        //    client-asserted (or expected) origin bound in.
        let (k_c2s, k_s2c) = derive_keys(&ss, on_bytes, &ek_bytes, &ct_bytes)?;
        // Server SENDS s2c, RECEIVES c2s.
        Ok(Self::new_with_roles(tcp, k_s2c, DIR_S2C, k_c2s, DIR_C2S))
    }

    fn new_with_roles(
        tcp: TcpTransport,
        send_key: [u8; 32],
        send_dir: u8,
        recv_key: [u8; 32],
        recv_dir: u8,
    ) -> Self {
        let send_aead = ChaCha20Poly1305::new(AeadKey::from_slice(&send_key));
        let recv_aead = ChaCha20Poly1305::new(AeadKey::from_slice(&recv_key));
        Self {
            inner: tcp,
            send_aead,
            recv_aead,
            send_dir,
            recv_dir,
            send_seq: Mutex::new(0),
            recv_seq: Mutex::new(0),
        }
    }
}

/// Build the 12-byte ChaCha20-Poly1305 nonce from a direction byte and
/// 64-bit counter. Layout: 3 zero bytes || direction (1 B) || counter (8 B BE).
///
/// Per-direction AEAD keys already guarantee nonces are not reused across
/// directions, but binding the direction explicitly into the nonce is a
/// defense-in-depth measure (audit finding MEDIUM-2): if a future refactor
/// ever shares keys between directions, this prevents catastrophic nonce
/// reuse rather than relying on the key-separation invariant alone.
fn nonce_from(direction: u8, counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[3] = direction;
    n[4..].copy_from_slice(&counter.to_be_bytes());
    *Nonce::from_slice(&n)
}

/// Direction byte for client→server records.
const DIR_C2S: u8 = 0x01;
/// Direction byte for server→client records.
const DIR_S2C: u8 = 0x02;

/// Derive a pair of 32-byte AEAD keys from the shared secret and the
/// handshake transcript. The transcript covers the origin name (audit
/// MEDIUM-3) plus the KEM encapsulation key and ciphertext, all bound
/// together by BLAKE3 so an attacker cannot lift the transcript to a
/// different origin even if they control the network.
///
/// Returns Err if `shared_secret` is not the expected 32 bytes (Session-C M-2
/// — never panic on a primitive's output).
fn derive_keys(
    shared_secret: &[u8],
    origin_name: &[u8],
    ek_bytes: &[u8],
    ct_bytes: &[u8],
) -> Result<([u8; 32], [u8; 32])> {
    // Transcript hash binds the keys to the exact handshake bytes seen,
    // including the asserted origin name. The origin is length-prefixed
    // to prevent ambiguity: "a" || "bc" must not hash equal to "ab" || "c".
    let mut h = blake3::Hasher::new();
    // The origin name travels behind a one-byte length, so it is at most
    // 255 bytes and always fits the u32 prefix.
    #[allow(clippy::cast_possible_truncation)]
    h.update(&(origin_name.len() as u32).to_be_bytes());
    h.update(origin_name);
    h.update(ek_bytes);
    h.update(ct_bytes);
    let mut transcript = [0u8; 32];
    transcript.copy_from_slice(h.finalize().as_bytes());

    // M-2 (Session-C): graceful error if ml-kem ever returns wrong size.
    let ss_arr: &[u8; 32] = shared_secret
        .try_into()
        .map_err(|_| Error::Protocol("pq: shared secret not 32 bytes"))?;

    // PRK = BLAKE3-keyed-hash(shared_secret, transcript || context)
    let prk = blake3::keyed_hash(ss_arr, &[&transcript[..], KDF_CONTEXT].concat());

    let k_c2s = blake3::keyed_hash(prk.as_bytes(), ROLE_C2S);
    let k_s2c = blake3::keyed_hash(prk.as_bytes(), ROLE_S2C);
    Ok((*k_c2s.as_bytes(), *k_s2c.as_bytes()))
}

/// Per SPEC §9.2: pad every plaintext to a multiple of `PAD_BLOCK` before
/// encryption to make the observed ciphertext length reveal only a coarse
/// bucket, not the precise frame size. Receiver strips by reading the
/// 4-byte BE length prefix.
const PAD_BLOCK: usize = 256;

fn pad_plaintext(payload: &[u8]) -> Result<Vec<u8>> {
    // Layout: [u32 BE actual_len][payload bytes][zero padding to PAD_BLOCK]
    let actual_len =
        u32::try_from(payload.len()).map_err(|_| Error::Protocol("pq: frame too large"))?;
    let inner_len = 4 + payload.len();
    let padded_len = inner_len.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(&actual_len.to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(padded_len, 0);
    Ok(out)
}

fn unpad_plaintext(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 {
        return Err(Error::Protocol("pq: padded frame missing length prefix"));
    }
    let actual_len = u32::from_be_bytes(padded[..4].try_into().expect("4 bytes")) as usize;
    if 4 + actual_len > padded.len() {
        return Err(Error::Protocol("pq: declared length exceeds frame"));
    }
    Ok(padded[4..4 + actual_len].to_vec())
}

impl Transport for PqTransport {
    fn send(&self, stream: StreamId, bytes: &[u8]) -> Result<()> {
        let padded = pad_plaintext(bytes)?;
        // Acquire and bump the send counter atomically.
        // M-3 (Session-C): graceful error on poisoned mutex (another thread
        // panicked while holding the lock — connection state is suspect).
        let seq = {
            let mut s = self
                .send_seq
                .lock()
                .map_err(|_| Error::Protocol("pq: connection internal state corrupted"))?;
            let cur = *s;
            *s = s
                .checked_add(1)
                .ok_or(Error::SeqOverflow { direction: "send" })?;
            cur
        };
        let nonce = nonce_from(self.send_dir, seq);
        // AAD = stream_id (so an attacker can't redirect a record to
        // another stream without breaking the auth tag).
        let aad = stream.0.to_be_bytes();
        let ciphertext = self
            .send_aead
            .encrypt(
                &nonce,
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Protocol("pq: encrypt failed"))?;
        self.inner.send(stream, &ciphertext)
    }

    fn recv(&self) -> Result<(StreamId, Vec<u8>)> {
        let (stream, ciphertext) = self.inner.recv()?;
        // Decrypt using the *next* expected sequence. We do not advance
        // the counter until decryption authenticates, so a tampered or
        // replayed record cannot desynchronise the key stream.
        // M-3 (Session-C): graceful error on poisoned mutex.
        let mut s = self
            .recv_seq
            .lock()
            .map_err(|_| Error::Protocol("pq: connection internal state corrupted"))?;
        let nonce = nonce_from(self.recv_dir, *s);
        let aad = stream.0.to_be_bytes();
        let plaintext = self
            .recv_aead
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Protocol("pq: decrypt/auth failed"))?;
        *s = s
            .checked_add(1)
            .ok_or(Error::SeqOverflow { direction: "recv" })?;
        Ok((stream, unpad_plaintext(&plaintext)?))
    }
}

/// A thin `accept()`-style listener that returns ready-to-use
/// `PqTransport`s with the handshake already complete.
///
/// **Origin binding (Session-C finding C-1):** A listener that was bound
/// with [`PqListener::bind_with_origin`] auto-enforces the origin name
/// on every accepted connection. A listener bound with [`PqListener::bind`]
/// (no origin) accepts any client-asserted origin name, which is the
/// **legacy / testing behavior** and offers no origin-substitution defense.
/// Production code should always use `bind_with_origin`.
pub struct PqListener {
    inner: crate::transport::TcpListener,
    expected_origin: String,
}

impl PqListener {
    /// Bind a PQ listener WITHOUT origin enforcement. Accepts any
    /// origin name asserted by clients. **Testing/local use only.**
    /// Production servers should use [`Self::bind_with_origin`] so the
    /// handshake transcript is bound to the specific origin name the
    /// server is serving, preventing transcript reuse across origins
    /// on shared infrastructure.
    pub fn bind<A: std::net::ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        Ok(Self {
            inner: crate::transport::TcpListener::bind(addr)?,
            expected_origin: String::new(),
        })
    }

    /// Bind a PQ listener that enforces `origin_name` on every accepted
    /// connection. Clients connecting with a different origin name are
    /// rejected at the handshake step. This is the production-grade
    /// constructor — use it.
    pub fn bind_with_origin<A: std::net::ToSocketAddrs>(
        addr: A,
        origin_name: &str,
    ) -> std::io::Result<Self> {
        Ok(Self {
            inner: crate::transport::TcpListener::bind(addr)?,
            expected_origin: origin_name.to_string(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    /// The origin name this listener enforces, or `""` if origin binding
    /// is disabled. Useful for operators to confirm configuration.
    pub fn origin_name(&self) -> &str {
        &self.expected_origin
    }

    /// Accept a new connection and complete the PQ handshake.
    ///
    /// If this listener was constructed with [`Self::bind_with_origin`],
    /// the handshake requires the client to assert the same origin name;
    /// otherwise the connection is rejected.
    ///
    /// Errors during handshake close the connection.
    pub fn accept(&self) -> Result<(PqTransport, std::net::SocketAddr)> {
        let (tcp, peer) = self
            .inner
            .accept()
            .map_err(|_| Error::Protocol("pq: accept failed"))?;
        let pq = PqTransport::accept_with_origin(tcp, &self.expected_origin)?;
        Ok((pq, peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::StreamId;

    /// End-to-end: TCP listener + handshake on both sides + encrypted
    /// frame round-trip.
    #[test]
    fn pq_handshake_and_frame_round_trip() {
        let listener = PqListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (t, _peer) = listener.accept().unwrap();
            let (sid, payload) = t.recv().unwrap();
            t.send(sid, &payload).unwrap();
        });

        let client = PqTransport::connect(addr).unwrap();
        client
            .send(StreamId(42), b"sealed via ML-KEM-1024")
            .unwrap();
        let (sid, payload) = client.recv().unwrap();
        assert_eq!(sid, StreamId(42));
        assert_eq!(&payload, b"sealed via ML-KEM-1024");
        server.join().unwrap();
    }

    /// Many frames in sequence to exercise counter monotonicity.
    #[test]
    fn pq_many_frames_in_order() {
        let listener = PqListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (t, _peer) = listener.accept().unwrap();
            for _ in 0..50 {
                let (sid, payload) = t.recv().unwrap();
                t.send(sid, &payload).unwrap();
            }
        });

        let client = PqTransport::connect(addr).unwrap();
        for i in 0..50u32 {
            let msg = format!("frame {i}");
            client.send(StreamId(1), msg.as_bytes()).unwrap();
            let (_, got) = client.recv().unwrap();
            assert_eq!(got, msg.as_bytes());
        }
        server.join().unwrap();
    }

    /// Tampered ciphertext must fail authentication. Uses a man-in-the-
    /// middle that flips a byte in the body of an encrypted record.
    #[test]
    fn pq_tampered_ciphertext_rejected() {
        // Build a peer pair manually, then corrupt the ciphertext one
        // peer is about to consume.
        let listener = crate::transport::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            PqTransport::accept(tcp).unwrap()
        });
        let client = PqTransport::connect(addr).unwrap();
        let server = server.join().unwrap();

        // Encrypt a record, mutate it, hand it to the recv() path via a
        // helper that bypasses our inner TCP for clarity.
        let plaintext = b"tamper-me";
        let nonce = nonce_from(DIR_C2S, 0);
        let mut ct = client
            .send_aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &StreamId(0).0.to_be_bytes(),
                },
            )
            .unwrap();
        ct[0] ^= 0x80;
        // Server's recv_aead must reject this.
        let r = server.recv_aead.decrypt(
            &nonce_from(DIR_C2S, 0),
            Payload {
                msg: &ct,
                aad: &StreamId(0).0.to_be_bytes(),
            },
        );
        assert!(r.is_err());
    }

    /// Independent connections must NOT produce identical session keys
    /// — proof that the ephemeral keypair and transcript binding
    /// successfully randomise each session.
    #[test]
    fn pq_keys_differ_across_sessions() {
        // Run handshake twice and verify the derived recv_aead keys are
        // observably different by encrypting the same plaintext under
        // each and seeing different ciphertexts.
        let pair_a = handshake_pair();
        let pair_b = handshake_pair();

        let plaintext = b"deterministic plaintext";
        let nonce = nonce_from(DIR_C2S, 0);
        let aad = &[0u8; 8];
        let ct_a = pair_a
            .0
            .send_aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .unwrap();
        let ct_b = pair_b
            .0
            .send_aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .unwrap();
        assert_ne!(ct_a, ct_b, "sessions must derive distinct keys");
    }

    /// Direction keys must NOT be equal — client's send key is the
    /// server's recv key, and vice versa, but not the same on both
    /// ends of either side.
    #[test]
    fn pq_direction_keys_distinct() {
        let (client, server) = handshake_pair();
        // c2s = client.send = server.recv
        // s2c = server.send = client.recv
        // c2s != s2c
        let p = b"direction-test";
        let n = nonce_from(DIR_C2S, 0);
        let aad = &[0u8; 8];
        let c2s = client
            .send_aead
            .encrypt(&n, Payload { msg: p, aad })
            .unwrap();
        let s2c = server
            .send_aead
            .encrypt(&n, Payload { msg: p, aad })
            .unwrap();
        assert_ne!(c2s, s2c, "c2s and s2c keys must be distinct");
    }

    fn handshake_pair() -> (PqTransport, PqTransport) {
        let listener = crate::transport::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s_handle = std::thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            PqTransport::accept(tcp).unwrap()
        });
        let client = PqTransport::connect(addr).unwrap();
        let server = s_handle.join().unwrap();
        (client, server)
    }

    #[test]
    fn padding_round_trip() {
        // Plaintexts of wildly different sizes must round-trip exactly.
        let (client, server) = handshake_pair();
        let cases: [&[u8]; 5] = [b"", b"x", b"a few bytes", &[42u8; 255], &[7u8; 1023]];
        let server_thread = std::thread::spawn(move || {
            for _ in 0..5 {
                let (sid, payload) = server.recv().unwrap();
                server.send(sid, &payload).unwrap();
            }
        });
        for case in &cases {
            client.send(StreamId(1), case).unwrap();
            let (_, got) = client.recv().unwrap();
            assert_eq!(&got, case, "plaintext must be recovered exactly");
        }
        server_thread.join().unwrap();
    }

    #[test]
    fn padding_makes_small_frames_indistinguishable_by_length() {
        // Two plaintexts of different short lengths must produce ciphertexts
        // of identical observed size — that's the whole point of padding.
        let p1 = pad_plaintext(b"hi").unwrap();
        let p2 = pad_plaintext(b"hello-world!").unwrap();
        assert_eq!(p1.len(), p2.len());
        assert_eq!(p1.len() % PAD_BLOCK, 0);
    }

    #[test]
    fn padding_unpad_rejects_inflated_length() {
        // A tampered length prefix claiming more bytes than the frame holds
        // must be rejected, not silently truncated.
        let mut bad = pad_plaintext(b"short").unwrap();
        // Forge len = 9999 in the prefix.
        bad[0..4].copy_from_slice(&9999u32.to_be_bytes());
        assert!(unpad_plaintext(&bad).is_err());
    }

    /// Origin-binding tests (audit MEDIUM-3).
    ///
    /// Same origin name on both sides: handshake completes, records flow.
    #[test]
    fn origin_binding_matching_names_succeed() {
        let listener = crate::transport::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            PqTransport::accept_with_origin(tcp, "example.btp").unwrap()
        });
        let client = PqTransport::connect_with_origin(addr, "example.btp").unwrap();
        let server = server.join().unwrap();
        client.send(StreamId(1), b"hello").unwrap();
        let (_sid, got) = server.recv().unwrap();
        assert_eq!(&got, b"hello");
    }

    /// Server expecting "WRONG" rejects a client asserting "RIGHT" at
    /// the name-match check, before any key derivation.
    #[test]
    fn origin_binding_mismatch_rejected_by_server() {
        let listener = crate::transport::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            PqTransport::accept_with_origin(tcp, "WRONG")
        });
        // The client may complete its half of the handshake before the
        // server drops; either way the connection is unusable.
        let _ = PqTransport::connect_with_origin(addr, "RIGHT");
        let server_res = server.join().unwrap();
        assert!(server_res.is_err(), "server must reject mismatching origin");
    }

    /// Empty origin name on both sides remains supported (legacy connect
    /// / accept paths). Preserves backward compatibility with callers
    /// that opt not to bind an origin.
    #[test]
    fn origin_binding_empty_works() {
        let listener = crate::transport::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            PqTransport::accept(tcp).unwrap()
        });
        let client = PqTransport::connect(addr).unwrap();
        let server = server.join().unwrap();
        client.send(StreamId(2), b"ok").unwrap();
        let (_, got) = server.recv().unwrap();
        assert_eq!(&got, b"ok");
    }

    /// Origin name > 255 B is rejected at the client side without
    /// touching the network.
    #[test]
    fn origin_binding_oversize_rejected() {
        let big = "a".repeat(256);
        let r = PqTransport::connect_with_origin("127.0.0.1:1", &big);
        assert!(r.is_err());
    }

    // ── Session-C C-1: PqListener::bind_with_origin auto-enforces ──

    /// A listener bound with `bind_with_origin` enforces the origin on
    /// every `accept()` call, even though the application never
    /// manually plumbs the origin name to `accept_with_origin`.
    #[test]
    fn listener_bind_with_origin_enforces_match() {
        let listener = PqListener::bind_with_origin("127.0.0.1:0", "expected.btp").unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(listener.origin_name(), "expected.btp");

        let server = std::thread::spawn(move || listener.accept());
        // Client asserts a DIFFERENT origin → server must reject.
        let _ = PqTransport::connect_with_origin(addr, "different.btp");
        let server_res = server.join().unwrap();
        assert!(
            server_res.is_err(),
            "listener must reject mismatching origin"
        );
    }

    /// Same origin on both sides → handshake completes and records flow.
    #[test]
    fn listener_bind_with_origin_matching_succeeds() {
        let listener = PqListener::bind_with_origin("127.0.0.1:0", "match.btp").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = std::thread::spawn(move || listener.accept());
        let client = PqTransport::connect_with_origin(addr, "match.btp").unwrap();
        let (server, _peer) = server_handle.join().unwrap().unwrap();
        client.send(StreamId(1), b"hello").unwrap();
        let (_sid, got) = server.recv().unwrap();
        assert_eq!(&got, b"hello");
    }

    /// `bind()` (no origin) preserves legacy behavior: accepts any origin.
    /// Documented as testing-only — this test pins that behavior so a
    /// future change that silently breaks it is caught.
    #[test]
    fn listener_bind_legacy_accepts_any_origin() {
        let listener = PqListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(listener.origin_name(), "");
        let addr = listener.local_addr().unwrap();
        let server_handle = std::thread::spawn(move || listener.accept());
        let client = PqTransport::connect_with_origin(addr, "anything.btp").unwrap();
        let (server, _peer) = server_handle.join().unwrap().unwrap();
        client.send(StreamId(1), b"x").unwrap();
        let (_, got) = server.recv().unwrap();
        assert_eq!(&got, b"x");
    }
}
