//! Idle keepalive driver.
//!
//! Per SPEC §9.2 the protocol mandates a 2 Hz PING during connection
//! idle to make connection-active vs connection-idle indistinguishable
//! from the wire. This module implements the driver.
//!
//! ## Behaviour
//!
//! A [`Keepalive`] handle spawns a background thread that, every
//! `interval`, checks whether `Self::touch()` has been called more
//! recently than `idle_after`. If not, the driver sends a PING and
//! waits for the reply. The reply round-trip is logged for
//! diagnostics but otherwise unused — its only job is to keep the
//! ciphertext stream from going silent.
//!
//! ## Privacy guarantee
//!
//! From the wire, a passive observer cannot distinguish a session
//! that is mid-page-load from a session that is idle: both produce
//! ChaCha20-Poly1305 records at the same cadence and (because of
//! 256-byte plaintext padding) at the same observed size buckets.
//!
//! ## Configuration
//!
//! - `interval` — how often the driver wakes to check. Defaults to
//!   500 ms (matching SPEC's 2 Hz). Values shorter than 100 ms are
//!   rejected to prevent CPU burn.
//! - `idle_after` — how long the connection must have been silent
//!   before a PING is fired. Defaults to `interval`, so a fully idle
//!   connection produces one PING per `interval`.
//!
//! ## Lifecycle
//!
//! Build with [`KeepaliveConfig::start`]. Drop or call
//! [`Keepalive::shutdown`] to stop. Shutdown is cooperative: the
//! driver's next wake observes the stop flag and exits.

use crate::stream::StreamId;
use crate::transport::Transport;
use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct KeepaliveConfig {
    pub interval: Duration,
    pub idle_after: Duration,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(500),
            idle_after: Duration::from_millis(500),
        }
    }
}

impl KeepaliveConfig {
    pub fn with_interval_millis(mut self, ms: u64) -> Self {
        self.interval = Duration::from_millis(ms);
        self
    }

    pub fn with_idle_after_millis(mut self, ms: u64) -> Self {
        self.idle_after = Duration::from_millis(ms);
        self
    }

    /// Start a driver against `pinger`. The pinger must be a closure
    /// the caller has wired to actually send and recv a PING on the
    /// owning connection (typically via a `Client::ping_on(sid)`
    /// or equivalent). Returning `Err` from the pinger logs and
    /// terminates the driver — a dead connection cannot be revived
    /// from inside the keepalive.
    pub fn start<F>(self, pinger: F) -> Result<Keepalive>
    where
        F: Fn() -> Result<Duration> + Send + 'static,
    {
        if self.interval < Duration::from_millis(100) {
            return Err(crate::Error::Protocol(
                "keepalive: interval < 100ms refused",
            ));
        }
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(KeepaliveStats::default());

        let la = Arc::clone(&last_activity);
        let st = Arc::clone(&stop);
        let s = Arc::clone(&stats);
        let cfg = self.clone();
        let handle = std::thread::Builder::new()
            .name("btp-keepalive".to_string())
            .spawn(move || {
                while !st.load(Ordering::Acquire) {
                    std::thread::sleep(cfg.interval);
                    if st.load(Ordering::Acquire) {
                        break;
                    }
                    let last = *la.lock().expect("poisoned");
                    if last.elapsed() < cfg.idle_after {
                        continue;
                    }
                    match pinger() {
                        Ok(rtt) => {
                            s.pings_sent.fetch_add(1, Ordering::Relaxed);
                            s.last_rtt_micros.store(
                                u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            *la.lock().expect("poisoned") = Instant::now();
                        }
                        Err(_) => {
                            s.failures.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            })
            .map_err(|_| crate::Error::Protocol("keepalive: spawn failed"))?;

        Ok(Keepalive {
            last_activity,
            stop,
            stats,
            handle: Mutex::new(Some(handle)),
        })
    }
}

#[derive(Default)]
struct KeepaliveStats {
    pings_sent: std::sync::atomic::AtomicU64,
    failures: std::sync::atomic::AtomicU64,
    last_rtt_micros: std::sync::atomic::AtomicU64,
}

/// A live keepalive driver. Drop to stop.
pub struct Keepalive {
    last_activity: Arc<Mutex<Instant>>,
    stop: Arc<AtomicBool>,
    stats: Arc<KeepaliveStats>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Keepalive {
    /// Mark the connection as having seen useful traffic. Callers
    /// invoke this after every `send` and `recv` so the driver only
    /// pings when the connection has actually gone quiet.
    pub fn touch(&self) {
        *self.last_activity.lock().expect("poisoned") = Instant::now();
    }

    /// Number of pings the driver has issued successfully.
    pub fn pings_sent(&self) -> u64 {
        self.stats.pings_sent.load(Ordering::Relaxed)
    }

    /// Number of pings that failed; non-zero means the driver has
    /// exited.
    pub fn failures(&self) -> u64 {
        self.stats.failures.load(Ordering::Relaxed)
    }

    /// Last observed PING round-trip in microseconds.
    pub fn last_rtt_micros(&self) -> u64 {
        self.stats.last_rtt_micros.load(Ordering::Relaxed)
    }

    /// Stop the driver and join its thread.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.lock().expect("poisoned").take() {
            let _ = h.join();
        }
    }
}

impl Drop for Keepalive {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Helper: drive PINGs over a [`Transport`] directly without going
/// through a `Client`. Useful when the caller has not yet built a
/// `Client` (e.g., during handshake completion checks) or wants to
/// pin a specific stream id for keepalive.
///
/// Returns a closure suitable to pass to [`KeepaliveConfig::start`].
pub fn pinger_for<T: Transport + Send + Sync + 'static>(
    transport: Arc<T>,
    stream: StreamId,
) -> impl Fn() -> Result<Duration> + Send + 'static {
    use crate::frame::Frame;
    move || {
        use rand::RngCore;
        let mut nonce = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let f = Frame::Ping {
            nonce: nonce.clone(),
        };
        let mut buf = Vec::new();
        f.encode(&mut buf)?;
        let start = Instant::now();
        transport.send(stream, &buf)?;
        // NB: this raw pinger consumes the *next* frame on any stream.
        // Use the demux-aware Client::ping path in production code where
        // concurrency matters.
        let (got_sid, bytes) = transport.recv()?;
        if got_sid != stream {
            return Err(crate::Error::Protocol("keepalive: frame on wrong stream"));
        }
        let (frame, _) = Frame::decode(&bytes)?;
        match frame {
            Frame::Ping { nonce: echoed } if echoed == nonce => Ok(start.elapsed()),
            _ => Err(crate::Error::Protocol("keepalive: bad PING reply")),
        }
    }
}

/// Demux-aware pinger: like [`pinger_for`] but reads the reply from
/// the demux's per-stream queue, so it does not collide with another
/// consumer on `StreamId(0)`. Use this when the underlying transport
/// is wrapped in a [`Demux`](crate::demux::Demux) and another path is
/// actively reading stream 0 (typically the `proto::Server` loop).
pub fn demux_pinger_for<T: crate::transport::Transport + Send + Sync + 'static>(
    demux: std::sync::Arc<crate::demux::Demux<T>>,
    stream: StreamId,
) -> impl Fn() -> Result<Duration> + Send + 'static {
    use crate::frame::Frame;
    move || {
        use rand::RngCore;
        let mut nonce = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let f = Frame::Ping {
            nonce: nonce.clone(),
        };
        let mut buf = Vec::new();
        f.encode(&mut buf)?;
        let start = Instant::now();
        demux.send(stream, &buf)?;
        let bytes = demux.recv_on(stream)?;
        let (frame, _) = Frame::decode(&bytes)?;
        match frame {
            Frame::Ping { nonce: echoed } if echoed == nonce => Ok(start.elapsed()),
            _ => Err(crate::Error::Protocol("keepalive: bad PING reply")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Frame;
    use crate::transport::Loopback;

    /// End-to-end: a tiny PING responder runs on one end of a
    /// loopback transport; the keepalive driver runs on the other.
    /// After a short window we observe a non-zero ping count.
    #[test]
    fn idle_driver_fires_pings_when_quiet() {
        let (client_t, server_t) = Loopback::pair();
        let server_t = Arc::new(server_t);
        let server_clone = Arc::clone(&server_t);

        // PING echo server.
        let stop_resp = Arc::new(AtomicBool::new(false));
        let stop_resp_c = Arc::clone(&stop_resp);
        let responder = std::thread::spawn(move || {
            while !stop_resp_c.load(Ordering::Acquire) {
                match server_clone.recv() {
                    Ok((sid, bytes)) => {
                        if let Ok((Frame::Ping { nonce }, _)) = Frame::decode(&bytes) {
                            let reply = Frame::Ping { nonce };
                            let mut buf = Vec::new();
                            reply.encode(&mut buf).unwrap();
                            let _ = server_clone.send(sid, &buf);
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let client_t = Arc::new(client_t);
        let ping = pinger_for(Arc::clone(&client_t), StreamId(0));
        let ka = KeepaliveConfig::default()
            .with_interval_millis(100)
            .with_idle_after_millis(100)
            .start(ping)
            .expect("keepalive start");

        // Let several keepalive cycles fire.
        std::thread::sleep(Duration::from_millis(450));
        let count = ka.pings_sent();
        assert!(
            count >= 2,
            "expected ≥2 keepalive pings in 450ms, got {count}"
        );
        assert_eq!(ka.failures(), 0);
        ka.shutdown();
        stop_resp.store(true, Ordering::Release);
        // The responder thread is blocked in recv(); leak it intentionally
        // for this test — Loopback has no way to interrupt a pending recv.
        let _ = responder;
    }

    /// `touch()` resets the idle clock — no PINGs should fire while
    /// the application is calling `touch()` faster than `idle_after`.
    #[test]
    fn touch_suppresses_pings() {
        let (client_t, _server_t) = Loopback::pair();
        let client_t = Arc::new(client_t);
        // Pinger that always fails: if it ever runs, the test detects it.
        let pinger = move || -> Result<Duration> {
            Err(crate::Error::Protocol("should not have been called"))
        };
        let ka = KeepaliveConfig::default()
            .with_interval_millis(100)
            .with_idle_after_millis(300)
            .start(pinger)
            .unwrap();
        // Touch faster than idle_after.
        for _ in 0..6 {
            ka.touch();
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(ka.pings_sent(), 0);
        assert_eq!(ka.failures(), 0);
        ka.shutdown();
        // Suppress unused warning.
        drop(client_t);
    }

    /// Sub-100ms intervals are refused to prevent accidental CPU burn.
    #[test]
    fn rejects_too_aggressive_interval() {
        let res = KeepaliveConfig::default()
            .with_interval_millis(10)
            .start(|| Ok(Duration::from_micros(1)));
        assert!(res.is_err());
    }
}
