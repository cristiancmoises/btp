//! Frame demultiplexer.
//!
//! The bare [`Transport`](crate::transport::Transport) trait's `recv()`
//! returns *any* frame on *any* stream — it has no stream-aware
//! filtering. Sequential request/response over a single stream is fine,
//! but concurrent use (a keepalive PING in parallel with a GET, or
//! pipelined GETs on independent streams) requires a layer above the
//! raw transport that routes frames to per-stream queues.
//!
//! [`Demux`] is that layer. It owns the transport, spawns a reader
//! thread that pulls every inbound frame and delivers it to the queue
//! for that stream, and exposes per-stream `recv_on(sid)` to callers.
//! Outbound `send` is still direct (the transport's send half is
//! already thread-safe by the trait's `Sync` bound).
//!
//! ## Lifecycle
//!
//! [`Demux::start`] spawns the reader; [`Demux::shutdown`] joins it.
//! Drop is idempotent: dropping the `Demux` shuts the reader down.
//!
//! ## Backpressure
//!
//! Per-stream queues are bounded with a default cap of 64 frames. If a
//! producer exceeds this, the reader thread parks (via condvar) until
//! a consumer drains. This is a pragmatic choice — the protocol does
//! not yet implement flow control frames; for now we rely on the
//! application reading promptly.

use crate::stream::StreamId;
use crate::transport::Transport;
use crate::{Error, Result};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

const PER_STREAM_QUEUE_CAP: usize = 64;

/// A shared inbox: every stream gets a deque of pending frames plus a
/// condvar for blocking receivers.
struct Inbox {
    queues: Mutex<HashMap<StreamId, VecDeque<Vec<u8>>>>,
    cv: Condvar,
    shutdown: AtomicBool,
    /// If the reader thread errors, the error is stored here so any
    /// blocked receiver can be woken and observe it.
    fault: Mutex<Option<String>>,
}

impl Inbox {
    fn new() -> Self {
        Self {
            queues: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
            shutdown: AtomicBool::new(false),
            fault: Mutex::new(None),
        }
    }
}

/// Demultiplexes inbound frames by stream id. Wraps a `Transport`.
pub struct Demux<T: Transport + 'static> {
    transport: Arc<T>,
    inbox: Arc<Inbox>,
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl<T: Transport + 'static> Demux<T> {
    /// Start the reader thread. Returns a Demux whose `recv_on(sid)` is
    /// ready to use.
    pub fn start(transport: T) -> Self {
        let transport = Arc::new(transport);
        let inbox = Arc::new(Inbox::new());
        let t_clone = Arc::clone(&transport);
        let i_clone = Arc::clone(&inbox);
        let reader = std::thread::Builder::new()
            .name("btp-demux-reader".to_string())
            .spawn(move || Self::reader_loop(&t_clone, &i_clone))
            .expect("spawn demux reader");
        Self {
            transport,
            inbox,
            reader: Mutex::new(Some(reader)),
        }
    }

    /// Send a frame on `sid`. Thread-safe.
    pub fn send(&self, sid: StreamId, bytes: &[u8]) -> Result<()> {
        self.transport.send(sid, bytes)
    }

    /// Block until a frame arrives on `sid`, returning its bytes.
    /// Returns `Err` if the demux has been shut down or the reader
    /// thread has failed.
    pub fn recv_on(&self, sid: StreamId) -> Result<Vec<u8>> {
        let mut q = self.inbox.queues.lock().expect("poisoned");
        loop {
            if let Some(deque) = q.get_mut(&sid) {
                if let Some(bytes) = deque.pop_front() {
                    self.inbox.cv.notify_all(); // wake reader if it was parked
                    return Ok(bytes);
                }
            }
            if self.inbox.shutdown.load(Ordering::Acquire) {
                return Err(Error::Protocol("demux: shut down"));
            }
            if self
                .inbox
                .fault
                .lock()
                .expect("poisoned")
                .as_ref()
                .is_some()
            {
                // The full fault message was logged to stderr by the
                // reader thread at the point of failure (see the
                // catch site below). We return a static error here
                // to avoid Box::leak — closes audit INFO-1.
                return Err(Error::Protocol(
                    "demux: reader thread failed (see stderr for cause)",
                ));
            }
            q = self.inbox.cv.wait(q).expect("poisoned");
        }
    }

    /// Stop the reader thread. Sets the shutdown flag and notifies any
    /// blocked receivers. The reader thread itself is **detached**
    /// rather than joined, because the underlying `Transport::recv()`
    /// has no portable interruption mechanism — a Loopback peer with
    /// no pending frames spins forever, and a TCP socket blocks until
    /// peer EOF. Joining would deadlock at Drop time in those cases.
    ///
    /// The detached reader thread exits cleanly on its own once the
    /// underlying transport returns (either with a frame the shutdown
    /// flag causes it to discard, or with an error from peer close).
    pub fn shutdown(&self) {
        self.inbox.shutdown.store(true, Ordering::Release);
        self.inbox.cv.notify_all();
        // Drop the JoinHandle without joining; the OS reclaims the
        // thread when its blocking I/O eventually returns.
        let _ = self.reader.lock().expect("poisoned").take();
    }

    fn reader_loop(transport: &Arc<T>, inbox: &Arc<Inbox>) {
        loop {
            if inbox.shutdown.load(Ordering::Acquire) {
                return;
            }
            match transport.recv() {
                Ok((sid, bytes)) => {
                    let mut q = inbox.queues.lock().expect("poisoned");
                    // Park while the queue for this sid is at capacity.
                    loop {
                        if inbox.shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        let len = q.get(&sid).map_or(0, std::collections::VecDeque::len);
                        if len < PER_STREAM_QUEUE_CAP {
                            break;
                        }
                        q = inbox.cv.wait(q).expect("poisoned");
                    }
                    q.entry(sid).or_default().push_back(bytes);
                    inbox.cv.notify_all();
                }
                Err(e) => {
                    let msg = format!("{e}");
                    // Emit to stderr so the operator sees the cause —
                    // the static error returned to callers (see recv())
                    // no longer carries the detail.
                    eprintln!("demux: reader thread failed: {msg}");
                    *inbox.fault.lock().expect("poisoned") = Some(msg);
                    inbox.cv.notify_all();
                    return;
                }
            }
        }
    }
}

impl<T: Transport + 'static> Drop for Demux<T> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// `Demux` implements `Transport` itself: `send` proxies to the inner
/// transport, `recv` returns the next frame **on `StreamId(0)`**. This
/// makes a demux a drop-in replacement for a raw `Transport` in any
/// code that only uses stream 0 (which is currently every site — the
/// `proto::Server` request/response loop is single-stream). Other
/// streams (used by keepalive, for example) are read via the
/// explicit `recv_on(sid)` method and do not collide with the
/// `Transport::recv` consumer.
impl<T: Transport + 'static> Transport for Demux<T> {
    fn send(&self, stream: StreamId, bytes: &[u8]) -> Result<()> {
        self.transport.send(stream, bytes)
    }

    fn recv(&self) -> Result<(StreamId, Vec<u8>)> {
        let bytes = self.recv_on(StreamId(0))?;
        Ok((StreamId(0), bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Loopback;

    /// Two streams interleaved: producer sends in (1, 2, 1, 2) order;
    /// consumers reading per-stream get (1, 1) on one and (2, 2) on
    /// the other regardless of arrival order.
    #[test]
    fn demux_routes_per_stream() {
        let (a, b) = Loopback::pair();
        let d = Demux::start(b);
        // Producer side
        a.send(StreamId(1), b"one-a").unwrap();
        a.send(StreamId(2), b"two-a").unwrap();
        a.send(StreamId(1), b"one-b").unwrap();
        a.send(StreamId(2), b"two-b").unwrap();
        // Consumer reads per-stream
        assert_eq!(d.recv_on(StreamId(1)).unwrap(), b"one-a");
        assert_eq!(d.recv_on(StreamId(2)).unwrap(), b"two-a");
        assert_eq!(d.recv_on(StreamId(1)).unwrap(), b"one-b");
        assert_eq!(d.recv_on(StreamId(2)).unwrap(), b"two-b");
    }

    /// Receiving on a stream that has no pending frames blocks until
    /// one arrives. This test relies on producer-side delay being
    /// observable; we use a thread + sleep.
    #[test]
    fn recv_on_blocks_until_frame_arrives() {
        let (a, b) = Loopback::pair();
        let d = Demux::start(b);
        let producer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            a.send(StreamId(5), b"late").unwrap();
        });
        // This blocks until the producer's send.
        let bytes = d.recv_on(StreamId(5)).unwrap();
        assert_eq!(&bytes, b"late");
        producer.join().unwrap();
    }
}
