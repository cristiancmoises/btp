//! Stream identifiers and multiplexing helpers.
//!
//! BTP borrows QUIC's stream-id convention but applies it at the
//! application layer for clarity:
//!
//! - bit 0 of the stream id (LSB) selects role:
//!   `0` = client-initiated, `1` = server-initiated.
//! - bit 1 selects directionality:
//!   `0` = bidirectional, `1` = unidirectional.
//! - The remaining 60 bits are a monotonically-increasing per-role counter.
//!
//! Streams are independent — head-of-line blocking on stream A does not
//! affect stream B (Evelin transport provides the per-stream ordering).

use crate::frame::Frame;

/// Stream identifier — 62-bit value packed into a u64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u64);

impl StreamId {
    pub fn is_client_initiated(self) -> bool {
        self.0 & 1 == 0
    }
    pub fn is_unidirectional(self) -> bool {
        self.0 & 2 == 2
    }
}

/// Role tag for stream allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Stream-id allocator. Monotonic per role.
#[derive(Debug)]
pub struct Allocator {
    role: Role,
    next_bidi: u64,
    next_uni: u64,
}

impl Allocator {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            next_bidi: 0,
            next_uni: 0,
        }
    }

    pub fn next_bidi(&mut self) -> StreamId {
        let role_bit = match self.role {
            Role::Client => 0,
            Role::Server => 1,
        };
        let id = (self.next_bidi << 2) | role_bit;
        self.next_bidi += 1;
        StreamId(id)
    }

    pub fn next_uni(&mut self) -> StreamId {
        let role_bit = match self.role {
            Role::Client => 0,
            Role::Server => 1,
        };
        let id = (self.next_uni << 2) | 0b10 | role_bit;
        self.next_uni += 1;
        StreamId(id)
    }
}

/// A frame in transit on a particular stream.
#[derive(Clone, Debug)]
pub struct StreamFrame {
    pub stream_id: StreamId,
    pub frame: Frame,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_streams_have_lsb_zero() {
        let mut a = Allocator::new(Role::Client);
        for _ in 0..4 {
            let s = a.next_bidi();
            assert!(s.is_client_initiated());
            assert!(!s.is_unidirectional());
        }
    }

    #[test]
    fn server_streams_have_lsb_one() {
        let mut a = Allocator::new(Role::Server);
        for _ in 0..4 {
            let s = a.next_bidi();
            assert!(!s.is_client_initiated());
        }
    }

    #[test]
    fn uni_streams_have_bit1_set() {
        let mut a = Allocator::new(Role::Client);
        let s = a.next_uni();
        assert!(s.is_unidirectional());
    }

    #[test]
    fn ids_are_unique_and_monotonic() {
        let mut a = Allocator::new(Role::Client);
        let s1 = a.next_bidi();
        let s2 = a.next_bidi();
        assert!(s1 < s2);
    }
}
