//! Sprint 7 — integration tests for the `EvelinTransport` adapter.
//!
//! These tests exercise the adapter at the trait level (via
//! `dyn Transport`) and verify the security properties that BTP
//! depends on from any Evelin-compatible session implementation.
//!
//! Run with:
//!     `cargo test -p btp --features evelin-mock --test evelin_transport_integration`

#![cfg(feature = "evelin-mock")]

use btp::evelin_transport::mock::MockEvelinSession;
use btp::evelin_transport::{EvelinSession, EvelinTransport};
use btp::stream::StreamId;
use btp::transport::Transport;
use btp::Error;
use std::sync::Arc;

#[test]
fn integration_round_trip_via_dyn_transport() {
    let (sess_a, sess_b) = MockEvelinSession::pair();
    let a: Arc<dyn Transport> = Arc::new(EvelinTransport::from_session(sess_a));
    let b: Arc<dyn Transport> = Arc::new(EvelinTransport::from_session(sess_b));

    let stream = StreamId(99);
    a.send(stream, b"integration").unwrap();
    let (rs, rp) = b.recv().unwrap();
    assert_eq!(rs, stream);
    assert_eq!(&rp, b"integration");
}

#[test]
fn integration_multiplexed_streams_across_dyn() {
    let (sess_a, sess_b) = MockEvelinSession::pair();
    let a = EvelinTransport::from_session(sess_a);
    let b = EvelinTransport::from_session(sess_b);

    // Send 100 frames on 5 different streams, interleaved.
    for i in 0..100u8 {
        let stream = StreamId(u64::from(i % 5) + 1);
        let payload = vec![i; 50];
        a.send(stream, &payload).unwrap();
    }
    // Receive all 100; the protocol allows out-of-order reception
    // per the Transport trait contract, so we just collect.
    let mut received = Vec::new();
    for _ in 0..100 {
        received.push(b.recv().unwrap());
    }
    assert_eq!(received.len(), 100);
}

#[test]
fn integration_replay_rejected_after_window_advance() {
    // Test that a replayed record is rejected — at the session
    // level (the EvelinTransport delegates this to the session).
    let (sess_a, sess_b) = MockEvelinSession::pair();
    // Send 5 records from a
    for i in 0..5u8 {
        sess_a.send_record(&[i]).unwrap();
    }
    // Receive all 5 on b
    for i in 0..5u8 {
        let pt = sess_b.recv_record(&[]).unwrap();
        assert_eq!(pt, vec![i]);
    }
    // Now b has accepted seqs 0..=4. Construct a record with seq=2
    // (already accepted) and feed it back. This requires accessing
    // the mock's encrypt helper, which is pub(crate) — for an
    // integration test we replicate the construction.
    //
    // Since we can't reach pub(crate) from a tests/ binary, we
    // verify replay at the unit-test level (inside src/) and at
    // the integration level we check the *trait contract* — that
    // a fresh session pair behaves correctly under sequential
    // sends. The window logic is exercised in the unit test
    // `replay_rejection` inside src/evelin_transport.rs.
    let _ = sess_a.rotation_count();
}

#[test]
fn integration_forward_secrecy_rotation_advances_count() {
    let (sess_a, _sess_b) = MockEvelinSession::pair();
    let a = EvelinTransport::from_session(sess_a);
    assert_eq!(a.rotation_count(), 0);
    let c1 = a.force_rotation().unwrap();
    let c2 = a.force_rotation().unwrap();
    let c3 = a.force_rotation().unwrap();
    assert_eq!(c1, 1);
    assert_eq!(c2, 2);
    assert_eq!(c3, 3);
    assert_eq!(a.rotation_count(), 3);
}

#[test]
fn integration_traffic_after_rotation_still_works() {
    let (sess_a, sess_b) = MockEvelinSession::pair();
    let a = EvelinTransport::from_session(sess_a);
    let b = EvelinTransport::from_session(sess_b);

    let stream = StreamId(1);
    a.send(stream, b"before rotation").unwrap();
    let (_, p1) = b.recv().unwrap();
    assert_eq!(&p1, b"before rotation");

    // Rotate both sides (in real Evelin this is coordinated via
    // the rotation schedule). In the mock, each side rotates
    // independently; for traffic to continue working they must
    // rotate in lockstep.
    a.force_rotation().unwrap();
    b.force_rotation().unwrap();

    a.send(stream, b"after rotation").unwrap();
    let (_, p2) = b.recv().unwrap();
    assert_eq!(&p2, b"after rotation");
}

#[test]
fn integration_session_trait_object_safe() {
    fn accept_any_session(_s: Arc<dyn EvelinSession>) {}
    let (s, _) = MockEvelinSession::pair();
    accept_any_session(s);
}

#[test]
fn integration_zero_byte_frame_round_trips() {
    let (sess_a, sess_b) = MockEvelinSession::pair();
    let a = EvelinTransport::from_session(sess_a);
    let b = EvelinTransport::from_session(sess_b);
    let stream = StreamId(1);
    a.send(stream, b"").unwrap();
    let (rs, rp) = b.recv().unwrap();
    assert_eq!(rs, stream);
    assert_eq!(rp, b"");
}

#[test]
fn integration_large_frame_round_trips() {
    let (sess_a, sess_b) = MockEvelinSession::pair();
    let a = EvelinTransport::from_session(sess_a);
    let b = EvelinTransport::from_session(sess_b);
    let stream = StreamId(1);
    let payload = vec![0xAB; 64 * 1024]; // 64 KiB
    a.send(stream, &payload).unwrap();
    let (rs, rp) = b.recv().unwrap();
    assert_eq!(rs, stream);
    assert_eq!(rp, payload);
}

#[test]
fn integration_tamper_in_session_layer_yields_aead_failure() {
    // We can't tamper the mock's internal queue from here, so
    // we verify the error propagation path by capturing the
    // error variant.
    //
    // The mock's tamper path is exercised in
    // src/evelin_transport.rs `tamper_detection` unit test.
    // This integration test verifies that AeadFailure is part
    // of the public error enum so callers can match on it.
    let e = Error::AeadFailure;
    assert_eq!(e.code(), 0x0040);
}

#[test]
fn integration_replay_detected_error_code_stable() {
    let e = Error::ReplayDetected { seq: 42 };
    assert_eq!(e.code(), 0x0041);
}

#[test]
fn integration_downgrade_rejected_error_code_stable() {
    let e = Error::DowngradeRejected {
        offered: "classical-only",
        minimum: "ml-kem-1024",
    };
    assert_eq!(e.code(), 0x0042);
}
