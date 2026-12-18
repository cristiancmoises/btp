//! End-to-end integration: a signed document, an origin recorded in a KT
//! log, served by btpd over TCP, fetched by a real client, signature
//! verified, and KT inclusion proved.

#![cfg(feature = "dev-ed25519")]

use btp::cap::{CapVerifier, Capability, Caveat, ReqCtx};
use btp::crypto::{ClassicalEd25519, MlDsa87Signer, Signer, UniversalVerifier, Verifier};
use btp::doc::{BlockType, Document};
use btp::ktlog::{verify_inclusion, Log, LogEntry};

#[test]
fn signed_doc_round_trip_with_kt_inclusion() {
    // 1. Mint an origin key (real ML-DSA-87) and record it in the KT log.
    let signer = MlDsa87Signer::generate();
    let pk = signer.public_key();
    let origin = pk.fingerprint().hex();

    let mut log = Log::new();
    let entry = LogEntry {
        origin: origin.clone(),
        pk: pk.bytes.clone(),
        timestamp: 1_700_000_000,
    };
    let _idx = log.append(entry.clone());
    // Add some unrelated entries so the proof is non-trivial.
    for i in 0..7 {
        log.append(LogEntry {
            origin: format!("other-{i}"),
            pk: vec![i; 32],
            timestamp: 1_700_000_001 + u64::from(i),
        });
    }
    let proof = log.prove_inclusion(0).unwrap();
    let root = log.root();

    // 2. Independently verify the inclusion proof — this is what a relying
    //    party does after gossiping an STH; it never trusts the log
    //    operator's word.
    verify_inclusion(&proof, &entry, &root).expect("KT inclusion must verify");

    // 3. Build a signed .btp document with the same origin key, then
    //    serialize, deserialize, and verify the signature.
    let body = b"# Hello from BTP\n\nSigned by a key whose origin is in the KT log.\n";
    let doc = Document::build(
        "Test page",
        "en",
        &signer,
        vec![(BlockType::TextMarkdown, body.to_vec())],
    )
    .unwrap();
    let encoded = doc.encode().unwrap();
    let decoded = Document::decode(&encoded).unwrap();
    decoded.verify().expect("document signature must verify");

    // 4. The decoded doc's author fingerprint MUST match the origin we
    //    recorded in the KT log. Without this binding, an attacker could
    //    serve a doc signed by a never-logged key.
    assert_eq!(decoded.manifest.author.fingerprint().hex(), origin);
}

#[test]
fn capability_attenuation_path_chain() {
    // Issue a root cap good for /pages/*, attenuate it to /pages/blog/*,
    // then attenuate again to a single article. Each link must verify; the
    // attenuated cap MUST be rejected on paths outside its prefix.
    let mut root_key = [0u8; 32];
    for (i, b) in root_key.iter_mut().enumerate() {
        *b = u8::try_from(i).expect("32-byte key");
    }

    let root = Capability::issue(
        "reader",
        &root_key,
        vec![Caveat::PathPrefix {
            prefix: "/pages".into(),
        }],
    )
    .unwrap();

    let mid = root
        .attenuate(Caveat::PathPrefix {
            prefix: "/pages/blog".into(),
        })
        .unwrap();
    let leaf = mid
        .attenuate(Caveat::PathPrefix {
            prefix: "/pages/blog/post-1".into(),
        })
        .unwrap();

    let keys = |id: &str| -> Option<[u8; 32]> {
        if id == "reader" {
            Some(root_key)
        } else {
            None
        }
    };
    let v = CapVerifier { root_keys: &keys };

    let ctx = ReqCtx {
        method: 1,
        path: "/pages/blog/post-1",
        audience: "",
        now_unix_secs: 1_700_000_500,
    };
    v.verify(&leaf, &ctx)
        .expect("attenuated cap on its exact path must verify");

    // The leaf cap MUST be refused on a sibling article.
    let other_ctx = ReqCtx {
        method: 1,
        path: "/pages/blog/post-2",
        audience: "",
        now_unix_secs: 1_700_000_500,
    };
    assert!(v.verify(&leaf, &other_ctx).is_err());
}

#[test]
fn trusted_fetch_end_to_end() {
    // Full stack: ML-DSA origin → KT log → 2 witnesses cosign → TrustPolicy
    // → signed .btp doc served by Server → Client::get_trusted enforces.
    // ml-dsa verification needs a large stack in debug builds.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            use btp::crypto::{MlDsa87Signer, Signer};
            use btp::doc::{BlockType, Document};
            use btp::ktlog::{Log, LogEntry};
            use btp::proto::{Client, Server};
            use btp::transport::{TcpListener, TcpTransport};
            use btp::trust::{OriginAnchor, TrustPolicy};
            use btp::witness::{Cosignature, WitnessedSth};
            use std::collections::HashSet;

            // Mint origin key, record in KT log, cosign STH with 2 witnesses.
            let origin = MlDsa87Signer::generate();
            let pk = origin.public_key();
            let mut log = Log::new();
            let entry = LogEntry {
                origin: pk.fingerprint().hex(),
                pk: pk.bytes.clone(),
                timestamp: 1_700_000_000,
            };
            log.append(entry.clone());
            let proof = log.prove_inclusion(0).unwrap();
            let sth = log.sth_unsigned(1_700_000_100);

            let w1 = MlDsa87Signer::generate();
            let w2 = MlDsa87Signer::generate();
            let mut accepted = HashSet::new();
            accepted.insert(w1.public_key().fingerprint());
            accepted.insert(w2.public_key().fingerprint());

            let ws = WitnessedSth {
                sth: sth.clone(),
                cosigs: vec![Cosignature::issue(&w1, &sth), Cosignature::issue(&w2, &sth)],
            };
            let mut policy = TrustPolicy::new(accepted, 2);
            policy
                .anchor(OriginAnchor {
                    entry,
                    inclusion: proof,
                    witnessed_sth: ws,
                })
                .unwrap();

            // Build a signed document.
            let doc = Document::build(
                "Trusted page",
                "en",
                &origin,
                vec![(BlockType::TextMarkdown, b"# Trusted!\n".to_vec())],
            )
            .unwrap();
            let doc_bytes = doc.encode().unwrap();

            // Stand up server + TCP listener.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let bytes_for_handler = doc_bytes.clone();
            let server_thread = std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let (transport, _peer) = listener.accept().unwrap();
                    let bytes_for_handler = bytes_for_handler.clone();
                    let server = Server::new(
                        transport,
                        Box::new(move |_path: &str| {
                            Ok(("application/btp".to_string(), bytes_for_handler.clone()))
                        }),
                    );
                    let _ = server.serve_once();
                })
                .unwrap();

            // Client with trust policy fetches and validates.
            let client = Client::with_trust(TcpTransport::connect(addr).unwrap(), policy);
            let trusted_doc = client
                .get_trusted("/", None)
                .expect("trusted fetch must succeed");
            assert_eq!(trusted_doc.manifest.title, "Trusted page");
            assert_eq!(trusted_doc.manifest.author.fingerprint(), pk.fingerprint());

            server_thread.join().unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn graceful_close_propagates_over_tcp() {
    use btp::proto::{Client, Server};
    use btp::transport::{TcpListener, TcpTransport};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = std::thread::spawn(move || {
        let (transport, _peer) = listener.accept().unwrap();
        let server = Server::new(
            transport,
            Box::new(|_: &str| Err(btp::frame::Status::NotFound)),
        );
        // Serve until the peer closes — server.serve_once() returns Err
        // with a "peer closed" message in the Protocol variant.
        let mut closed_cleanly = false;
        loop {
            match server.serve_once() {
                Ok(()) => {}
                Err(btp::Error::Protocol(s)) if s.contains("peer closed") => {
                    closed_cleanly = true;
                    break;
                }
                Err(_) => break,
            }
        }
        closed_cleanly
    });

    let client = Client::new(TcpTransport::connect(addr).unwrap());
    // Do one successful PING first to prove the connection works.
    client.ping().expect("ping must round-trip");
    // Then gracefully close.
    client.close(0, "test done").unwrap();

    let closed_cleanly = server_thread.join().unwrap();
    assert!(
        closed_cleanly,
        "server must observe graceful peer close, not just EOF"
    );
}

#[test]
fn classical_and_mldsa_keys_are_distinguishable() {
    // Sanity: an Ed25519 dev key and an ML-DSA-87 key have non-overlapping
    // suite tags, fingerprints, and public-key sizes.
    let ed = ClassicalEd25519::generate();
    let ml = MlDsa87Signer::generate();
    assert_eq!(ed.public_key().bytes.len(), 32);
    assert_eq!(ml.public_key().bytes.len(), 2592);
    assert_ne!(ed.public_key().fingerprint(), ml.public_key().fingerprint());

    // Cross-verifier dispatch: each key's signatures verify under its own
    // suite tag and only under its own suite tag.
    let msg = b"cross-suite hygiene";
    let s_ed = ed.sign(msg);
    let s_ml = ml.sign(msg);
    UniversalVerifier
        .verify(&ed.public_key(), msg, &s_ed)
        .unwrap();
    UniversalVerifier
        .verify(&ml.public_key(), msg, &s_ml)
        .unwrap();
    assert!(UniversalVerifier
        .verify(&ed.public_key(), msg, &s_ml)
        .is_err());
    assert!(UniversalVerifier
        .verify(&ml.public_key(), msg, &s_ed)
        .is_err());
}
