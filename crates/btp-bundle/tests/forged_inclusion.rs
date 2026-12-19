//! Operator-side negative test: an adversarial operator serves a
//! structurally-valid but cryptographically wrong inclusion proof,
//! and the bundle client (after the Sprint 41 fix) must reject it.
//!
//! ## What this proves
//!
//! Before Sprint 41, `AnchorBuilder::build` trusted whatever
//! inclusion proof the operator returned and embedded it verbatim
//! in the resulting `OriginAnchor`. This is a real security gap:
//! the witness threshold protects against a fake `root_hash`, but
//! a malicious operator could serve a real root with a forged
//! `audit_path` that doesn't actually anchor the requested leaf.
//! The witness, having only seen the STH, can't catch this — only
//! the bundle client, which has both the entry and the root, can.
//!
//! After Sprint 41, `build` calls `verify_inclusion(proof, leaf, root)`
//! before returning. This test confirms that an adversarial operator
//! cannot smuggle a bad anchor through.

use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use btp::crypto::MlDsa87Signer;
use btp::crypto::Signer;
use btp::ktlog::{Log, LogEntry};
use tokio::sync::Mutex;

fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let p = l.local_addr().expect("local_addr").port();
    drop(l);
    p
}

/// Adversarial operator state. Hosts an honest 1-entry log but serves
/// a deliberately-forged audit_path on `/v1/log/inclusion`.
struct StubState {
    signer: MlDsa87Signer,
    log: Log,
    log_url: String,
}

fn spawn_stub(rt: &tokio::runtime::Runtime, port: u16) -> Arc<Mutex<StubState>> {
    let signer = MlDsa87Signer::generate();
    let mut log = Log::new();
    log.append(LogEntry {
        origin: "victim.btp".to_string(),
        pk: vec![0xAB; 32],
        timestamp: 1700000000,
    });
    let state = Arc::new(Mutex::new(StubState {
        signer,
        log,
        log_url: format!("http://127.0.0.1:{port}"),
    }));
    let state_for_task = Arc::clone(&state);
    rt.spawn(async move {
        use axum::extract::{Query, State};
        use axum::response::Json;
        use axum::routing::get;
        use axum::Router;
        use serde_json::json;

        async fn h_identity(State(s): State<Arc<Mutex<StubState>>>) -> Json<serde_json::Value> {
            let g = s.lock().await;
            let pk = g.signer.public_key();
            Json(json!({
                "operator_name": "Adversarial Inclusion Operator",
                "pk": { "suite": pk.suite as u8, "bytes": hex::encode(&pk.bytes) },
                "not_before": 0u64,
                "not_after": u64::MAX,
                "log_url": g.log_url.clone(),
            }))
        }

        async fn h_sth(State(s): State<Arc<Mutex<StubState>>>) -> Json<serde_json::Value> {
            let g = s.lock().await;
            let sth = g.log.sth_unsigned(1700000000);
            let sig = g.signer.sign(&sth.signing_bytes());
            Json(json!({
                "tree_size": sth.tree_size,
                "root_hash": hex::encode(sth.root_hash.0),
                "timestamp": sth.timestamp,
                "operator_signature": { "suite": sig.suite as u8, "bytes": hex::encode(&sig.bytes) },
            }))
        }

        // The field is never read; it only makes the query parameter required.
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct FindQuery { origin: String }
        async fn h_find(State(s): State<Arc<Mutex<StubState>>>, Query(q): Query<FindQuery>) -> Json<serde_json::Value> {
            let g = s.lock().await;
            let _ = &g; let _ = q;
            // Operator falsely claims the requested origin is at index 0.
            Json(json!({ "origin": "victim.btp", "indices": [0u64] }))
        }

        #[derive(serde::Deserialize)]
        struct EntryQuery { index: u64 }
        async fn h_entry(State(s): State<Arc<Mutex<StubState>>>, Query(q): Query<EntryQuery>) -> Json<serde_json::Value> {
            let g = s.lock().await;
            let e = g.log.entry(q.index).expect("entry");
            Json(json!({
                "entry": {
                    "origin": e.origin,
                    "pk": hex::encode(&e.pk),
                    "timestamp": e.timestamp,
                }
            }))
        }

        #[derive(serde::Deserialize)]
        struct InclQuery { index: u64, tree_size: u64 }
        async fn h_inclusion(State(_s): State<Arc<Mutex<StubState>>>, Query(q): Query<InclQuery>) -> Json<serde_json::Value> {
            // FORGE: return a non-empty audit_path. The tree has size 1,
            // so the honest proof is `audit_path: []` and verification
            // requires `leaf_hash == root_hash`. We return a path of
            // one bogus 32-byte sibling, which will compute a wrong root.
            let bogus = [0xCCu8; 32];
            Json(json!({
                "leaf_index": q.index,
                "tree_size": q.tree_size,
                "audit_path": [hex::encode(bogus)],
            }))
        }

        let app = Router::new()
            .route("/v1/log/identity", get(h_identity))
            .route("/v1/log/sth", get(h_sth))
            .route("/v1/log/find", get(h_find))
            .route("/v1/log/entry", get(h_entry))
            .route("/v1/log/inclusion", get(h_inclusion))
            .with_state(state_for_task);
        let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .expect("bind stub");
        axum::serve(listener, app).await.expect("serve stub");
    });
    state
}

#[test]
fn bundle_client_rejects_forged_inclusion_proof() {
    // `block_on` polls AnchorBuilder::build on this thread, and its ML-DSA-87
    // verification overflows the default ~2 MiB test stack in debug builds
    // on Rust 1.85. Run the body on a 16 MiB thread instead.
    std::thread::Builder::new()
        .name("forged_inclusion".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(rejects_forged_inclusion_proof)
        .unwrap()
        .join()
        .unwrap();
}

fn rejects_forged_inclusion_proof() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");

    let op_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");
    let _stub = spawn_stub(&rt, op_port);

    // Wait for stub to be ready.
    let client = reqwest::Client::new();
    let ready = rt.block_on(async {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(r) = client.get(format!("{op_url}/v1/log/identity")).send().await {
                if r.status().is_success() {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        false
    });
    assert!(ready, "adversarial stub never became ready");

    // Drive AnchorBuilder::build directly (no witness — we only care that
    // build() rejects on the inclusion-proof verification step).
    let result = rt.block_on(async {
        let op = btp_bundle::OperatorClient::new(op_url.clone()).expect("operator client");
        // Threshold 0 so the witness loop doesn't gate us — we want the
        // inclusion-proof check to be what fails.
        let builder = btp_bundle::AnchorBuilder::new(op)
            .with_witnesses(vec![])
            .with_threshold(0);
        builder.build("victim.btp").await
    });

    match result {
        Ok(_) => panic!(
            "AnchorBuilder accepted a forged inclusion proof — this is a security regression"
        ),
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                msg.contains("inclusion") || msg.contains("proof") || msg.contains("rejected"),
                "expected an inclusion-proof rejection, got: {msg}"
            );
            eprintln!("✓ bundle client correctly rejected forged inclusion proof: {msg}");
        }
    }
}
