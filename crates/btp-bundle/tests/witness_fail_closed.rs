//! Sprint 53: witness fails closed when consistency endpoint is
//! missing. Builds an adversarial stub operator that serves
//! /v1/log/sth at two different tree_sizes (2, then 3) but returns
//! 404 on /v1/log/consistency. A witness watching that stub MUST
//! cosign tree_size=2 (no prior to check against) but refuse to
//! cosign tree_size=3 without the proof.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use btp::crypto::{MlDsa87Signer, Signer};
use btp::ktlog::Sth;
use tokio::sync::Mutex;

fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn wait_url(client: &reqwest::Client, url: &str, max: Duration) -> bool {
    let deadline = Instant::now() + max;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        loop {
            if let Ok(r) = client.get(url).send().await {
                if r.status().is_success() {
                    return true;
                }
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    })
}

struct Daemon {
    child: Child,
    name: &'static str,
}
impl Daemon {
    fn spawn(bin: &std::path::Path, name: &'static str, args: &[&str]) -> Self {
        let child = Command::new(bin)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {name}: {e}"));
        Self { child, name }
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        eprintln!("  daemon stopped: {}", self.name);
    }
}

fn workspace_target_debug() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.push("target");
    p.push("debug");
    p
}

struct StubState {
    signer: MlDsa87Signer,
    sth_size: u64, // toggles 2 → 3
}

fn spawn_stub(rt: &tokio::runtime::Runtime, port: u16) -> Arc<Mutex<StubState>> {
    let signer = MlDsa87Signer::generate();
    let state = Arc::new(Mutex::new(StubState {
        signer,
        sth_size: 2,
    }));
    let state_task = Arc::clone(&state);
    rt.spawn(async move {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::response::Json;
        use axum::routing::get;
        use axum::Router;
        use serde_json::json;

        async fn identity(State(s): State<Arc<Mutex<StubState>>>) -> Json<serde_json::Value> {
            let g = s.lock().await;
            let pk = g.signer.public_key();
            Json(json!({
                "operator_name": "Sprint53 Stub",
                "pk": {"suite": pk.suite as u8, "bytes": hex::encode(&pk.bytes)},
                "not_before": 0, "not_after": u64::MAX, "log_url": "stub",
            }))
        }

        async fn sth(State(s): State<Arc<Mutex<StubState>>>) -> Json<serde_json::Value> {
            let mut g = s.lock().await;
            let size = g.sth_size;
            // Advance to size=3 on next request after first.
            if size == 2 {
                g.sth_size = 3;
            }
            let root = [size as u8; 32];
            let sth = Sth {
                tree_size: size,
                root_hash: btp::crypto::Digest(root),
                timestamp: 1700000000 + size,
            };
            let sig = g.signer.sign(&sth.signing_bytes());
            Json(json!({
                "tree_size": size,
                "root_hash": hex::encode(root),
                "timestamp": sth.timestamp,
                "operator_signature": {"suite": sig.suite as u8, "bytes": hex::encode(&sig.bytes)},
            }))
        }

        // No /v1/log/consistency endpoint — returns 404.
        async fn missing() -> StatusCode {
            StatusCode::NOT_FOUND
        }

        let app = Router::new()
            .route("/v1/log/identity", get(identity))
            .route("/v1/log/sth", get(sth))
            .route("/v1/log/consistency", get(missing))
            .with_state(state_task);
        let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        axum::serve(listener, app).await.unwrap();
    });
    state
}

#[test]
fn witness_fails_closed_without_consistency_proof() {
    let target = workspace_target_debug();
    let wit_bin = target.join("btp-witness");
    if !wit_bin.exists() {
        eprintln!("SKIP: btp-witness not built");
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let op_port = pick_port();
    let wit_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");
    let wit_url = format!("http://127.0.0.1:{wit_port}");

    let _stub = spawn_stub(&rt, op_port);
    let client = reqwest::Client::new();
    assert!(wait_url(
        &client,
        &format!("{op_url}/v1/log/identity"),
        Duration::from_secs(5)
    ));

    // Fail-closed: no --allow-no-consistency.
    let _wit = Daemon::spawn(
        &wit_bin,
        "btp-witness",
        &[
            "--bind",
            &format!("127.0.0.1:{wit_port}"),
            "--watch",
            &op_url,
            "--poll-secs",
            "1",
        ],
    );
    assert!(wait_url(
        &client,
        &format!("{wit_url}/v1/witness/identity"),
        Duration::from_secs(5)
    ));

    // Wait for first cosign (tree_size=2; no prior, so consistency
    // check is not triggered).
    let cosign_2 = format!("{wit_url}/v1/witness/cosign?log={op_url}&tree_size=2");
    assert!(
        wait_url(&client, &cosign_2, Duration::from_secs(8)),
        "witness should cosign first STH (no prior to check against)"
    );

    // Now wait long enough for the witness to poll again, see
    // tree_size=3, attempt consistency check, fail (404), and
    // refuse to cosign. Give 6s (~6 poll cycles at --poll-secs=1).
    std::thread::sleep(Duration::from_secs(6));

    let cosign_3 = format!("{wit_url}/v1/witness/cosign?log={op_url}&tree_size=3");
    let status = rt.block_on(async { client.get(&cosign_3).send().await.map(|r| r.status()).ok() });
    // Should be 404 (not cosigned) — the witness refused.
    assert_eq!(
        status.map(|s| s.as_u16()),
        Some(404),
        "witness should refuse to cosign tree_size=3 without consistency proof; got {status:?}"
    );

    eprintln!("✓ witness fails closed without consistency proof (tree_size=3 not cosigned)");
}
