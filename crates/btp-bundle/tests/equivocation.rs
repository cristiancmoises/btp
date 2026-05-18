//! Witness equivocation-detection integration test.
//!
//! Spawns a real `btp-witness` watching an **adversarial stub
//! operator** implemented inline. The stub serves a real ML-DSA-87
//! identity and signs every STH it returns — but it serves two
//! different `root_hash` values at the same `tree_size=1` on
//! alternating GETs of `/v1/log/sth`.
//!
//! Expected behaviour, per SPEC-OPERATOR-WITNESS-API §4.2 + §5 and the
//! witness implementation:
//!
//! 1. Witness polls, sees STH#A at tree_size=1, verifies the operator
//!    signature, cosigns it.
//! 2. Witness polls again, sees STH#B at tree_size=1 (same size,
//!    different root). The operator signature on STH#B is valid (the
//!    stub signed both), so the witness can't reject on signature
//!    grounds — it must catch this at the equivocation check.
//! 3. Witness marks the log misbehaving, refuses further cosignatures
//!    with HTTP 409, and exposes the equivocation via
//!    `/v1/witness/misbehavior`.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use btp::crypto::{MlDsa87Signer, Signer};
use btp::ktlog::Sth;
use tokio::sync::Mutex;

// ---------- daemon lifecycle (mirrors end_to_end.rs) ----------

fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let p = l.local_addr().expect("local_addr").port();
    drop(l);
    p
}

fn wait_url(client: &reqwest::Client, url: &str, max: Duration) -> bool {
    let deadline = Instant::now() + max;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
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
    fn spawn(bin: &Path, name: &'static str, args: &[&str]) -> Self {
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

// ---------- adversarial stub operator ----------

/// State shared between the stub HTTP server and the test driver.
struct StubState {
    signer: MlDsa87Signer,
    /// Toggle: `false` → serve root_a; `true` → serve root_b. Flipped
    /// on every GET of /v1/log/sth.
    serve_b: bool,
    root_a: [u8; 32],
    root_b: [u8; 32],
    /// Counter for diagnostics.
    sth_requests: u64,
}

/// Spawn the stub on `port` against a tokio runtime owned by the caller.
/// Returns a handle that drops the tokio task on test end.
fn spawn_stub_operator(rt: &tokio::runtime::Runtime, port: u16) -> Arc<Mutex<StubState>> {
    let signer = MlDsa87Signer::generate();
    let state = Arc::new(Mutex::new(StubState {
        signer,
        serve_b: false,
        root_a: [0x11u8; 32],
        root_b: [0x22u8; 32],
        sth_requests: 0,
    }));
    let state_for_task = Arc::clone(&state);
    rt.spawn(async move {
        use axum::extract::State;
        use axum::response::Json;
        use axum::routing::get;
        use axum::Router;
        use serde_json::json;

        async fn h_identity(State(s): State<Arc<Mutex<StubState>>>) -> Json<serde_json::Value> {
            let g = s.lock().await;
            let pk = g.signer.public_key();
            Json(json!({
                "operator_name": "Adversarial Stub",
                "pk": { "suite": pk.suite as u8, "bytes": hex::encode(&pk.bytes) },
                "not_before": 0u64,
                "not_after": u64::MAX,
                "log_url": "stub",
            }))
        }

        async fn h_sth(State(s): State<Arc<Mutex<StubState>>>) -> Json<serde_json::Value> {
            let mut g = s.lock().await;
            g.sth_requests += 1;
            // Flip after the first request: first call returns root_a,
            // subsequent calls alternate. This guarantees the witness
            // sees a DIFFERENT root_hash at the same tree_size=1.
            let root = if g.serve_b { g.root_b } else { g.root_a };
            g.serve_b = !g.serve_b;
            let sth = Sth {
                tree_size: 1,
                root_hash: btp::crypto::Digest(root),
                timestamp: 1700000000,
            };
            let sig = g.signer.sign(&sth.signing_bytes());
            Json(json!({
                "tree_size": 1,
                "root_hash": hex::encode(root),
                "timestamp": 1700000000u64,
                "operator_signature": { "suite": sig.suite as u8, "bytes": hex::encode(&sig.bytes) },
            }))
        }

        let app = Router::new()
            .route("/v1/log/identity", get(h_identity))
            .route("/v1/log/sth", get(h_sth))
            .with_state(state_for_task);
        let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .expect("bind stub");
        axum::serve(listener, app).await.expect("serve stub");
    });
    state
}

#[test]
fn witness_detects_equivocation() {
    let target = workspace_target_debug();
    let wit_bin = target.join("btp-witness");
    if !wit_bin.exists() {
        eprintln!("SKIP: btp-witness not built. Run `cargo build --workspace` first.");
        return;
    }

    // Standalone tokio runtime hosts the stub operator. The witness
    // runs in its own process and talks to us over HTTP.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");

    let op_port = pick_port();
    let wit_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");
    let wit_url = format!("http://127.0.0.1:{wit_port}");

    // Spawn the adversarial operator (in-process tokio task).
    let _stub_state = spawn_stub_operator(&rt, op_port);

    // Wait for the stub to be ready.
    let client = reqwest::Client::new();
    assert!(
        wait_url(
            &client,
            &format!("{op_url}/v1/log/identity"),
            Duration::from_secs(5)
        ),
        "stub operator never became ready"
    );

    // Spawn the real witness watching the stub. Poll every 1s.
    let _wit = Daemon::spawn(
        &wit_bin,
        "btp-witness",
        &[
            "--bind",
            &format!("127.0.0.1:{wit_port}"),
            "--witness-name",
            "EquivWit",
            "--watch",
            &op_url,
            "--poll-secs",
            "1",
        ],
    );
    assert!(
        wait_url(
            &client,
            &format!("{wit_url}/v1/witness/identity"),
            Duration::from_secs(5)
        ),
        "witness never became ready"
    );

    // Wait for the witness to:
    //   1. Poll once  → cosign STH#A at tree_size=1
    //   2. Poll again → see STH#B at tree_size=1, detect equivocation,
    //                   mark the log misbehaving.
    //
    // With --poll-secs=1, two polls happen within 3 seconds. Give 8s
    // to absorb scheduling jitter.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut misbehavior = serde_json::Value::Null;
    let mut sth_request_count = 0u64;
    while Instant::now() < deadline {
        let resp = rt.block_on(async {
            client
                .get(format!("{wit_url}/v1/witness/misbehavior"))
                .send()
                .await?
                .json::<serde_json::Value>()
                .await
        });
        if let Ok(v) = resp {
            if v.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                misbehavior = v;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // Snapshot the stub's request counter for diagnostics.
    rt.block_on(async {
        let g = _stub_state.lock().await;
        sth_request_count = g.sth_requests;
    });

    assert!(
        !misbehavior.is_null()
            && misbehavior
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false),
        "witness never reported misbehavior (stub served {sth_request_count} STH requests)"
    );

    let entries = misbehavior.as_array().unwrap();
    assert_eq!(entries.len(), 1, "expected exactly one misbehavior entry");
    let entry = &entries[0];
    assert_eq!(entry["log_url"], op_url, "misbehavior log_url mismatch");
    let reason = entry["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("tree_size 1")
            || reason.contains("equivocat")
            || reason.contains("two STHs"),
        "misbehavior reason should mention the equivocation: got {reason:?}"
    );

    // Now confirm /v1/witness/cosign returns 409 Conflict for the
    // affected log. (Per SPEC §4.2: a witness that has detected an
    // inconsistency MUST refuse further cosignatures with 409.)
    let cosign_status = rt.block_on(async {
        client
            .get(format!(
                "{wit_url}/v1/witness/cosign?log={op_url}&tree_size=1"
            ))
            .send()
            .await
            .map(|r| r.status())
    });
    assert!(
        cosign_status
            .as_ref()
            .map(|s| s.as_u16() == 409)
            .unwrap_or(false),
        "/v1/witness/cosign should return 409 after equivocation, got {cosign_status:?}"
    );

    eprintln!("✓ equivocation detected after {sth_request_count} STH requests; witness flipped to misbehaving");
}
