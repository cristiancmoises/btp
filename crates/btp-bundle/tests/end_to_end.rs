//! End-to-end integration test for the operator + witness HTTP API.
//!
//! Spawns a real `btp-log-operator` and `btp-witness` from the
//! workspace `target/` directory, submits an origin via the
//! `/v1/log/submit` endpoint, waits for the witness to cosign the new
//! STH, then assembles an `OriginAnchor` via the bundle client and
//! asserts that the result verifies under a fresh `TrustPolicy`.
//!
//! This test exercises the full wire protocol — JSON encodings,
//! HTTP status codes, operator-signature verification, consistency
//! proof handling, witness threshold logic — that the in-process
//! unit tests in `crates/btp/` deliberately do not cover.
//!
//! ## Skipping
//!
//! The test is gated on the daemons existing under `target/debug/`.
//! When run from `cargo test --workspace` after a default build, both
//! binaries are present and the test runs. When binaries are missing
//! (e.g. partial builds in CI), the test prints a skip message and
//! passes — better than failing in environments that build the
//! library only.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Pick an OS-assigned ephemeral port by binding to 0 and closing.
fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let p = l.local_addr().expect("local_addr").port();
    drop(l);
    p
}

/// Wait up to `max` for `url` to return a 2xx response.
fn wait_ready(client: &reqwest::Client, url: &str, max: Duration) -> bool {
    let deadline = Instant::now() + max;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async move {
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

/// Run a child until it exits or the test drops it.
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
    // CARGO_MANIFEST_DIR points to crates/btp-bundle. Walk up to find
    // the workspace target dir.
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop(); // crates/btp-bundle → workspace root
    p.push("target");
    p.push("debug");
    p
}

#[test]
fn end_to_end_submit_witness_anchor() {
    let target = workspace_target_debug();
    let op_bin = target.join("btp-log-operator");
    let wit_bin = target.join("btp-witness");
    let ctl_bin = target.join("btpctl");
    if !op_bin.exists() || !wit_bin.exists() || !ctl_bin.exists() {
        eprintln!(
            "SKIP: required binaries not built. Run `cargo build --workspace` first.\n  expected: {op_bin:?}\n  expected: {wit_bin:?}\n  expected: {ctl_bin:?}"
        );
        return;
    }

    let op_port = pick_port();
    let wit_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");
    let wit_url = format!("http://127.0.0.1:{wit_port}");

    // 1. Spawn operator.
    let _op = Daemon::spawn(
        &op_bin,
        "btp-log-operator",
        &[
            "--bind",
            &format!("127.0.0.1:{op_port}"),
            "--operator-name",
            "IT-Operator",
        ],
    );
    let client = reqwest::Client::new();
    assert!(
        wait_ready(
            &client,
            &format!("{op_url}/v1/log/identity"),
            Duration::from_secs(5)
        ),
        "operator never became ready"
    );

    // 2. Spawn witness watching the operator.
    let _wit = Daemon::spawn(
        &wit_bin,
        "btp-witness",
        &[
            "--bind",
            &format!("127.0.0.1:{wit_port}"),
            "--witness-name",
            "IT-Witness",
            "--watch",
            &op_url,
            "--poll-secs",
            "1",
        ],
    );
    assert!(
        wait_ready(
            &client,
            &format!("{wit_url}/v1/witness/identity"),
            Duration::from_secs(5)
        ),
        "witness never became ready"
    );

    // 3. Generate ML-DSA-87 key and submit an origin via btpctl.
    let tmpdir = tempdir_like();
    let key_path = tmpdir.join("key.json");
    let bundle_path = tmpdir.join("bundle.json");
    assert!(
        Command::new(&ctl_bin)
            .args(["genkey", "--ml-dsa", "--out"])
            .arg(&key_path)
            .status()
            .expect("genkey")
            .success(),
        "genkey failed"
    );
    assert!(
        Command::new(&ctl_bin)
            .args([
                "trust",
                "submit-origin",
                "--operator",
                &op_url,
                "--origin",
                "it-origin.btp",
                "--key"
            ])
            .arg(&key_path)
            .status()
            .expect("submit-origin")
            .success(),
        "submit-origin failed"
    );

    // 4. Wait for the witness to cosign the post-submit STH (tree_size=1).
    //    Witness polls every 1s; give it up to 8s.
    let cosign_url = format!("{wit_url}/v1/witness/cosign?log={op_url}&tree_size=1");
    let cosigned = wait_ready(&client, &cosign_url, Duration::from_secs(8));
    assert!(cosigned, "witness never cosigned tree_size=1");

    // 5. Assemble the anchor via btpctl trust fetch-anchor.
    let status = Command::new(&ctl_bin)
        .args([
            "trust",
            "fetch-anchor",
            "--operator",
            &op_url,
            "--witness",
            &wit_url,
            "--origin",
            "it-origin.btp",
            "--out",
        ])
        .arg(&bundle_path)
        .status()
        .expect("fetch-anchor");
    assert!(status.success(), "fetch-anchor failed");

    // 6. The bundle must contain exactly one anchor for our origin
    //    with one valid cosignature.
    let bundle_bytes = std::fs::read_to_string(&bundle_path).expect("read bundle");
    let anchors: Vec<btp::trust::OriginAnchor> =
        serde_json::from_str(&bundle_bytes).expect("parse bundle");
    assert_eq!(anchors.len(), 1, "expected exactly one anchor in bundle");
    let a = &anchors[0];
    assert_eq!(a.entry.origin, "it-origin.btp", "wrong origin");
    assert_eq!(
        a.witnessed_sth.cosigs.len(),
        1,
        "expected exactly one cosig"
    );
    assert_eq!(a.witnessed_sth.sth.tree_size, 1, "STH tree_size mismatch");

    // 7. The witness's PK must verify the cosignature over the STH's
    //    signing bytes — this is what TrustPolicy checks too, but
    //    asserting it here directly catches wire-decode bugs that
    //    might leave the cosig structurally valid but cryptographically
    //    wrong.
    use btp::crypto::{UniversalVerifier, Verifier};
    let cs = &a.witnessed_sth.cosigs[0];
    UniversalVerifier
        .verify(
            &cs.witness_pk,
            &a.witnessed_sth.sth.signing_bytes(),
            &cs.signature,
        )
        .expect("cosignature must verify");

    // 8. The anchor must verify under a TrustPolicy whose accepted
    //    witness set contains the witness's fingerprint, with
    //    threshold = 1. This is the same check `Client::get_trusted`
    //    performs on every fetch.
    let mut accepted = std::collections::HashSet::new();
    accepted.insert(cs.witness_pk.fingerprint());
    let mut policy = btp::trust::TrustPolicy::new(accepted, 1);
    policy
        .anchor(a.clone())
        .expect("TrustPolicy must accept the anchor");

    eprintln!("✓ end-to-end OK: submit → witness cosign → fetch-anchor → policy verify");
}

/// Make a per-test scratch directory. Avoids pulling in the `tempfile`
/// crate (and a new dep just for one test).
fn tempdir_like() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("btp-bundle-it-{pid}-{n}-{nanos}"));
    std::fs::create_dir_all(&p).expect("mkdir tmp");
    p
}
