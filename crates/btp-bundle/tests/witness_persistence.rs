//! Witness persistence: cosig history + misbehavior records survive
//! restart. Without this property, a witness restart silently forgets
//! every prior cosignature, breaking equivocation detection against
//! pre-restart STHs.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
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
    fn spawn(bin: &Path, name: &'static str, args: &[&str]) -> Self {
        let child = Command::new(bin)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {name}: {e}"));
        Self { child, name }
    }
    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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

fn tempdir_like() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("btp-wit-persist-{pid}-{n}-{nanos}"));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn witness_cosig_history_survives_restart() {
    let target = workspace_target_debug();
    let op_bin = target.join("btp-log-operator");
    let wit_bin = target.join("btp-witness");
    let ctl_bin = target.join("btpctl");
    if !op_bin.exists() || !wit_bin.exists() || !ctl_bin.exists() {
        eprintln!("SKIP: binaries not built");
        return;
    }

    let tmp = tempdir_like();
    let user_key = tmp.join("user-key.json");
    let wit_key = tmp.join("wit-key.json");
    let wit_state = tmp.join("wit-state.json");

    // Stable witness key across restart (otherwise the cosig
    // verification on replay would still pass structurally — we are
    // not re-verifying on replay — but a fresh key would mean the
    // post-restart witness identity differs from the pre-restart one).
    assert!(Command::new(&ctl_bin)
        .args(["genkey", "--ml-dsa", "--out"])
        .arg(&wit_key)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&ctl_bin)
        .args(["genkey", "--ml-dsa", "--out"])
        .arg(&user_key)
        .status()
        .unwrap()
        .success());

    let op_port = pick_port();
    let wit_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");
    let wit_url = format!("http://127.0.0.1:{wit_port}");

    // --- Phase 1: operator + witness up, submit, wait for cosign ---
    let _op = Daemon::spawn(
        &op_bin,
        "btp-log-operator",
        &["--bind", &format!("127.0.0.1:{op_port}")],
    );
    let client = reqwest::Client::new();
    assert!(wait_url(
        &client,
        &format!("{op_url}/v1/log/identity"),
        Duration::from_secs(5)
    ));

    let wit1 = Daemon::spawn(
        &wit_bin,
        "btp-witness-1",
        &[
            "--bind",
            &format!("127.0.0.1:{wit_port}"),
            "--key",
            wit_key.to_str().unwrap(),
            "--state",
            wit_state.to_str().unwrap(),
            "--watch",
            &op_url,
            "--poll-secs",
            "5",
        ],
    );
    assert!(wait_url(
        &client,
        &format!("{wit_url}/v1/witness/identity"),
        Duration::from_secs(5)
    ));

    assert!(Command::new(&ctl_bin)
        .args([
            "trust",
            "submit-origin",
            "--operator",
            &op_url,
            "--origin",
            "wit-persist.btp",
            "--key"
        ])
        .arg(&user_key)
        .status()
        .unwrap()
        .success());

    // Wait for the witness to cosign tree_size=1.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pre_cosign_url = format!("{wit_url}/v1/witness/cosign?log={op_url}&tree_size=1");
    assert!(
        wait_url(&client, &pre_cosign_url, Duration::from_secs(10)),
        "witness never cosigned tree_size=1"
    );

    let pre: serde_json::Value = rt.block_on(async {
        client
            .get(&pre_cosign_url)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    let pre_sig_hex = pre["cosignature"]["signature"]["bytes"]
        .as_str()
        .expect("sig")
        .to_string();
    assert!(!pre_sig_hex.is_empty());

    wit1.stop();
    std::thread::sleep(Duration::from_millis(150));

    // State file must exist and contain a cosig.
    let state_raw = std::fs::read_to_string(&wit_state).expect("state file");
    assert!(
        state_raw.contains("\"cosigs\""),
        "state snapshot missing cosigs: {state_raw}"
    );
    assert!(
        state_raw.contains("\"sig_hex\""),
        "state snapshot missing sig_hex"
    );

    // --- Phase 2: restart witness on fresh port, same state file ---
    let wit_port2 = pick_port();
    let wit_url2 = format!("http://127.0.0.1:{wit_port2}");
    let _wit2 = Daemon::spawn(
        &wit_bin,
        "btp-witness-2",
        &[
            "--bind",
            &format!("127.0.0.1:{wit_port2}"),
            "--key",
            wit_key.to_str().unwrap(),
            "--state",
            wit_state.to_str().unwrap(),
            "--watch",
            &op_url,
            "--poll-secs",
            "5",
        ],
    );
    assert!(wait_url(
        &client,
        &format!("{wit_url2}/v1/witness/identity"),
        Duration::from_secs(5)
    ));

    let post: serde_json::Value = rt.block_on(async {
        client
            .get(format!(
                "{wit_url2}/v1/witness/cosign?log={op_url}&tree_size=1"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    let post_sig_hex = post["cosignature"]["signature"]["bytes"]
        .as_str()
        .expect("sig")
        .to_string();

    assert_eq!(
        pre_sig_hex, post_sig_hex,
        "cosignature changed across restart — replay didn't preserve signature"
    );
    eprintln!(
        "✓ witness cosig history survived restart (sig prefix: {})",
        &pre_sig_hex[..16]
    );
}
