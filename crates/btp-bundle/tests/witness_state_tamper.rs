//! Sprint 54: witness rejects tampered state at replay.
//!
//! Closes audit INFO-8. After Phase 1 produces a valid state +
//! HMAC sidecar, the test mutates one byte of the state file and
//! asserts the restart fails with a clear HMAC-mismatch error.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
    let p = std::env::temp_dir().join(format!("btp-wit-tamper-{pid}-{n}-{nanos}"));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn witness_rejects_tampered_state() {
    let target = workspace_target_debug();
    let op_bin = target.join("btp-log-operator");
    let wit_bin = target.join("btp-witness");
    let ctl_bin = target.join("btpctl");
    if !op_bin.exists() || !wit_bin.exists() || !ctl_bin.exists() {
        eprintln!("SKIP: binaries not built");
        return;
    }

    let tmp = tempdir_like();
    let wit_key = tmp.join("wit-key.json");
    let user_key = tmp.join("user-key.json");
    let wit_state = tmp.join("wit-state.json");

    for k in [&wit_key, &user_key] {
        assert!(Command::new(&ctl_bin)
            .args(["genkey", "--ml-dsa", "--out"])
            .arg(k)
            .status()
            .unwrap()
            .success());
    }

    let op_port = pick_port();
    let wit_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");
    let wit_url = format!("http://127.0.0.1:{wit_port}");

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
            "1",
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
            "tamper-test.btp",
            "--key"
        ])
        .arg(&user_key)
        .status()
        .unwrap()
        .success());

    let pre_cosign = format!("{wit_url}/v1/witness/cosign?log={op_url}&tree_size=1");
    assert!(
        wait_url(&client, &pre_cosign, Duration::from_secs(10)),
        "witness should cosign tree_size=1"
    );

    wit1.stop();
    std::thread::sleep(Duration::from_millis(150));

    // Both files must exist.
    let mut hmac_path = wit_state.clone().into_os_string();
    hmac_path.push(".hmac");
    let hmac_path: PathBuf = hmac_path.into();
    assert!(wit_state.exists(), "state file must exist");
    assert!(hmac_path.exists(), "HMAC sidecar must exist");

    // Tamper one byte of the JSON state. Flip the last `}` to `]` —
    // syntactically invalid JSON, but the HMAC check should fire
    // BEFORE the JSON parse, so the error we see should be the HMAC
    // mismatch, not a parse error.
    let mut bytes = std::fs::read(&wit_state).unwrap();
    let n = bytes.len();
    bytes[n - 2] = b'X'; // overwrite a content byte (not the trailing newline)
    std::fs::write(&wit_state, &bytes).unwrap();

    // Try to restart on the tampered file. Daemon MUST exit non-zero.
    let wit_port2 = pick_port();
    let mut child = Command::new(&wit_bin)
        .args([
            "--bind",
            &format!("127.0.0.1:{wit_port2}"),
            "--key",
            wit_key.to_str().unwrap(),
            "--state",
            wit_state.to_str().unwrap(),
            "--watch",
            &op_url,
            "--poll-secs",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("witness did not exit on tampered state — INFO-8 not closed");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("try_wait: {e}"),
        }
    };
    assert!(!status.success(), "witness should reject tampered state");
    let output = child
        .wait_with_output()
        .unwrap_or_else(|_| std::process::Output {
            status,
            stdout: vec![],
            stderr: vec![],
        });
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("HMAC") || err.contains("hmac") || err.to_lowercase().contains("mismatch"),
        "expected HMAC error in stderr, got: {err}"
    );

    eprintln!(
        "✓ tampered state rejected at replay: {}",
        err.lines().next().unwrap_or("(no stderr)")
    );
}
