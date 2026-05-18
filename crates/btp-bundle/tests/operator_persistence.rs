//! Journal-persistence integration test.
//!
//! Spawns a real `btp-log-operator` with `--journal`, submits an
//! origin, stops the daemon, restarts it pointing at the same
//! journal + key, and asserts:
//!
//! 1. The replayed log produces the same `tree_size` and `root_hash`
//!    in its post-restart STH.
//! 2. `/v1/log/find?origin=...` returns the same indices.
//! 3. `/v1/log/entry?index=...` returns the same entry.
//!
//! This is the property a production deployment depends on: a
//! restart MUST NOT lose state, and MUST NOT produce a different
//! root_hash for the same set of entries (otherwise witnesses
//! cosigning the post-restart STH would detect equivocation against
//! their pre-restart record).

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
    let p = std::env::temp_dir().join(format!("btp-persist-{pid}-{n}-{nanos}"));
    std::fs::create_dir_all(&p).expect("mkdir tmp");
    p
}

#[test]
fn operator_state_survives_restart() {
    let target = workspace_target_debug();
    let op_bin = target.join("btp-log-operator");
    let ctl_bin = target.join("btpctl");
    if !op_bin.exists() || !ctl_bin.exists() {
        eprintln!("SKIP: operator/btpctl not built");
        return;
    }

    let tmp = tempdir_like();
    let key_path = tmp.join("op-key.json");
    let user_key = tmp.join("user-key.json");
    let journal = tmp.join("log.journal");

    // Mint the operator's signing key via btpctl genkey, so the
    // restart can re-load the same key from disk. We can't use
    // MlDsa87Signer::generate() in-process because the secret-key
    // bytes aren't exposed on the public API — that's by design.
    assert!(Command::new(&ctl_bin)
        .args(["genkey", "--ml-dsa", "--out"])
        .arg(&key_path)
        .status()
        .expect("genkey op-key")
        .success());

    let op_port = pick_port();
    let op_url = format!("http://127.0.0.1:{op_port}");

    // --- Phase 1: start daemon, submit an origin, capture the STH ---
    let op1 = Daemon::spawn(
        &op_bin,
        "btp-log-operator-1",
        &[
            "--bind",
            &format!("127.0.0.1:{op_port}"),
            "--operator-name",
            "PersistTest",
            "--key",
            key_path.to_str().unwrap(),
            "--journal",
            journal.to_str().unwrap(),
        ],
    );
    let client = reqwest::Client::new();
    assert!(wait_url(
        &client,
        &format!("{op_url}/v1/log/identity"),
        Duration::from_secs(5)
    ));

    assert!(Command::new(&ctl_bin)
        .args(["genkey", "--ml-dsa", "--out"])
        .arg(&user_key)
        .status()
        .expect("genkey")
        .success());
    assert!(Command::new(&ctl_bin)
        .args([
            "trust",
            "submit-origin",
            "--operator",
            &op_url,
            "--origin",
            "persist.btp",
            "--key"
        ])
        .arg(&user_key)
        .status()
        .expect("submit")
        .success());

    // Capture the pre-restart STH.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pre_sth: serde_json::Value = rt.block_on(async {
        client
            .get(format!("{op_url}/v1/log/sth"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    let pre_size = pre_sth["tree_size"].as_u64().expect("tree_size");
    let pre_root = pre_sth["root_hash"]
        .as_str()
        .expect("root_hash")
        .to_string();
    assert_eq!(pre_size, 1, "expected exactly one entry after one submit");

    // Stop the daemon cleanly. The journal Mutex<File> drops on
    // process exit; O_APPEND writes are durable by the time the
    // process returns.
    op1.stop();

    // Use a fresh port for op2: even after kill+wait the OS may keep
    // the listener in TIME_WAIT, blocking immediate rebind. The
    // persistence property doesn't care about port reuse.
    let op_port2 = pick_port();
    let op_url2 = format!("http://127.0.0.1:{op_port2}");

    // --- Phase 2: restart pointing at the same journal + key ---
    let op2 = Daemon::spawn(
        &op_bin,
        "btp-log-operator-2",
        &[
            "--bind",
            &format!("127.0.0.1:{op_port2}"),
            "--operator-name",
            "PersistTest",
            "--key",
            key_path.to_str().unwrap(),
            "--journal",
            journal.to_str().unwrap(),
        ],
    );
    assert!(
        wait_url(
            &client,
            &format!("{op_url2}/v1/log/identity"),
            Duration::from_secs(5)
        ),
        "second operator failed to start after replay"
    );

    let post_sth: serde_json::Value = rt.block_on(async {
        client
            .get(format!("{op_url2}/v1/log/sth"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    let post_size = post_sth["tree_size"].as_u64().expect("tree_size");
    let post_root = post_sth["root_hash"]
        .as_str()
        .expect("root_hash")
        .to_string();

    // The two STHs MUST agree on (tree_size, root_hash). They will
    // differ on `timestamp` because the operator regenerates the STH
    // on startup, and the operator_signature differs because ML-DSA
    // signing in this crate is deterministic over the message but the
    // message includes the timestamp.
    assert_eq!(
        pre_size, post_size,
        "tree_size changed across restart: {pre_size} → {post_size}"
    );
    assert_eq!(
        pre_root, post_root,
        "root_hash changed across restart: {pre_root} → {post_root}"
    );

    // find + entry round-trip.
    let find: serde_json::Value = rt.block_on(async {
        client
            .get(format!("{op_url2}/v1/log/find?origin=persist.btp"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    let indices = find["indices"].as_array().expect("indices");
    assert_eq!(
        indices.len(),
        1,
        "expected exactly one index for persist.btp"
    );
    assert_eq!(indices[0].as_u64(), Some(0));

    let entry: serde_json::Value = rt.block_on(async {
        client
            .get(format!("{op_url2}/v1/log/entry?index=0"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    assert_eq!(entry["entry"]["origin"].as_str(), Some("persist.btp"));

    drop(op2);
    eprintln!("✓ operator state survived restart: tree_size={post_size} root_hash={post_root}");
}
