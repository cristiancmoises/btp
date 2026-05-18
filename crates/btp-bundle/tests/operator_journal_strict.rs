//! Negative test: operator rejects a malformed journal at startup.
//!
//! Pre-creates a journal containing a deliberately-malformed line and
//! starts the operator pointing at it. The daemon MUST exit non-zero
//! before binding the listener — silent corruption recovery would be
//! a security regression (the in-memory log would diverge from
//! whatever a witness already cosigned).

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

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
    let p = std::env::temp_dir().join(format!("btp-journal-neg-{pid}-{n}-{nanos}"));
    std::fs::create_dir_all(&p).expect("mkdir tmp");
    p
}

fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let p = l.local_addr().expect("local_addr").port();
    drop(l);
    p
}

#[test]
fn malformed_journal_line_rejected_on_startup() {
    let target = workspace_target_debug();
    let op_bin = target.join("btp-log-operator");
    let ctl_bin = target.join("btpctl");
    if !op_bin.exists() || !ctl_bin.exists() {
        eprintln!("SKIP: operator/btpctl not built");
        return;
    }

    let tmp = tempdir_like();
    let key_path = tmp.join("op-key.json");
    let journal = tmp.join("log.journal");

    // Mint the operator key.
    assert!(Command::new(&ctl_bin)
        .args(["genkey", "--ml-dsa", "--out"])
        .arg(&key_path)
        .status()
        .expect("genkey")
        .success());

    // Write a deliberately-malformed journal: one valid line, then
    // a line missing the required `pk_hex` field. The replay loop
    // must fail on the second line and refuse to bind.
    let bad_journal = "{\"index\":0,\"origin\":\"good.btp\",\"pk_hex\":\"ab\",\"timestamp\":1}\n\
                      {\"index\":1,\"origin\":\"bad.btp\",\"timestamp\":2}\n";
    std::fs::write(&journal, bad_journal).expect("write bad journal");

    let port = pick_port();
    let output = Command::new(&op_bin)
        .args([
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--operator-name",
            "NegTest",
            "--key",
            key_path.to_str().unwrap(),
            "--journal",
            journal.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Bound the wait so a hung daemon (test regression) still
        // fails fast rather than blocking the suite.
        .spawn()
        .expect("spawn operator");

    // Wait up to 3s for the daemon to exit with the replay error.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut child = output;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("operator did not exit within 3s — malformed journal was tolerated");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("try_wait: {e}"),
        }
    };

    assert!(
        !exit_status.success(),
        "operator exited 0 on malformed journal — should have failed"
    );

    // Read the daemon's stderr (it failed before our wait_url loop
    // had a chance, so stderr is the source of truth here).
    let output = child.wait_with_output().unwrap_or_else(|_| {
        // The child already wait()ed inside the loop; recover stderr
        // from a fresh path.
        std::process::Output {
            status: exit_status,
            stdout: vec![],
            stderr: vec![],
        }
    });
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    eprintln!(
        "✓ operator rejected malformed journal (exit code: {:?})",
        exit_status.code()
    );
    if !stderr_str.is_empty() {
        eprintln!("  stderr: {}", stderr_str.lines().next().unwrap_or(""));
    }
}
