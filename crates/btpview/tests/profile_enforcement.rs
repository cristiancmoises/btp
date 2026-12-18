//! Sprint 66: btpview enforces SPEC-HTML-PROFILE v1 at render time.
//!
//! Even though Document::sign_new validates HTML at construction
//! time, a document received over the wire could be forged or
//! tampered with by an attacker who controls the operator or the
//! transport. The renderer MUST defensively re-validate.
//!
//! Test strategy: build a signed BTP document containing a conforming
//! HTML block; render it via btpview and assert the text comes
//! through. Then build a SEPARATE document where we bypass
//! sign_new's validator and inject a non-conforming HTML body
//! directly; render that and assert the renderer prints the
//! "untrusted HTML block rejected" placeholder rather than the
//! attacker's content.

use std::path::PathBuf;
use std::process::Command;

use btp::crypto::{MlDsa87Signer, Signer};
use btp::doc::{BlockHeader, BlockType, Document, Manifest};

fn workspace_target_debug() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p.push("target");
    p.push("debug");
    p
}

fn tempdir_like(label: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let n = N.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("btpview-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn renders_conforming_html_block() {
    let bin = workspace_target_debug().join("btpview");
    if !bin.exists() {
        eprintln!("SKIP: btpview not built");
        return;
    }

    let tmp = tempdir_like("conforming");
    let doc_path = tmp.join("doc.btp");
    let signer = MlDsa87Signer::generate();
    let doc = Document::build(
        "test",
        "en",
        &signer,
        vec![(BlockType::TextHtmlSandboxed, b"<p>hello world</p>".to_vec())],
    )
    .expect("sign conforming doc");
    std::fs::write(&doc_path, doc.encode().unwrap()).unwrap();

    let out = Command::new(&bin)
        .arg(&doc_path)
        .arg("--no-color")
        .output()
        .expect("spawn btpview");
    assert!(out.status.success(), "btpview exit: {:?}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("hello world"),
        "conforming HTML must render text. stdout was:\n{stdout}"
    );
    assert!(
        !stdout.contains("rejected"),
        "conforming HTML must not trip the rejection path. stdout was:\n{stdout}"
    );
}

#[test]
fn rejects_non_conforming_html_block_at_render() {
    let bin = workspace_target_debug().join("btpview");
    if !bin.exists() {
        eprintln!("SKIP: btpview not built");
        return;
    }

    let tmp = tempdir_like("rejected");
    let doc_path = tmp.join("doc.btp");

    // Bypass sign_new's validator by constructing the Document
    // manually with a non-conforming HTML body. This simulates an
    // attacker-controlled operator that has injected forbidden HTML
    // into a document body.
    let signer = MlDsa87Signer::generate();
    let body = b"<script>alert(1)</script>SECRET".to_vec();
    let digest = btp::crypto::Digest::of(&body);
    let manifest = Manifest {
        title: "attack".into(),
        lang: "en".into(),
        author: signer.public_key(),
        blocks: vec![BlockHeader {
            kind: BlockType::TextHtmlSandboxed,
            digest,
            size: body.len() as u64,
            policy: Some(1),
        }],
        created_unix: Some(0),
    };
    let canon = Document::canonical_hash(&manifest, std::slice::from_ref(&body)).unwrap();
    let signature = signer.sign(&canon.0);
    let doc = Document {
        manifest,
        bodies: vec![body],
        signature,
    };
    std::fs::write(&doc_path, doc.encode().unwrap()).unwrap();

    let out = Command::new(&bin)
        .arg(&doc_path)
        .arg("--no-color")
        .output()
        .expect("spawn btpview");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // The "SECRET" payload MUST NOT appear in the rendered output.
    assert!(!stdout.contains("SECRET"),
        "renderer leaked attacker payload from non-conforming HTML!\nstdout: {stdout}\nstderr: {stderr}");
    // The rejection placeholder MUST appear.
    assert!(
        stdout.contains("rejected") || stdout.contains("untrusted"),
        "expected rejection placeholder; stdout: {stdout}"
    );
    eprintln!("✓ non-conforming HTML rejected at render");
}
