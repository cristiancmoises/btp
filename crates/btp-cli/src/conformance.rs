//! Conformance suite runner for `btpctl conformance`.
//!
//! Reads JSON test vectors from `<suite>/vectors/<category>/*.json`,
//! exercises each against the reference implementation, and emits a
//! per-vector PASS/FAIL/SKIP outcome plus a final report. The report
//! format matches `<suite>/schema/report.json`.
//!
//! Implementers running a different implementation should adapt this
//! file: load the same JSON vectors, dispatch to their own code, and
//! produce a report against the same schema. The schema + report are
//! the only artefacts that need to match across implementations.

use btp::crypto::{Digest, PublicKey, Signature, Suite, UniversalVerifier, Verifier};
use btp::doc::{AttachmentRef, Document};
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Final summary of a suite run. `certified` is the load-bearing flag:
/// implementations achieve certification iff `must_fail == 0`
/// AND `unsupported == 0`.
pub struct Summary {
    pub total: usize,
    pub must_pass: usize,
    pub must_fail: usize,
    pub should_pass: usize,
    pub should_fail: usize,
    pub may_pass: usize,
    pub may_fail: usize,
    pub skipped: usize,
    pub unsupported: usize,
}

impl Summary {
    pub fn certified(&self) -> bool {
        self.must_fail == 0 && self.unsupported == 0
    }
}

/// Outcome of a single vector.
enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
    Unsupported(String),
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Outcome::Pass => "PASS",
            Outcome::Fail(_) => "FAIL",
            Outcome::Skip(_) => "SKIP",
            Outcome::Unsupported(_) => "UNSUPPORTED",
        }
    }

    fn diagnostic(&self) -> Option<&str> {
        match self {
            Outcome::Pass => None,
            Outcome::Fail(s) | Outcome::Skip(s) | Outcome::Unsupported(s) => Some(s.as_str()),
        }
    }
}

/// Entry point.
pub fn run(
    suite: &Path,
    impl_name: &str,
    impl_version: &str,
    report_path: Option<&Path>,
) -> Result<Summary, Box<dyn Error>> {
    let started_at = chrono_like_iso8601_now();

    if !suite.is_dir() {
        return Err(format!(
            "conformance suite directory not found: {}",
            suite.display()
        )
        .into());
    }

    let vectors_root = suite.join("vectors");
    if !vectors_root.is_dir() {
        return Err(format!(
            "no vectors directory under suite: {}",
            vectors_root.display()
        )
        .into());
    }

    println!("BTP conformance suite v{}", env!("CARGO_PKG_VERSION"));
    println!("  suite:          {}", suite.display());
    println!("  implementation: {} {}", impl_name, impl_version);
    println!();

    let mut all_vectors: Vec<(PathBuf, Value)> = Vec::new();
    for category_entry in fs::read_dir(&vectors_root)? {
        let cat_path = category_entry?.path();
        if !cat_path.is_dir() {
            continue;
        }
        for vec_entry in fs::read_dir(&cat_path)? {
            let vp = vec_entry?.path();
            if vp.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let body: Value = serde_json::from_str(&fs::read_to_string(&vp)?)?;
            all_vectors.push((vp, body));
        }
    }

    // Deterministic order for reproducibility of the report.
    all_vectors.sort_by(|a, b| a.0.cmp(&b.0));

    let mut sum = Summary {
        total: 0,
        must_pass: 0,
        must_fail: 0,
        should_pass: 0,
        should_fail: 0,
        may_pass: 0,
        may_fail: 0,
        skipped: 0,
        unsupported: 0,
    };
    let mut results: Vec<Value> = Vec::with_capacity(all_vectors.len());

    for (vp, body) in &all_vectors {
        sum.total += 1;
        let id = body["id"].as_str().unwrap_or("<unknown>");
        let level = body["level"].as_str().unwrap_or("MUST");
        let deprecated = body
            .get("deprecated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let start = Instant::now();
        let outcome = if deprecated {
            Outcome::Skip("deprecated".to_string())
        } else {
            run_vector(suite, body)
        };
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

        match (&outcome, level) {
            (Outcome::Pass, "MUST") => sum.must_pass += 1,
            (Outcome::Pass, "SHOULD") => sum.should_pass += 1,
            (Outcome::Pass, "MAY") => sum.may_pass += 1,
            (Outcome::Fail(_), "MUST") => sum.must_fail += 1,
            (Outcome::Fail(_), "SHOULD") => sum.should_fail += 1,
            (Outcome::Fail(_), "MAY") => sum.may_fail += 1,
            (Outcome::Skip(_), _) => sum.skipped += 1,
            (Outcome::Unsupported(_), _) => sum.unsupported += 1,
            _ => {}
        }

        // Per-vector line on stdout.
        let label = outcome.label();
        let marker = match label {
            "PASS" => "✓",
            "FAIL" => "✗",
            "SKIP" => "↷",
            _ => "?",
        };
        let diag = outcome.diagnostic().unwrap_or("");
        let diag_suffix = if diag.is_empty() {
            String::new()
        } else {
            format!("  ({diag})")
        };
        println!(
            "  {marker} {label:11} {level:6} {id}{diag_suffix}",
        );

        // Append to JSON results for the report.
        let mut entry = json!({
            "vector_id": id,
            "level": level,
            "outcome": label,
            "elapsed_ms": elapsed_ms,
        });
        if let Some(d) = outcome.diagnostic() {
            entry["diagnostic"] = Value::String(d.to_string());
        }
        results.push(entry);

        // Don't bail on first failure — emit the full report so the
        // implementer sees every problem at once.
        let _ = vp;
    }

    // Summary on stdout.
    println!();
    println!("─────────────── summary ───────────────");
    println!("  total:        {}", sum.total);
    println!("  MUST pass:    {}", sum.must_pass);
    println!("  MUST fail:    {}", sum.must_fail);
    println!("  SHOULD pass:  {}", sum.should_pass);
    println!("  SHOULD fail:  {}", sum.should_fail);
    println!("  MAY pass:     {}", sum.may_pass);
    println!("  MAY fail:     {}", sum.may_fail);
    println!("  skipped:      {}", sum.skipped);
    println!("  unsupported:  {}", sum.unsupported);
    println!();
    println!(
        "  certified:    {}",
        if sum.certified() { "YES" } else { "NO" }
    );

    // Write the report if requested.
    if let Some(rp) = report_path {
        let finished_at = chrono_like_iso8601_now();
        let report = json!({
            "suite_version": format!("v{}", env!("CARGO_PKG_VERSION")),
            "implementation": {
                "name": impl_name,
                "version": impl_version,
                "language": "Rust",
                "url": "https://git.securityops.com.br/cristiancmoises/btp",
            },
            "runner": {
                "name": "btpctl",
                "version": env!("CARGO_PKG_VERSION"),
                "host": host_info(),
            },
            "started_at":  started_at,
            "finished_at": finished_at,
            "summary": {
                "total":         sum.total,
                "must_pass":     sum.must_pass,
                "must_fail":     sum.must_fail,
                "should_pass":   sum.should_pass,
                "should_fail":   sum.should_fail,
                "may_pass":      sum.may_pass,
                "may_fail":      sum.may_fail,
                "skipped":       sum.skipped,
                "unsupported":   sum.unsupported,
                "certified":     sum.certified(),
            },
            "results": results,
        });
        let pretty = serde_json::to_string_pretty(&report)?;
        fs::write(rp, pretty + "\n")?;
        println!();
        println!("  report:       {}", rp.display());
    }

    Ok(sum)
}

/// Dispatch a single vector to the right per-category handler.
fn run_vector(suite: &Path, body: &Value) -> Outcome {
    let category = body["category"].as_str().unwrap_or("?");
    let op = body["input"]["operation"].as_str().unwrap_or("?");
    match (category, op) {
        // ── signer ────────────────────────────────────────────────
        ("signer", "fingerprint") => run_signer_fingerprint(body),
        ("signer", "check_pubkey_length") => run_signer_pubkey_length(body),
        ("signer", "verify_known_signature") => run_signer_verify(body),
        // ── document ──────────────────────────────────────────────
        ("document", "decode") => run_document_decode(suite, body),
        ("document", "verify") => run_document_verify(suite, body),
        // ── wire ──────────────────────────────────────────────────
        ("wire", "decode_expect_error") => run_wire_expect_error(suite, body),
        // ── attachment ────────────────────────────────────────────
        ("attachment", "construct_attachment_ref") => run_attachment_construct(body),
        ("attachment", "list_allowed_mimes") => run_attachment_allowlist(body),
        // ── unknown ──────────────────────────────────────────────
        (cat, op) => Outcome::Unsupported(format!(
            "no handler for category='{cat}' operation='{op}'"
        )),
    }
}

// ─── per-category vector handlers ──────────────────────────────────

fn run_signer_fingerprint(body: &Value) -> Outcome {
    let pk_hex = match body["input"]["public_key_hex"].as_str() {
        Some(s) => s,
        None => return Outcome::Fail("missing input.public_key_hex".into()),
    };
    let pk_bytes = match hex_decode(pk_hex) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("malformed hex: {e}")),
    };
    let pk = PublicKey {
        suite: Suite::MlDsa87,
        bytes: pk_bytes,
    };
    let got = pk.fingerprint().hex();
    let expected = match body["expected"]["fingerprint_hex"].as_str() {
        Some(s) => s,
        None => return Outcome::Fail("missing expected.fingerprint_hex".into()),
    };
    if got == expected {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("got {got}, expected {expected}"))
    }
}

fn run_signer_pubkey_length(body: &Value) -> Outcome {
    let pk_hex = match body["input"]["public_key_hex"].as_str() {
        Some(s) => s,
        None => return Outcome::Fail("missing input.public_key_hex".into()),
    };
    let expected = body["expected"]["encoded_length"].as_u64().unwrap_or(0) as usize;
    let actual = pk_hex.len() / 2;
    if actual == expected {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("pubkey hex is {actual} bytes, expected {expected}"))
    }
}

fn run_signer_verify(body: &Value) -> Outcome {
    let pk_hex = body["input"]["public_key_hex"].as_str().unwrap_or("");
    let msg_hex = body["input"]["message_hex"].as_str().unwrap_or("");
    let sig_hex = body["input"]["signature_hex"].as_str().unwrap_or("");
    let expected = body["expected"]["verification"].as_str().unwrap_or("");

    let pk_bytes = match hex_decode(pk_hex) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("pk hex: {e}")),
    };
    let msg = match hex_decode(msg_hex) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("msg hex: {e}")),
    };
    let sig_bytes = match hex_decode(sig_hex) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("sig hex: {e}")),
    };

    let pk = PublicKey {
        suite: Suite::MlDsa87,
        bytes: pk_bytes,
    };
    let sig = Signature {
        suite: Suite::MlDsa87,
        bytes: sig_bytes,
    };
    let outcome = UniversalVerifier.verify(&pk, &msg, &sig);
    let got = if outcome.is_ok() { "VALID" } else { "INVALID" };
    if got == expected {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("verification got {got}, expected {expected}"))
    }
}

fn run_document_decode(suite: &Path, body: &Value) -> Outcome {
    let wire_file = body["input"]["wire_file"].as_str().unwrap_or("");
    let wire_path = suite.join(wire_file);
    let wire = match fs::read(&wire_path) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("read wire_file: {e}")),
    };
    let doc = match Document::decode(&wire) {
        Ok(d) => d,
        Err(e) => return Outcome::Fail(format!("decode failed: {e:?}")),
    };
    let exp = &body["expected"];
    if let Some(t) = exp.get("title").and_then(|v| v.as_str()) {
        if doc.manifest.title != t {
            return Outcome::Fail(format!("title got {:?}, expected {:?}", doc.manifest.title, t));
        }
    }
    if let Some(l) = exp.get("lang").and_then(|v| v.as_str()) {
        if doc.manifest.lang != l {
            return Outcome::Fail(format!("lang got {:?}, expected {:?}", doc.manifest.lang, l));
        }
    }
    if let Some(f) = exp.get("fingerprint_hex").and_then(|v| v.as_str()) {
        let got = doc.manifest.author.fingerprint().hex();
        if got != f {
            return Outcome::Fail(format!("fingerprint got {got}, expected {f}"));
        }
    }
    if let Some(n) = exp.get("blocks_count").and_then(|v| v.as_u64()) {
        if doc.manifest.blocks.len() as u64 != n {
            return Outcome::Fail(format!(
                "blocks_count got {}, expected {n}",
                doc.manifest.blocks.len()
            ));
        }
    }
    Outcome::Pass
}

fn run_document_verify(suite: &Path, body: &Value) -> Outcome {
    let wire_file = body["input"]["wire_file"].as_str().unwrap_or("");
    let wire = match fs::read(suite.join(wire_file)) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("read wire_file: {e}")),
    };
    let doc = match Document::decode(&wire) {
        Ok(d) => d,
        Err(e) => return Outcome::Fail(format!("decode failed: {e:?}")),
    };
    let outcome = doc.verify();
    let got = if outcome.is_ok() { "VALID" } else { "INVALID" };
    let expected = body["expected"]["verification"].as_str().unwrap_or("");
    if got == expected {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("verify got {got}, expected {expected}"))
    }
}

fn run_wire_expect_error(suite: &Path, body: &Value) -> Outcome {
    let wire_file = body["input"]["wire_file"].as_str().unwrap_or("");
    let wire = match fs::read(suite.join(wire_file)) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("read wire_file: {e}")),
    };
    match Document::decode(&wire) {
        Ok(_) => Outcome::Fail("decode unexpectedly succeeded".into()),
        Err(_) => Outcome::Pass,
    }
}

fn run_attachment_construct(body: &Value) -> Outcome {
    let name = body["input"]["name"].as_str().unwrap_or("").to_string();
    let mime = body["input"]["mime"].as_str().unwrap_or("").to_string();
    let blake3_hex = body["input"]["blake3_hex"].as_str().unwrap_or("");
    let size = body["input"]["size"].as_u64().unwrap_or(0);
    let expected = body["expected"]["construction"].as_str().unwrap_or("");

    let hash_bytes = match hex_decode(blake3_hex) {
        Ok(b) => b,
        Err(e) => return Outcome::Fail(format!("blake3 hex: {e}")),
    };
    if hash_bytes.len() != 32 {
        // Mirror the validation rejection.
        return if expected == "REJECTED" {
            Outcome::Pass
        } else {
            Outcome::Fail(format!("hash is {} bytes, refused", hash_bytes.len()))
        };
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hash_bytes);

    let aref_result = AttachmentRef::new(name, mime, Digest(digest), size);

    match (aref_result, expected) {
        (Ok(_), "VALID") => Outcome::Pass,
        (Err(_), "REJECTED") => Outcome::Pass,
        (Ok(_), "REJECTED") => {
            Outcome::Fail("constructor accepted input that should have been rejected".into())
        }
        (Err(e), "VALID") => Outcome::Fail(format!("rejected valid input: {e:?}")),
        (_, other) => Outcome::Fail(format!("unknown expected.construction value: {other}")),
    }
}

fn run_attachment_allowlist(body: &Value) -> Outcome {
    use btp::doc::ALLOWED_ATTACHMENT_MIMES;
    let must_include = match body["expected"]["must_include"].as_array() {
        Some(a) => a,
        None => return Outcome::Fail("missing expected.must_include".into()),
    };
    let mut missing = Vec::new();
    for entry in must_include {
        let mime = match entry.as_str() {
            Some(s) => s,
            None => return Outcome::Fail("must_include contains non-string entry".into()),
        };
        if !ALLOWED_ATTACHMENT_MIMES.iter().any(|m| *m == mime) {
            missing.push(mime.to_string());
        }
    }
    if missing.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("missing from allowlist: {}", missing.join(", ")))
    }
}

// ─── helpers ───────────────────────────────────────────────────────

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())?;
        out.push(byte);
    }
    Ok(out)
}

/// Pseudo-ISO8601 timestamp. We don't take a chrono dependency just
/// for one timestamp; SystemTime + manual formatting is enough.
fn chrono_like_iso8601_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Convert seconds-since-epoch to a YYYY-MM-DDThh:mm:ssZ string.
    // We intentionally avoid timezone handling — UTC always.
    let (year, month, day, hour, min, sec) = secs_to_ymdhms(secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, min, sec
    )
}

/// Crude UTC date conversion. Good enough for a timestamp in a report —
/// we don't need leap-second accuracy.
fn secs_to_ymdhms(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    const SECS_PER_DAY: u64 = 86_400;
    let days = secs / SECS_PER_DAY;
    let time_of_day = secs % SECS_PER_DAY;
    let hour = (time_of_day / 3600) as u32;
    let min = ((time_of_day % 3600) / 60) as u32;
    let sec = (time_of_day % 60) as u32;

    // Days since 1970-01-01 → (year, month, day). Standard algorithm.
    let mut y = 1970i32;
    let mut d = days as i64;
    loop {
        let dy = if is_leap(y) { 366 } else { 365 };
        if d < dy {
            break;
        }
        d -= dy;
        y += 1;
    }
    let months = if is_leap(y) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut m = 0u32;
    let mut d = d as i64;
    while m < 12 && d >= months[m as usize] as i64 {
        d -= months[m as usize] as i64;
        m += 1;
    }
    (y, m + 1, d as u32 + 1, hour, min, sec)
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn host_info() -> String {
    format!(
        "{} {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
}
