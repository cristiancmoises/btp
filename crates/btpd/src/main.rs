//! btpd — the reference BTP server daemon.
//!
//! Binds a TCP listener and serves a directory of `.btp` documents.
//! Each connection is handled on its own thread; each thread runs a
//! `proto::Server` loop until the peer closes or an error occurs.
//!
//! ## Path mapping
//!
//! - `GET /`          → `<root>/index.btp`
//! - `GET /foo`       → `<root>/foo.btp`     (extension appended if missing)
//! - `GET /foo.btp`   → `<root>/foo.btp`
//! - `GET /a/b`       → `<root>/a/b.btp`
//!
//! Path traversal (`..`, absolute paths, NUL) is rejected with `BadRequest`.
//!
//! ## Content type
//!
//! Always `application/btp` since we serve the BTP document container,
//! never raw assets. Renderers inspect the inner block manifest.

use btp::doc::Document;
use btp::frame::Status;
use btp::pqtransport::PqListener;
use btp::proto::{HandlerFn, Server};
use btp::transport::{TcpListener, Transport};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod ratelimit;
use ratelimit::{LimitConfig, RateLimiter};

/// Submit (origin, pk) to an operator's `/v1/log/submit` endpoint.
/// Constructs the self-signature with context `b"BTP/v1"` (the same
/// canonical CBOR form `btpctl trust submit-origin` uses).
fn register_with_operator(operator_url: &str, key_path: &Path, origin: &str) -> Result<(), String> {
    use btp::crypto::{MlDsa87Signer, Signer};

    let raw = std::fs::read_to_string(key_path).map_err(|e| format!("read key: {e}"))?;
    let kj: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse key: {e}"))?;
    let sk_hex = kj
        .get("sk")
        .and_then(|v| v.as_str())
        .ok_or("key JSON missing 'sk'")?;
    let pk_hex = kj
        .get("pk")
        .and_then(|v| v.as_str())
        .ok_or("key JSON missing 'pk'")?;
    let sk = hex::decode(sk_hex).map_err(|e| format!("sk hex: {e}"))?;
    let pk_bytes = hex::decode(pk_hex).map_err(|e| format!("pk hex: {e}"))?;
    let signer = MlDsa87Signer::from_keypair_bytes(&sk, &pk_bytes)
        .map_err(|e| format!("decode keypair: {e}"))?;
    let pk = signer.public_key();
    let submission_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut buf = Vec::new();
    ciborium::ser::into_writer(&(origin, &pk, submission_time), &mut buf)
        .map_err(|e| format!("cbor: {e}"))?;
    let sig = signer.sign(&buf);

    let body = serde_json::json!({
        "origin": origin,
        "pk": pk_hex,
        "self_sig": hex::encode(&sig.bytes),
        "submission_time": submission_time,
    });

    let url = format!("{}/v1/log/submit", operator_url.trim_end_matches('/'));
    let resp = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| format!("client: {e}"))?
        .post(&url)
        .json(&body)
        .send()
        .map_err(|e| format!("POST {url}: {e}"))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(format!("operator returned {status}: {text}"));
    }
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("decode: {e}"))?;
    eprintln!(
        "btpd: ✓ registered origin={origin} fpr={} at log index {}",
        pk.fingerprint(),
        v.get("index").map(|x| x.to_string()).unwrap_or_default(),
    );
    Ok(())
}

#[derive(Parser, Debug)]
#[command(name = "btpd", version, about = "BTP reference server daemon")]
struct Cli {
    /// Address to bind on (host:port). Default: 127.0.0.1:4434.
    #[arg(long, default_value = "127.0.0.1:4434")]
    bind: String,

    /// Directory containing the `.btp` documents to serve.
    #[arg(long)]
    root: PathBuf,

    /// Verify each document on startup. Refuses to serve any file whose
    /// embedded BLAKE3 manifest does not validate. **On** by default.
    #[arg(long, default_value_t = true)]
    verify_on_load: bool,

    /// Use PQ-secure transport (ML-KEM-1024 + ChaCha20-Poly1305) instead
    /// of plain TCP. Required for production. Off by default for
    /// compatibility with the existing `btpctl fetch` over TCP.
    #[arg(long, default_value_t = false)]
    pq: bool,

    /// Per-IP token-bucket burst capacity. Default 10.
    #[arg(long, default_value_t = 10)]
    rl_burst: u32,
    /// Per-IP token refill rate (connections per second). Default 1.0.
    #[arg(long, default_value_t = 1.0)]
    rl_rps: f64,
    /// Disable rate limiting entirely.
    #[arg(long, default_value_t = false)]
    rl_off: bool,
    /// Emit periodic rate-limiter diagnostics to stderr. Off by
    /// default — the diagnostic exposes the number of distinct
    /// source-IP buckets currently tracked, which is operationally
    /// useful but reveals connection-pattern information to anyone
    /// reading the daemon's stderr stream. Closes audit INFO-6.
    #[arg(long, default_value_t = false)]
    rl_verbose: bool,

    /// Operator URL to self-register with on startup. If set together
    /// with `--register-key` and `--register-origin`, btpd submits an
    /// origin → public-key binding to the log before accepting any
    /// connections. Idempotent on the operator side: an already-
    /// registered (origin, pk) pair returns the existing log index.
    /// See SPEC-OPERATOR-WITNESS-API §3.7.
    #[arg(long)]
    register_with: Option<String>,
    /// Path to the ML-DSA-87 keypair JSON (as produced by
    /// `btpctl genkey --ml-dsa`) used to sign the registration.
    #[arg(long)]
    register_key: Option<PathBuf>,
    /// Origin name to register. Should match the BTP DNS RR name.
    #[arg(long)]
    register_origin: Option<String>,
}

fn safe_resolve(root: &Path, request_path: &str) -> Option<PathBuf> {
    // Reject obvious traversal vectors before we ever touch the filesystem.
    if request_path.contains('\0') {
        return None;
    }
    let trimmed = request_path.strip_prefix('/').unwrap_or(request_path);
    let rel = if trimmed.is_empty() {
        "index.btp".to_string()
    } else if trimmed.ends_with(".btp") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.btp")
    };

    // String-level traversal check: any component of the requested path must
    // be a plain name (no `..`, no absolute components, no `.`).
    let rel_path = Path::new(&rel);
    if rel_path.is_absolute() {
        return None;
    }
    for c in rel_path.components() {
        use std::path::Component;
        match c {
            Component::Normal(_) => {}
            _ => return None, // ParentDir / CurDir / RootDir / Prefix all rejected
        }
    }
    Some(root.join(rel_path))
}

/// SPEC-ATTACHMENTS-v0.7 §3.2: resolve a `/_a/<64-hex>` request to
/// `<root>/_a/<hex>`. The path MUST match the strict regex
/// `^/_a/[0-9a-f]{64}$` exactly; anything else returns None.
///
/// Returning None here triggers a `BadRequest` at the caller, NOT a
/// `NotFound`, because a malformed path is a client error not a missing
/// resource. This distinction matters for cache hit ratios and for
/// detecting probing.
fn resolve_attachment(root: &Path, request_path: &str) -> Option<PathBuf> {
    // Path must be exactly /_a/<64 hex chars>. No subdirectories, no
    // path-traversal possible.
    let hex = request_path.strip_prefix("/_a/")?;
    if hex.len() != 64 {
        return None;
    }
    if !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(root.join("_a").join(hex))
}

fn make_handler(root: PathBuf) -> HandlerFn {
    Box::new(
        move |path: &str| -> std::result::Result<(String, Vec<u8>), Status> {
            // SPEC-ATTACHMENTS-v0.7 §3.2: attachment route. Match the
            // strict /_a/<hex> form FIRST so a doc named `_a` (or similar
            // pathological name) can't shadow it.
            if path.starts_with("/_a/") {
                let resolved = resolve_attachment(&root, path).ok_or(Status::BadRequest)?;
                let bytes = std::fs::read(&resolved).map_err(|_| Status::NotFound)?;

                // SPEC §3.2 step 3: recompute BLAKE3 and compare to the
                // hex in the URL. Mismatch is a server data-integrity
                // failure (operator's disk corrupted or someone modified
                // the file behind their back), so we return ServerError,
                // NOT NotFound — the path resolved, the bytes loaded, but
                // they don't match what they claim to be.
                let want_hex = path
                    .strip_prefix("/_a/")
                    .expect("starts_with check above guarantees this");
                let got = btp::crypto::Digest::of(&bytes);
                if got.hex() != want_hex {
                    eprintln!(
                        "btpd: attachment integrity mismatch at {}: want={} got={}",
                        resolved.display(),
                        want_hex,
                        got.hex()
                    );
                    return Err(Status::ServerError);
                }

                // Spec mandates application/octet-stream regardless of
                // the manifest-declared MIME. The client knows the right
                // MIME from the parent document's AttachmentRef and uses
                // that for the OS handoff.
                return Ok(("application/octet-stream".to_string(), bytes));
            }

            // Standard .btp route.
            // BadRequest = malformed/traversal-violating path. NotFound = path is
            // well-formed but the file doesn't exist. Distinction matters for caches.
            let resolved = safe_resolve(&root, path).ok_or(Status::BadRequest)?;
            let bytes = std::fs::read(&resolved).map_err(|_| Status::NotFound)?;
            // A corrupted file on disk becomes a 5xx, never a silent serve of broken bytes.
            Document::decode(&bytes).map_err(|_| Status::ServerError)?;
            Ok(("application/btp".to_string(), bytes))
        },
    )
}

fn main() -> std::io::Result<()> {
    let cli = Cli::parse();
    let root = cli.root.canonicalize().expect("--root must exist");
    eprintln!("btpd: serving {} on {}", root.display(), cli.bind);

    if cli.verify_on_load {
        let mut checked = 0usize;
        for entry in walk_btp(&root) {
            let bytes = match std::fs::read(&entry) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("  ! {} — read error: {e}", entry.display());
                    continue;
                }
            };
            match Document::decode(&bytes) {
                Ok(_) => {
                    checked += 1;
                }
                Err(e) => {
                    eprintln!("  ! {} — invalid document: {e}", entry.display());
                    std::process::exit(2);
                }
            }
        }
        eprintln!("btpd: verified {checked} document(s) on startup");
    }

    let root = Arc::new(root);
    let limiter = if cli.rl_off {
        None
    } else {
        Some(Arc::new(RateLimiter::new(LimitConfig {
            burst: cli.rl_burst,
            refill_per_sec: cli.rl_rps,
            prune_idle_secs: 300,
        })))
    };

    // Maintenance thread: prune idle bucket entries every 60s so the
    // per-IP map stays bounded under scanning. Emits a periodic
    // diagnostic count of tracked IPs only when --rl-verbose is set
    // (the count would otherwise leak connection-pattern info via
    // stderr). Closes audit INFO-6.
    if let Some(rl) = limiter.as_ref() {
        let rl = Arc::clone(rl);
        let verbose = cli.rl_verbose;
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            let before = rl.tracked();
            rl.prune();
            let after = rl.tracked();
            if verbose && (before != after || before > 0) {
                eprintln!(
                    "btpd: rate-limit buckets: {after} tracked (pruned {})",
                    before - after
                );
            }
        });
    }

    // Self-registration: submit (origin, pk) to the operator's log
    // before accepting any connections. Failures are fatal — a btpd
    // started with --register-with that cannot reach the operator
    // refuses to serve, since clients walking the trust chain will
    // not find the origin in the log.
    if let (Some(op), Some(key_path), Some(origin)) = (
        cli.register_with.as_ref(),
        cli.register_key.as_ref(),
        cli.register_origin.as_ref(),
    ) {
        register_with_operator(op, key_path, origin)
            .map_err(|e| std::io::Error::other(format!("self-register: {e}")))?;
    } else if cli.register_with.is_some()
        || cli.register_key.is_some()
        || cli.register_origin.is_some()
    {
        return Err(std::io::Error::other(
            "--register-with, --register-key, --register-origin must all be set together",
        ));
    }

    if cli.pq {
        eprintln!("btpd: PQ transport enabled (ML-KEM-1024 + ChaCha20-Poly1305)");
        let listener = PqListener::bind(&cli.bind)
            .map_err(|e| std::io::Error::other(format!("PQ bind: {e}")))?;
        loop {
            match listener.accept() {
                Ok((transport, peer)) => {
                    if let Some(rl) = limiter.as_ref() {
                        if !rl.admit(peer.ip()) {
                            eprintln!("conn (pq) REFUSED rate-limit: {peer}");
                            // Drop transport — peer sees connection close.
                            drop(transport);
                            continue;
                        }
                    }
                    eprintln!("conn (pq): {peer}");
                    let r = Arc::clone(&root);
                    std::thread::spawn(move || serve_conn(transport, (*r).clone()));
                }
                Err(e) => eprintln!("pq accept failed: {e}"),
            }
        }
    } else {
        let listener = TcpListener::bind(&cli.bind)?;
        loop {
            match listener.accept() {
                Ok((transport, peer)) => {
                    if let Some(rl) = limiter.as_ref() {
                        if !rl.admit(peer.ip()) {
                            eprintln!("conn (tcp) REFUSED rate-limit: {peer}");
                            drop(transport);
                            continue;
                        }
                    }
                    eprintln!("conn (tcp): {peer}");
                    let r = Arc::clone(&root);
                    std::thread::spawn(move || serve_conn(transport, (*r).clone()));
                }
                Err(e) => eprintln!("accept failed: {e}"),
            }
        }
    }
}

fn serve_conn<T: Transport + 'static>(transport: T, root: PathBuf) {
    use btp::demux::Demux;
    use btp::keepalive::KeepaliveConfig;
    use btp::stream::StreamId;
    use std::sync::Arc;

    // Wrap the raw transport in a demultiplexer. This is what makes
    // concurrent send/recv on the same connection safe: the demux's
    // reader thread routes each inbound frame to its stream's queue,
    // and the keepalive driver pulls PING replies from a stream
    // distinct from the one the protocol Server reads from.
    let demux = Arc::new(Demux::start(transport));

    // Start the idle keepalive driver on a dedicated stream id.
    // SPEC §9.2: connection-active vs connection-idle is not
    // distinguishable from the wire.
    let _keepalive = {
        let demux_for_ping = Arc::clone(&demux);
        let pinger = btp::keepalive::demux_pinger_for(demux_for_ping, StreamId(0xFEED));
        // 500ms interval, fire when idle for ≥ 500ms — i.e. nominal
        // 2 Hz cadence when the connection is quiet.
        KeepaliveConfig::default()
            .with_interval_millis(500)
            .with_idle_after_millis(500)
            .start(pinger)
            .ok()
    };

    // Drive the protocol loop on the same demux. Demux implements
    // Transport with `recv` reading from StreamId(0) — the stream
    // Server uses for request/response — and `send` proxying to the
    // inner transport.
    let handler = make_handler(root);
    let server = Server::new(DemuxAsTransport(Arc::clone(&demux)), handler);
    loop {
        if server.serve_once().is_err() {
            return;
        }
    }
}

/// `Server::new` consumes its transport by value, but our `Demux` is
/// behind `Arc` so the keepalive driver can share it. This newtype
/// re-implements `Transport` over an `Arc<Demux<T>>` so `Server` can
/// own it directly.
struct DemuxAsTransport<T: Transport + 'static>(std::sync::Arc<btp::demux::Demux<T>>);

impl<T: Transport + 'static> btp::transport::Transport for DemuxAsTransport<T> {
    fn send(&self, stream: btp::stream::StreamId, bytes: &[u8]) -> btp::Result<()> {
        self.0.send(stream, bytes)
    }
    fn recv(&self) -> btp::Result<(btp::stream::StreamId, Vec<u8>)> {
        self.0.recv()
    }
}

fn walk_btp(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk_btp(&p));
        } else if p.extension().and_then(|s| s.to_str()) == Some("btp") {
            out.push(p);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn resolves_root_to_index() {
        let r = safe_resolve(Path::new("/srv/btp"), "/").unwrap();
        assert_eq!(r, Path::new("/srv/btp/index.btp"));
    }

    #[test]
    fn appends_extension_when_missing() {
        let r = safe_resolve(Path::new("/srv/btp"), "/about").unwrap();
        assert_eq!(r, Path::new("/srv/btp/about.btp"));
    }

    #[test]
    fn keeps_explicit_extension() {
        let r = safe_resolve(Path::new("/srv/btp"), "/page.btp").unwrap();
        assert_eq!(r, Path::new("/srv/btp/page.btp"));
    }

    #[test]
    fn rejects_parent_dir_traversal() {
        assert!(safe_resolve(Path::new("/srv/btp"), "/../etc/passwd").is_none());
        assert!(safe_resolve(Path::new("/srv/btp"), "/foo/../../etc").is_none());
    }

    #[test]
    fn rejects_null_byte() {
        assert!(safe_resolve(Path::new("/srv/btp"), "/foo\0bar").is_none());
    }

    #[test]
    fn rejects_current_dir_segments() {
        // `./` segments are rejected (only Normal components allowed).
        assert!(safe_resolve(Path::new("/srv/btp"), "/./secret").is_none());
    }
}
