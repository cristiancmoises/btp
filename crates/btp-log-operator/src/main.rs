//! `btp-log-operator` — reference implementation of the operator HTTP API.
//!
//! See `SPEC-OPERATOR-WITNESS-API.md` §3. In-memory state, single
//! daemon, real ML-DSA-87 signing over the KT log's STH. Suitable for
//! local development and end-to-end testing of the trust loop, not
//! for production. A production operator would persist state to a
//! WAL+database, gate `/v1/log/submit` behind a real auth mechanism,
//! and run multiple replicas behind a load balancer.
//!
//! Usage:
//!
//! ```text
//! btp-log-operator --bind 127.0.0.1:8443 --operator-name "Dev Log Co"
//! ```
//!
//! The operator generates a fresh ML-DSA-87 keypair at startup unless
//! `--key` is provided (path to a JSON-encoded MlDsa87Signer). For a
//! reproducible dev loop, set `--key`.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use btp::crypto::{MlDsa87Signer, PublicKey, Signature, Signer, UniversalVerifier, Verifier};
use btp::ktlog::{Log, LogEntry, Sth};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Parser, Debug)]
#[command(name = "btp-log-operator", about)]
struct Cli {
    /// Bind address.
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind: SocketAddr,
    /// Human-readable operator name.
    #[arg(long, default_value = "Dev Operator")]
    operator_name: String,
    /// Operator key path (JSON-serialized MlDsa87Signer). If unset,
    /// a fresh key is generated at startup.
    #[arg(long)]
    key: Option<std::path::PathBuf>,
    /// Append-only journal of submitted entries. If the file exists,
    /// it is replayed on startup; every subsequent /v1/log/submit
    /// appends one JSON line. Without this flag, the daemon runs in
    /// in-memory mode (fine for tests, fatal for production).
    #[arg(long)]
    journal: Option<std::path::PathBuf>,
}

#[derive(Clone)]
struct AppState {
    inner: Arc<RwLock<Inner>>,
}

struct Inner {
    log: Log,
    operator_name: String,
    signer: MlDsa87Signer,
    /// Append-only journal file handle (if --journal was set).
    /// Held open for the daemon's lifetime to avoid per-write open/close
    /// syscalls. Each successful append writes one JSON line and flushes;
    /// fsync is left to the OS (the journal is recoverable from any
    /// truncation point because each entry is a self-contained line).
    journal: Option<std::sync::Mutex<std::fs::File>>,
    /// origin name → list of leaf indices where that origin was recorded
    by_origin: HashMap<String, Vec<u64>>,
    /// the current signed STH (refreshed on every append)
    current_sth: Sth,
}

#[derive(Serialize)]
struct WireSth {
    tree_size: u64,
    root_hash: String,
    timestamp: u64,
    operator_signature: WireSig,
}

#[derive(Serialize)]
struct WireSig {
    suite: u8,
    bytes: String,
}

#[derive(Serialize)]
struct WireIdentity {
    operator_name: String,
    pk: WirePk,
    not_before: u64,
    not_after: u64,
    log_url: String,
}

#[derive(Serialize)]
struct WirePk {
    suite: u8,
    bytes: String,
}

#[derive(Serialize)]
struct WireEntry {
    entry: WireLogEntry,
}

#[derive(Serialize)]
struct WireLogEntry {
    origin: String,
    pk: String,
    timestamp: u64,
}

#[derive(Serialize)]
struct WireInclusion {
    leaf_index: u64,
    tree_size: u64,
    audit_path: Vec<String>,
}

#[derive(Deserialize)]
struct InclusionQuery {
    index: u64,
    tree_size: u64,
}

#[derive(Deserialize)]
struct FindQuery {
    origin: String,
}

#[derive(Serialize)]
struct WireFind {
    origin: String,
    indices: Vec<u64>,
}

#[derive(Deserialize)]
struct EntryQuery {
    index: u64,
}

#[derive(Deserialize)]
struct SubmitBody {
    origin: String,
    /// ML-DSA-87 public key in hex.
    pk: String,
    /// Self-signature in hex.
    self_sig: String,
    submission_time: u64,
}

fn sign_sth(signer: &MlDsa87Signer, sth: &Sth) -> Signature {
    signer.sign(&sth.signing_bytes())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rebuild_sth(log: &Log) -> Sth {
    log.sth_unsigned(now_unix())
}

async fn get_sth(State(s): State<AppState>) -> impl IntoResponse {
    let inner = s.inner.read().await;
    let sig = sign_sth(&inner.signer, &inner.current_sth);
    Json(WireSth {
        tree_size: inner.current_sth.tree_size,
        root_hash: hex::encode(inner.current_sth.root_hash.0),
        timestamp: inner.current_sth.timestamp,
        operator_signature: WireSig {
            suite: sig.suite as u8,
            bytes: hex::encode(sig.bytes),
        },
    })
}

async fn get_identity(State(s): State<AppState>) -> impl IntoResponse {
    let inner = s.inner.read().await;
    let pk = inner.signer.public_key();
    Json(WireIdentity {
        operator_name: inner.operator_name.clone(),
        pk: WirePk {
            suite: pk.suite as u8,
            bytes: hex::encode(&pk.bytes),
        },
        not_before: 0,
        not_after: u64::MAX,
        log_url: format!("http://{}", "self"),
    })
}

async fn get_entry(
    State(s): State<AppState>,
    Query(q): Query<EntryQuery>,
) -> Result<Json<WireEntry>, (StatusCode, String)> {
    let inner = s.inner.read().await;
    let e = inner
        .log
        .entry(q.index)
        .ok_or((StatusCode::NOT_FOUND, "entry not found".into()))?;
    Ok(Json(WireEntry {
        entry: WireLogEntry {
            origin: e.origin.clone(),
            pk: hex::encode(&e.pk),
            timestamp: e.timestamp,
        },
    }))
}

async fn get_inclusion(
    State(s): State<AppState>,
    Query(q): Query<InclusionQuery>,
) -> Result<Json<WireInclusion>, (StatusCode, String)> {
    let inner = s.inner.read().await;
    let proof = inner
        .log
        .prove_inclusion(q.index)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("{e}")))?;
    // The proof we got is for the current tree size; the caller may
    // pass a smaller tree_size, but for the dev daemon we only support
    // proofs at the current head.
    if q.tree_size != proof.tree_size {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "dev operator only serves inclusion at current tree_size={}",
                proof.tree_size
            ),
        ));
    }
    Ok(Json(WireInclusion {
        leaf_index: proof.leaf_index,
        tree_size: proof.tree_size,
        audit_path: proof.audit_path.iter().map(|d| hex::encode(d.0)).collect(),
    }))
}

async fn get_find(State(s): State<AppState>, Query(q): Query<FindQuery>) -> impl IntoResponse {
    let inner = s.inner.read().await;
    let indices = inner.by_origin.get(&q.origin).cloned().unwrap_or_default();
    if indices.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(WireFind {
                origin: q.origin,
                indices: vec![],
            }),
        )
            .into_response();
    }
    Json(WireFind {
        origin: q.origin,
        indices,
    })
    .into_response()
}

async fn post_submit(
    State(s): State<AppState>,
    Json(body): Json<SubmitBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let pk_bytes =
        hex::decode(&body.pk).map_err(|e| (StatusCode::BAD_REQUEST, format!("pk: {e}")))?;
    let sig_bytes = hex::decode(&body.self_sig)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("self_sig: {e}")))?;
    let pk = PublicKey {
        suite: btp::crypto::Suite::MlDsa87,
        bytes: pk_bytes,
    };
    let sig = Signature {
        suite: btp::crypto::Suite::MlDsa87,
        bytes: sig_bytes,
    };

    // Verify self-signature over canonical (origin, pk, submission_time).
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&(&body.origin, &pk, body.submission_time), &mut buf)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("cbor: {e}")))?;
    UniversalVerifier
        .verify(&pk, &buf, &sig)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("self-sig invalid: {e}")))?;

    let mut inner = s.inner.write().await;
    let entry = LogEntry {
        origin: body.origin.clone(),
        pk: pk.bytes.clone(),
        timestamp: body.submission_time,
    };

    // Journal-first ordering (closes audit INFO-7 from Sprint 49):
    // the journal write MUST commit before any in-memory mutation.
    // Otherwise a journal failure leaves the in-memory log one entry
    // ahead of disk, and the next successful submit produces an STH
    // whose tree_size skips the failed index. The recovery would be
    // silently lossy.
    //
    // We compute the prospective index from the current log size
    // BEFORE appending. `Log::append` is deterministic and returns
    // `len` of the log prior to append, so prospective_idx == what
    // append() will return. The journal Mutex serializes concurrent
    // submits, so two callers cannot race on this index.
    let prospective_idx = inner.log.len();
    if let Some(jh) = &inner.journal {
        let line = serde_json::to_string(&JournalLine {
            index: prospective_idx,
            origin: entry.origin.clone(),
            pk_hex: hex::encode(&entry.pk),
            timestamp: entry.timestamp,
        })
        .expect("JournalLine serializes");
        use std::io::Write;
        let mut f = jh.lock().expect("journal mutex poisoned");
        if let Err(e) = writeln!(f, "{line}") {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("journal write failed: {e}"),
            ));
        }
        if let Err(e) = f.flush() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("journal flush failed: {e}"),
            ));
        }
    }

    // Journal succeeded (or no journal configured). Now commit the
    // in-memory mutation. `Log::append` will return `prospective_idx`.
    let idx = inner.log.append(entry.clone());
    debug_assert_eq!(
        idx, prospective_idx,
        "journal/log index mismatch — concurrent append outside the write lock?"
    );
    inner
        .by_origin
        .entry(body.origin.clone())
        .or_default()
        .push(idx);
    inner.current_sth = rebuild_sth(&inner.log);

    let sig = sign_sth(&inner.signer, &inner.current_sth);
    Ok(Json(serde_json::json!({
        "index": idx,
        "sth": {
            "tree_size": inner.current_sth.tree_size,
            "root_hash": hex::encode(inner.current_sth.root_hash.0),
            "timestamp": inner.current_sth.timestamp,
            "operator_signature": { "suite": sig.suite as u8, "bytes": hex::encode(sig.bytes) },
        }
    })))
}

/// On-disk JSON shape for the operator key. `sk`/`pk` are hex-encoded.
#[derive(Serialize, Deserialize)]
struct OperatorKeyJson {
    sk: String,
    pk: String,
}

/// One line in the append-only journal. Replayed on startup. The
/// schema is intentionally minimal — only what's needed to reconstruct
/// the in-memory `LogEntry` and `by_origin` index. The STH is NOT
/// journaled: it's a pure function of the log entries plus operator
/// signing, and rebuilding it on replay catches journal corruption
/// (a tampered entry produces a different `root_hash` than any
/// previously-cosigned STH, which witnesses will detect as
/// equivocation when comparing against their cosigned record).
#[derive(Serialize, Deserialize)]
struct JournalLine {
    index: u64,
    origin: String,
    pk_hex: String,
    timestamp: u64,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let signer = if let Some(p) = &cli.key {
        let raw = std::fs::read_to_string(p)?;
        let kj: OperatorKeyJson = serde_json::from_str(&raw)?;
        let sk = hex::decode(&kj.sk)?;
        let pk = hex::decode(&kj.pk)?;
        MlDsa87Signer::from_keypair_bytes(&sk, &pk)?
    } else {
        MlDsa87Signer::generate()
    };

    let mut log = Log::new();
    let mut by_origin: HashMap<String, Vec<u64>> = HashMap::new();
    let journal = if let Some(p) = &cli.journal {
        // Replay phase: if the file exists, parse each line into a
        // LogEntry and append. We reject any line that fails to parse —
        // a partial trailing line from a crashed write would be the
        // safest case to drop, but doing so silently invites
        // journal-corruption bugs hiding behind "lossy recovery".
        // Operators who need to recover from a torn write must
        // truncate the journal by hand.
        if p.exists() {
            let content = std::fs::read_to_string(p)?;
            let mut replayed = 0u64;
            for (lineno, line) in content.lines().enumerate() {
                if line.is_empty() {
                    continue;
                }
                let jl: JournalLine = serde_json::from_str(line)
                    .map_err(|e| format!("journal line {}: {e}", lineno + 1))?;
                let entry = LogEntry {
                    origin: jl.origin.clone(),
                    pk: hex::decode(&jl.pk_hex)
                        .map_err(|e| format!("journal line {}: pk hex: {e}", lineno + 1))?,
                    timestamp: jl.timestamp,
                };
                let idx = log.append(entry);
                if idx != jl.index {
                    return Err(format!(
                        "journal line {}: replay index mismatch (got {idx}, expected {})",
                        lineno + 1,
                        jl.index
                    )
                    .into());
                }
                by_origin.entry(jl.origin).or_default().push(idx);
                replayed += 1;
            }
            eprintln!(
                "btp-log-operator: replayed {replayed} entries from {}",
                p.display()
            );
        }
        // Open for append. O_APPEND on POSIX makes concurrent writes
        // atomic at the page-boundary level; we hold a Mutex around the
        // handle anyway to serialize the writeln!+flush pair.
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)?;
        Some(std::sync::Mutex::new(f))
    } else {
        None
    };
    let current_sth = rebuild_sth(&log);
    let state = AppState {
        inner: Arc::new(RwLock::new(Inner {
            log,
            operator_name: cli.operator_name,
            signer,
            journal,
            by_origin,
            current_sth,
        })),
    };

    let app = Router::new()
        .route("/v1/log/sth", get(get_sth))
        .route("/v1/log/identity", get(get_identity))
        .route("/v1/log/entry", get(get_entry))
        .route("/v1/log/inclusion", get(get_inclusion))
        .route("/v1/log/find", get(get_find))
        .route("/v1/log/submit", post(post_submit))
        .with_state(state);

    eprintln!("btp-log-operator: listening on http://{}", cli.bind);
    let listener = tokio::net::TcpListener::bind(cli.bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
