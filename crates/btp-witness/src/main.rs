//! `btp-witness` — reference implementation of the witness HTTP API
//! (SPEC-OPERATOR-WITNESS-API.md §4 + §5).
//!
//! Polls watched logs on a cadence, verifies operator signatures and
//! consistency proofs, cosigns each new STH after consistency check,
//! and serves cosignatures on `/v1/witness/cosign`. If equivocation
//! is detected (two STHs at the same tree_size with different roots),
//! the log is marked misbehaving and further cosignatures are refused
//! with 409 + a Problem Details body.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use btp::crypto::{
    Digest, MlDsa87Signer, PublicKey, Signature, Signer, Suite, UniversalVerifier, Verifier,
};
use btp::ktlog::{verify_consistency, ConsistencyProof, Sth};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

#[derive(Parser, Debug)]
#[command(name = "btp-witness", about)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:9443")]
    bind: SocketAddr,
    #[arg(long, default_value = "Dev Witness")]
    witness_name: String,
    #[arg(long, default_value = "XX")]
    jurisdiction: String,
    /// Log URLs to watch. Repeatable.
    #[arg(long = "watch", value_name = "URL")]
    watch: Vec<String>,
    /// Poll interval in seconds (min 5).
    #[arg(long, default_value_t = 10)]
    poll_secs: u64,
    /// Optional JSON {sk, pk} keypair file (hex). If unset, fresh keys.
    #[arg(long)]
    key: Option<std::path::PathBuf>,
    /// Persistent state file (JSON). Stores cosigned-STH history and
    /// misbehavior records across restarts. Without this, a witness
    /// restart silently forgets every prior cosignature — meaning a
    /// malicious operator's equivocation against a pre-restart STH
    /// could not be detected.
    #[arg(long)]
    state: Option<std::path::PathBuf>,
    /// Allow cosigning when the operator's /v1/log/consistency
    /// endpoint is unreachable. By default the witness fails closed:
    /// if it has a prior cosigned STH and cannot verify consistency
    /// against the new one, it refuses to cosign. Set this flag only
    /// for dev operators that don't yet implement the endpoint.
    /// Closes audit finding INFO-5 (silent consistency-skip).
    #[arg(long)]
    allow_no_consistency: bool,
}

// ---------- shared state ----------

#[derive(Clone)]
struct AppState {
    inner: Arc<RwLock<Inner>>,
}

struct Inner {
    name: String,
    jurisdiction: String,
    signer: MlDsa87Signer,
    watches: Vec<String>,
    logs: HashMap<String, LogState>,
    /// Path to the on-disk state snapshot. None = in-memory only.
    state_path: Option<std::path::PathBuf>,
    /// If true, cosign even when /v1/log/consistency is unreachable.
    /// Default false (fail closed). Closes audit INFO-5.
    allow_no_consistency: bool,
}

/// On-disk wire shape for the witness's persistent state. JSON because
/// the data is small (a few KB per watched log per day) and human
/// inspection during incident response matters more than write speed.
#[derive(Serialize, Deserialize)]
struct PersistedState {
    logs: HashMap<String, PersistedLogState>,
}

#[derive(Serialize, Deserialize)]
struct PersistedLogState {
    /// Hex-encoded operator PK suite byte + bytes.
    operator_pk_suite: Option<u8>,
    operator_pk_hex: Option<String>,
    /// tree_size → (sth, signature) — hex-encoded.
    cosigs: BTreeMap<u64, PersistedCosig>,
    misbehavior: Option<MisbehaviorRecord>,
}

#[derive(Serialize, Deserialize)]
struct PersistedCosig {
    root_hash: String,
    timestamp: u64,
    sig_suite: u8,
    sig_hex: String,
}

impl Inner {
    /// Write the current state to disk. Called after every cosign
    /// commit and after misbehavior detection. Write-rename for
    /// atomicity: a crash mid-write leaves either the old snapshot or
    /// the new one intact, never a torn file.
    fn persist(&self) -> std::io::Result<()> {
        let Some(p) = &self.state_path else {
            return Ok(());
        };
        let snapshot = PersistedState {
            logs: self
                .logs
                .iter()
                .map(|(url, ls)| {
                    (
                        url.clone(),
                        PersistedLogState {
                            operator_pk_suite: ls.operator_pk.as_ref().map(|pk| pk.suite as u8),
                            operator_pk_hex: ls
                                .operator_pk
                                .as_ref()
                                .map(|pk| hex::encode(&pk.bytes)),
                            cosigs: ls
                                .cosigs
                                .iter()
                                .map(|(&ts, (sth, sig))| {
                                    (
                                        ts,
                                        PersistedCosig {
                                            root_hash: hex::encode(sth.root_hash.0),
                                            timestamp: sth.timestamp,
                                            sig_suite: sig.suite as u8,
                                            sig_hex: hex::encode(&sig.bytes),
                                        },
                                    )
                                })
                                .collect(),
                            misbehavior: ls.misbehavior.clone(),
                        },
                    )
                })
                .collect(),
        };
        let json = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| std::io::Error::other(format!("serialize state: {e}")))?;

        // Write the JSON snapshot atomically (write to .tmp, rename
        // to final path) so a crash mid-write leaves either the old
        // or new file intact.
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, &json)?;
        std::fs::rename(&tmp, p)?;

        // Compute and write the HMAC sidecar. Closes audit INFO-8:
        // self-tamper-detection on persisted witness state. The
        // HMAC key is derived from the witness's ML-DSA signing key
        // via BLAKE3-keyed-hash with a fixed context. An attacker
        // who can rewrite the state file but does NOT have the
        // signing key cannot forge a valid HMAC, so any tampering
        // is detected at replay.
        let hmac = self.state_hmac(&json);
        let hmac_path = state_hmac_path(p);
        let hmac_tmp = hmac_path.with_extension("tmp");
        std::fs::write(&hmac_tmp, hex::encode(hmac.as_bytes()))?;
        std::fs::rename(&hmac_tmp, &hmac_path)?;

        Ok(())
    }

    /// Derive the per-witness HMAC key from the signing key, then
    /// keyed-hash the snapshot. 32-byte output.
    fn state_hmac(&self, snapshot_bytes: &[u8]) -> blake3::Hash {
        let sk_bytes = self.signer.secret_bytes();
        let derived = blake3::keyed_hash(b"BTP/v1/witness-state-hmac-key-32", &sk_bytes);
        let mut key32 = [0u8; 32];
        key32.copy_from_slice(derived.as_bytes());
        blake3::keyed_hash(&key32, snapshot_bytes)
    }
}

/// Sidecar path: `state.json` → `state.json.hmac`.
fn state_hmac_path(p: &std::path::Path) -> std::path::PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".hmac");
    s.into()
}

struct LogState {
    operator_pk: Option<PublicKey>,
    cosigs: BTreeMap<u64, (Sth, Signature)>,
    misbehavior: Option<MisbehaviorRecord>,
}

#[derive(Clone, Serialize, Deserialize)]
struct MisbehaviorRecord {
    log_url: String,
    detected_unix: u64,
    reason: String,
    evidence: serde_json::Value,
}

fn default_log_state() -> LogState {
    LogState {
        operator_pk: None,
        cosigs: BTreeMap::new(),
        misbehavior: None,
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------- wire types ----------

#[derive(Serialize)]
struct WirePk {
    suite: u8,
    bytes: String,
}
#[derive(Serialize)]
struct WireSig {
    suite: u8,
    bytes: String,
}
#[derive(Serialize)]
struct WireSth {
    tree_size: u64,
    root_hash: String,
    timestamp: u64,
}

#[derive(Serialize)]
struct WireIdentity {
    witness_name: String,
    jurisdiction: String,
    role: u8,
    pk: WirePk,
    not_before: u64,
    not_after: u64,
    watches_logs: Vec<String>,
}

#[derive(Serialize)]
struct WireCosignature {
    witness_pk: WirePk,
    signature: WireSig,
}

#[derive(Serialize)]
struct WireCosignResponse {
    log_url: String,
    sth: WireSth,
    cosignature: WireCosignature,
}

/// Inbound wire types from operator. Deserialize-only.
#[allow(dead_code)]
mod wire_in {
    use serde::Deserialize;
    #[derive(Deserialize)]
    pub struct WirePk {
        pub suite: u8,
        pub bytes: String,
    }
    #[derive(Deserialize)]
    pub struct WireSig {
        pub suite: u8,
        pub bytes: String,
    }
    #[derive(Deserialize)]
    pub struct OpSth {
        pub tree_size: u64,
        pub root_hash: String,
        pub timestamp: u64,
        pub operator_signature: WireSig,
    }
    #[derive(Deserialize)]
    pub struct OpIdentity {
        pub pk: WirePk,
        #[serde(default)]
        pub operator_name: String,
    }
}

// ---------- handlers ----------

async fn get_identity(State(s): State<AppState>) -> impl IntoResponse {
    let inner = s.inner.read().await;
    let pk = inner.signer.public_key();
    Json(WireIdentity {
        witness_name: inner.name.clone(),
        jurisdiction: inner.jurisdiction.clone(),
        role: 0x01,
        pk: WirePk {
            suite: pk.suite as u8,
            bytes: hex::encode(&pk.bytes),
        },
        not_before: 0,
        not_after: u64::MAX,
        watches_logs: inner.watches.clone(),
    })
}

#[derive(Deserialize)]
struct CosignQuery {
    log: String,
    tree_size: u64,
}

async fn get_cosign(
    State(s): State<AppState>,
    Query(q): Query<CosignQuery>,
) -> Result<Json<WireCosignResponse>, (StatusCode, String)> {
    let inner = s.inner.read().await;
    let log = inner
        .logs
        .get(&q.log)
        .ok_or((StatusCode::NOT_FOUND, format!("log not watched: {}", q.log)))?;
    if let Some(m) = &log.misbehavior {
        return Err((StatusCode::CONFLICT, format!("misbehavior: {}", m.reason)));
    }
    let (sth, sig) = log.cosigs.get(&q.tree_size).ok_or((
        StatusCode::NOT_FOUND,
        format!("tree_size {} not yet cosigned", q.tree_size),
    ))?;
    let pk = inner.signer.public_key();
    Ok(Json(WireCosignResponse {
        log_url: q.log,
        sth: WireSth {
            tree_size: sth.tree_size,
            root_hash: hex::encode(sth.root_hash.0),
            timestamp: sth.timestamp,
        },
        cosignature: WireCosignature {
            witness_pk: WirePk {
                suite: pk.suite as u8,
                bytes: hex::encode(&pk.bytes),
            },
            signature: WireSig {
                suite: sig.suite as u8,
                bytes: hex::encode(&sig.bytes),
            },
        },
    }))
}

#[derive(Deserialize)]
struct HistoryQuery {
    log: String,
    since: Option<u64>,
}

async fn get_history(
    State(s): State<AppState>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let inner = s.inner.read().await;
    let log = inner
        .logs
        .get(&q.log)
        .ok_or((StatusCode::NOT_FOUND, format!("log not watched: {}", q.log)))?;
    let since = q.since.unwrap_or(0);
    let pk = inner.signer.public_key();
    let items: Vec<_> = log
        .cosigs
        .values()
        .filter(|(sth, _)| sth.timestamp >= since)
        .map(|(sth, sig)| {
            serde_json::json!({
                "sth": {
                    "tree_size": sth.tree_size,
                    "root_hash": hex::encode(sth.root_hash.0),
                    "timestamp": sth.timestamp,
                },
                "cosignature": {
                    "witness_pk": { "suite": pk.suite as u8, "bytes": hex::encode(&pk.bytes) },
                    "signature": { "suite": sig.suite as u8, "bytes": hex::encode(&sig.bytes) },
                }
            })
        })
        .collect();
    Ok(Json(
        serde_json::json!({ "log_url": q.log, "cosignatures": items }),
    ))
}

async fn get_misbehavior(State(s): State<AppState>) -> impl IntoResponse {
    let inner = s.inner.read().await;
    let items: Vec<_> = inner
        .logs
        .values()
        .filter_map(|l| l.misbehavior.clone())
        .collect();
    Json(items)
}

#[derive(Deserialize)]
struct ReportBody {
    log_url: String,
    evidence_type: String,
    evidence: serde_json::Value,
}

async fn post_report(State(s): State<AppState>, Json(body): Json<ReportBody>) -> impl IntoResponse {
    let mut inner = s.inner.write().await;
    if let Some(log) = inner.logs.get_mut(&body.log_url) {
        if log.misbehavior.is_none() {
            log.misbehavior = Some(MisbehaviorRecord {
                log_url: body.log_url.clone(),
                detected_unix: now_unix(),
                reason: format!("report: {}", body.evidence_type),
                evidence: body.evidence,
            });
            if let Err(e) = inner.persist() {
                eprintln!("witness: WARNING persist failed after report: {e}");
            }
            eprintln!("witness: misbehavior reported for {}", body.log_url);
        }
        (StatusCode::ACCEPTED, "recorded")
    } else {
        (StatusCode::NOT_FOUND, "log not watched")
    }
}

// ---------- poller ----------

async fn poll_once(state: &AppState, log_url: &str, http: &reqwest::Client) -> Result<(), String> {
    // 1. Ensure we have the operator's PK.
    let need_identity = {
        let inner = state.inner.read().await;
        inner
            .logs
            .get(log_url)
            .and_then(|l| l.operator_pk.as_ref())
            .is_none()
    };
    if need_identity {
        let url = format!("{}/v1/log/identity", log_url.trim_end_matches('/'));
        let ident: wire_in::OpIdentity = http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("identity GET: {e}"))?
            .json()
            .await
            .map_err(|e| format!("identity decode: {e}"))?;
        let pk_bytes = hex::decode(&ident.pk.bytes).map_err(|e| format!("pk hex: {e}"))?;
        let pk = PublicKey {
            suite: Suite::MlDsa87,
            bytes: pk_bytes,
        };
        let mut inner = state.inner.write().await;
        inner
            .logs
            .entry(log_url.to_string())
            .or_insert_with(default_log_state)
            .operator_pk = Some(pk);
    }

    // 2. Fetch current STH.
    let sth_url = format!("{}/v1/log/sth", log_url.trim_end_matches('/'));
    let wire: wire_in::OpSth = http
        .get(&sth_url)
        .send()
        .await
        .map_err(|e| format!("sth GET: {e}"))?
        .json()
        .await
        .map_err(|e| format!("sth decode: {e}"))?;
    let root_bytes = hex::decode(&wire.root_hash).map_err(|e| format!("root hex: {e}"))?;
    let root_arr: [u8; 32] = root_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "root not 32 bytes".to_string())?;
    let sth = Sth {
        tree_size: wire.tree_size,
        root_hash: Digest(root_arr),
        timestamp: wire.timestamp,
    };
    let op_sig_bytes =
        hex::decode(&wire.operator_signature.bytes).map_err(|e| format!("sig hex: {e}"))?;
    let op_sig = Signature {
        suite: Suite::MlDsa87,
        bytes: op_sig_bytes,
    };

    // 3. Verify operator signature.
    let op_pk = {
        let inner = state.inner.read().await;
        inner
            .logs
            .get(log_url)
            .and_then(|l| l.operator_pk.clone())
            .ok_or("no operator pk".to_string())?
    };
    UniversalVerifier
        .verify(&op_pk, &sth.signing_bytes(), &op_sig)
        .map_err(|e| format!("operator signature INVALID: {e}"))?;

    // 4. Equivocation check + idempotence.
    {
        let inner = state.inner.read().await;
        if let Some(log) = inner.logs.get(log_url) {
            if log.misbehavior.is_some() {
                return Ok(());
            }
            if let Some((existing, _)) = log.cosigs.get(&sth.tree_size) {
                if existing.root_hash != sth.root_hash {
                    let reason = format!(
                        "two STHs at tree_size {}: {} vs {}",
                        sth.tree_size,
                        hex::encode(existing.root_hash.0),
                        hex::encode(sth.root_hash.0),
                    );
                    drop(inner);
                    let mut w = state.inner.write().await;
                    if let Some(log) = w.logs.get_mut(log_url) {
                        log.misbehavior = Some(MisbehaviorRecord {
                            log_url: log_url.to_string(),
                            detected_unix: now_unix(),
                            reason: reason.clone(),
                            evidence: serde_json::json!({
                                "evidence_type": "two_sths_same_size",
                                "tree_size": sth.tree_size,
                            }),
                        });
                        if let Err(e) = w.persist() {
                            eprintln!("witness: WARNING persist failed after equivocation: {e}");
                        }
                        eprintln!("witness: ⚠ MISBEHAVIOR for {log_url}: {reason}");
                    }
                }
                return Ok(());
            }
        }
    }

    // 5. Consistency check vs latest prior STH (if any).
    let prior = {
        let inner = state.inner.read().await;
        inner
            .logs
            .get(log_url)
            .and_then(|l| l.cosigs.values().next_back().map(|(s, _)| s.clone()))
    };
    if let Some(prior_sth) = prior {
        if prior_sth.tree_size > 0 && prior_sth.tree_size < sth.tree_size {
            let url = format!(
                "{}/v1/log/consistency?first={}&second={}",
                log_url.trim_end_matches('/'),
                prior_sth.tree_size,
                sth.tree_size,
            );
            let allow_skip = state.inner.read().await.allow_no_consistency;
            match http.get(&url).send().await {
                Ok(r) if r.status().is_success() => {
                    let body: serde_json::Value = r
                        .json()
                        .await
                        .map_err(|e| format!("consistency decode: {e}"))?;
                    let path: Vec<Digest> = body["path"]
                        .as_array()
                        .ok_or("consistency: missing path".to_string())?
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter_map(|s| hex::decode(s).ok())
                        .filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .map(Digest)
                        .collect();
                    verify_consistency(
                        &ConsistencyProof {
                            first_size: prior_sth.tree_size,
                            second_size: sth.tree_size,
                            path,
                        },
                        &prior_sth.root_hash,
                        &sth.root_hash,
                    )
                    .map_err(|e| format!("consistency proof INVALID: {e}"))?;
                }
                outcome => {
                    if allow_skip {
                        eprintln!("witness: warning: consistency endpoint unreachable for {log_url}, skipping check (--allow-no-consistency)");
                    } else {
                        let detail = match outcome {
                            Ok(r) => format!("HTTP {}", r.status()),
                            Err(e) => format!("network error: {e}"),
                        };
                        return Err(format!(
                            "consistency endpoint unreachable for {log_url} ({detail}); \
                             refusing to cosign without consistency proof. \
                             Use --allow-no-consistency to override for dev operators."
                        ));
                    }
                }
            }
        }
    }

    // 6. Cosign + persist.
    let our_sig = {
        let inner = state.inner.read().await;
        inner.signer.sign(&sth.signing_bytes())
    };
    let mut w = state.inner.write().await;
    let log = w
        .logs
        .entry(log_url.to_string())
        .or_insert_with(default_log_state);
    log.cosigs.insert(sth.tree_size, (sth.clone(), our_sig));
    if let Err(e) = w.persist() {
        eprintln!("witness: WARNING persist failed after cosign: {e}");
    }
    eprintln!(
        "witness: ✓ cosigned {} @ tree_size={}",
        log_url, sth.tree_size
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct WitnessKeyJson {
    sk: String,
    pk: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let signer = if let Some(p) = &cli.key {
        let raw = std::fs::read_to_string(p)?;
        let kj: WitnessKeyJson = serde_json::from_str(&raw)?;
        let sk = hex::decode(&kj.sk)?;
        let pk = hex::decode(&kj.pk)?;
        MlDsa87Signer::from_keypair_bytes(&sk, &pk)?
    } else {
        MlDsa87Signer::generate()
    };

    let mut logs = HashMap::new();
    for url in &cli.watch {
        logs.insert(url.clone(), default_log_state());
    }

    // Replay persistent state if --state PATH was given and the file
    // exists. Snapshot-based (not append-log), so a corrupted file is
    // recoverable by deleting it (witness will start fresh and re-cosign
    // any STH still served by the operator) at the cost of losing the
    // equivocation-detection history for that log's pre-restart STHs.
    if let Some(p) = &cli.state {
        if p.exists() {
            let raw = std::fs::read(p)?;

            // INFO-8 closure: verify HMAC sidecar before trusting the
            // state. Missing sidecar is also a hard fail — a state
            // file without a matching .hmac was either tampered with
            // or written by an old build, both of which warrant
            // explicit operator action rather than silent reuse.
            let hmac_path = state_hmac_path(p);
            let expected_hex = std::fs::read_to_string(&hmac_path)
                .map_err(|e| format!("state HMAC sidecar missing/unreadable ({}): {e}. \
                     If you trust this state file, delete it and let the witness rebuild from operator polling.",
                     hmac_path.display()))?;
            let expected_bytes = hex::decode(expected_hex.trim())
                .map_err(|e| format!("state HMAC hex decode: {e}"))?;
            let actual = {
                // Mirror the persist() derivation. Compute without an
                // Inner instance — same algorithm, inline.
                let sk = signer.secret_bytes();
                let derived = blake3::keyed_hash(b"BTP/v1/witness-state-hmac-key-32", &sk);
                let mut key32 = [0u8; 32];
                key32.copy_from_slice(derived.as_bytes());
                blake3::keyed_hash(&key32, &raw)
            };
            // Constant-time compare via subtle.
            use subtle::ConstantTimeEq;
            if actual
                .as_bytes()
                .ct_eq(expected_bytes.as_slice())
                .unwrap_u8()
                != 1
            {
                return Err(format!(
                    "state HMAC mismatch for {}. The state file was modified outside the witness, \
                     or the witness signing key has changed. Refusing to replay.",
                    p.display()
                )
                .into());
            }
            eprintln!("btp-witness: state HMAC verified ({} bytes)", raw.len());

            let raw_str = std::str::from_utf8(&raw).map_err(|e| format!("state UTF-8: {e}"))?;
            let snap: PersistedState =
                serde_json::from_str(raw_str).map_err(|e| format!("parse state: {e}"))?;
            let mut replayed_cosigs = 0u64;
            let mut replayed_mis = 0u64;
            for (url, pls) in snap.logs {
                let operator_pk = match (pls.operator_pk_suite, &pls.operator_pk_hex) {
                    (Some(suite), Some(hexstr)) => {
                        let bytes = hex::decode(hexstr)
                            .map_err(|e| format!("state: operator pk hex for {url}: {e}"))?;
                        let suite_enum = match suite {
                            1 => btp::crypto::Suite::MlDsa87,
                            0xFE => btp::crypto::Suite::ClassicalEd25519,
                            other => {
                                return Err(format!("state: unknown suite byte {other}").into())
                            }
                        };
                        Some(PublicKey {
                            suite: suite_enum,
                            bytes,
                        })
                    }
                    _ => None,
                };
                let mut cosigs = BTreeMap::new();
                for (ts, pc) in pls.cosigs {
                    let root = hex::decode(&pc.root_hash)
                        .map_err(|e| format!("state: root_hash hex: {e}"))?;
                    if root.len() != 32 {
                        return Err(
                            format!("state: root_hash not 32 bytes for {url} ts={ts}").into()
                        );
                    }
                    let mut root_arr = [0u8; 32];
                    root_arr.copy_from_slice(&root);
                    let sig_suite = match pc.sig_suite {
                        1 => btp::crypto::Suite::MlDsa87,
                        0xFE => btp::crypto::Suite::ClassicalEd25519,
                        other => return Err(format!("state: unknown sig suite {other}").into()),
                    };
                    let sig_bytes =
                        hex::decode(&pc.sig_hex).map_err(|e| format!("state: sig hex: {e}"))?;
                    cosigs.insert(
                        ts,
                        (
                            Sth {
                                tree_size: ts,
                                root_hash: btp::crypto::Digest(root_arr),
                                timestamp: pc.timestamp,
                            },
                            Signature {
                                suite: sig_suite,
                                bytes: sig_bytes,
                            },
                        ),
                    );
                    replayed_cosigs += 1;
                }
                if pls.misbehavior.is_some() {
                    replayed_mis += 1;
                }
                logs.insert(
                    url,
                    LogState {
                        operator_pk,
                        cosigs,
                        misbehavior: pls.misbehavior,
                    },
                );
            }
            eprintln!("btp-witness: replayed {replayed_cosigs} cosig(s), {replayed_mis} misbehavior record(s) from {}", p.display());
        }
    }

    let state = AppState {
        inner: Arc::new(RwLock::new(Inner {
            name: cli.witness_name.clone(),
            jurisdiction: cli.jurisdiction.clone(),
            signer,
            watches: cli.watch.clone(),
            logs,
            state_path: cli.state.clone(),
            allow_no_consistency: cli.allow_no_consistency,
        })),
    };

    if !cli.watch.is_empty() {
        let state_bg = state.clone();
        let urls = cli.watch.clone();
        let interval = Duration::from_secs(cli.poll_secs.max(5));
        tokio::spawn(async move {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client");
            loop {
                for url in &urls {
                    if let Err(e) = poll_once(&state_bg, url, &http).await {
                        eprintln!("witness: poll {url}: {e}");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    let app = Router::new()
        .route("/v1/witness/identity", get(get_identity))
        .route("/v1/witness/cosign", get(get_cosign))
        .route("/v1/witness/history", get(get_history))
        .route("/v1/witness/misbehavior", get(get_misbehavior))
        .route("/v1/witness/report", post(post_report))
        .with_state(state);

    eprintln!("btp-witness: listening on http://{}", cli.bind);
    eprintln!(
        "witness: watching {} log(s), poll every {}s",
        cli.watch.len(),
        cli.poll_secs.max(5)
    );
    let listener = tokio::net::TcpListener::bind(cli.bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
