//! Build a [`btp::trust::OriginAnchor`] by fetching evidence from
//! operator and witness HTTP endpoints as specified in
//! `SPEC-OPERATOR-WITNESS-API.md`.
//!
//! # Quickstart
//!
//! ```no_run
//! # async fn doc() -> Result<(), btp_bundle::Error> {
//! use btp_bundle::{OperatorClient, WitnessClient, AnchorBuilder};
//!
//! let op = OperatorClient::new("https://acme-log.example/")?;
//! let w1 = WitnessClient::new("https://witness-alpha.example/")?;
//! let w2 = WitnessClient::new("https://witness-beta.example/")?;
//!
//! let builder = AnchorBuilder::new(op).with_witnesses(vec![w1, w2]);
//! let anchor = builder.build("example.btp").await?;
//! // anchor is ready for TrustPolicy::anchor()
//! # Ok(()) }
//! ```
//!
//! # Failure modes
//!
//! Each network call surfaces as a typed `Error` variant. A partial
//! witness response set is recoverable: the builder returns an
//! [`Error::WitnessThresholdUnmet`] only if fewer than `min_witnesses`
//! cosignatures verified. Network errors against individual witnesses
//! are logged but do not abort the build if the threshold can still
//! be reached without them.

use btp::crypto::{Digest, PublicKey};
use btp::ktlog::{InclusionProof, LogEntry, Sth};
use btp::trust::OriginAnchor;
use btp::witness::{Cosignature, WitnessedSth};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("bad url: {0}")]
    BadUrl(String),
    #[error("operator: {0}")]
    Operator(String),
    #[error("witness: {0}")]
    Witness(String),
    #[error("origin not found in log")]
    OriginNotFound,
    #[error("witness threshold unmet: got {got}, need {need}")]
    WitnessThresholdUnmet { got: usize, need: usize },
    #[error("decode: {0}")]
    Decode(String),
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Decode(e.to_string())
    }
}

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn build_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent("btp-bundle/0.1")
        .build()
        .expect("client builder")
}

// ---------------------------------------------------------------------------
// Wire types — JSON serialization matching SPEC-OPERATOR-WITNESS-API.md §3-4.
// Hex bytes are decoded to Vec<u8> via a custom helper to keep the JSON shape
// readable.
// ---------------------------------------------------------------------------

fn de_hex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    use serde::de::Error as _;
    let s = String::deserialize(d)?;
    hex::decode(&s).map_err(D::Error::custom)
}

fn de_hex32<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    use serde::de::Error as _;
    let v = de_hex(d)?;
    v.try_into()
        .map_err(|_| D::Error::custom("expected 32 bytes"))
}

#[derive(Debug, Deserialize)]
struct WireDigest(#[serde(deserialize_with = "de_hex32")] [u8; 32]);
impl From<WireDigest> for Digest {
    fn from(w: WireDigest) -> Self {
        Digest(w.0)
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct WirePk {
    suite: u8,
    #[serde(deserialize_with = "de_hex")]
    bytes: Vec<u8>,
}
impl TryFrom<WirePk> for PublicKey {
    type Error = Error;
    fn try_from(w: WirePk) -> Result<Self, Error> {
        let suite = match w.suite {
            0x01 => btp::crypto::Suite::MlDsa87,
            0xFE => btp::crypto::Suite::ClassicalEd25519,
            other => return Err(Error::Decode(format!("unknown suite byte 0x{other:02x}"))),
        };
        Ok(PublicKey {
            suite,
            bytes: w.bytes,
        })
    }
}

#[derive(Debug, Deserialize)]
struct WireSth {
    tree_size: u64,
    root_hash: WireDigest,
    timestamp: u64,
}
impl From<WireSth> for Sth {
    fn from(w: WireSth) -> Self {
        Sth {
            tree_size: w.tree_size,
            root_hash: w.root_hash.into(),
            timestamp: w.timestamp,
        }
    }
}

#[derive(Debug, Deserialize)]
struct WireSthResponse {
    tree_size: u64,
    root_hash: WireDigest,
    timestamp: u64,
    // operator_signature ignored by the bundle builder — clients
    // anchor on witness cosigs, not the operator's self-signature.
    #[allow(dead_code)]
    operator_signature: Option<WirePk>,
}
impl From<WireSthResponse> for Sth {
    fn from(w: WireSthResponse) -> Self {
        Sth {
            tree_size: w.tree_size,
            root_hash: w.root_hash.into(),
            timestamp: w.timestamp,
        }
    }
}

#[derive(Debug, Deserialize)]
struct WireEntry {
    origin: String,
    #[serde(deserialize_with = "de_hex")]
    pk: Vec<u8>,
    timestamp: u64,
}
#[derive(Debug, Deserialize)]
struct WireEntryResponse {
    entry: WireEntry,
}
impl From<WireEntry> for LogEntry {
    fn from(w: WireEntry) -> Self {
        LogEntry {
            origin: w.origin,
            pk: w.pk,
            timestamp: w.timestamp,
        }
    }
}

#[derive(Debug, Deserialize)]
struct WireInclusion {
    leaf_index: u64,
    tree_size: u64,
    audit_path: Vec<WireDigest>,
}
impl From<WireInclusion> for InclusionProof {
    fn from(w: WireInclusion) -> Self {
        InclusionProof {
            leaf_index: w.leaf_index,
            tree_size: w.tree_size,
            audit_path: w.audit_path.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct WireFind {
    #[allow(dead_code)]
    origin: String,
    indices: Vec<u64>,
}

#[derive(Debug, Deserialize)]
struct WireCosignature {
    witness_pk: WirePk,
    signature: WirePk,
}
impl TryFrom<WireCosignature> for Cosignature {
    type Error = Error;
    fn try_from(w: WireCosignature) -> Result<Self, Error> {
        Ok(Cosignature {
            witness_pk: w.witness_pk.try_into()?,
            signature: btp::crypto::Signature {
                suite: match w.signature.suite {
                    0x01 => btp::crypto::Suite::MlDsa87,
                    0xFE => btp::crypto::Suite::ClassicalEd25519,
                    other => return Err(Error::Decode(format!("unknown sig suite 0x{other:02x}"))),
                },
                bytes: w.signature.bytes,
            },
        })
    }
}

#[derive(Debug, Deserialize)]
struct WireWitnessCosignResponse {
    #[allow(dead_code)]
    log_url: String,
    #[allow(dead_code)]
    sth: WireSth,
    cosignature: WireCosignature,
}

// ---------------------------------------------------------------------------
// Operator client
// ---------------------------------------------------------------------------

pub struct OperatorClient {
    base: String,
    http: reqwest::Client,
}

impl OperatorClient {
    pub fn new(base: impl Into<String>) -> Result<Self, Error> {
        let base = base.into();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(Error::BadUrl(base));
        }
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            http: build_client(),
        })
    }

    pub async fn current_sth(&self) -> Result<Sth, Error> {
        let url = format!("{}/v1/log/sth", self.base);
        let res = self.http.get(&url).send().await?.error_for_status()?;
        let body: WireSthResponse = res.json().await?;
        Ok(body.into())
    }

    pub async fn find(&self, origin: &str) -> Result<Vec<u64>, Error> {
        let url = format!("{}/v1/log/find", self.base);
        let res = self
            .http
            .get(&url)
            .query(&[("origin", origin)])
            .send()
            .await?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(Error::OriginNotFound);
        }
        let res = res.error_for_status()?;
        let body: WireFind = res.json().await?;
        if body.indices.is_empty() {
            return Err(Error::OriginNotFound);
        }
        Ok(body.indices)
    }

    pub async fn entry(&self, index: u64) -> Result<LogEntry, Error> {
        let url = format!("{}/v1/log/entry", self.base);
        let res = self
            .http
            .get(&url)
            .query(&[("index", index)])
            .send()
            .await?
            .error_for_status()?;
        let body: WireEntryResponse = res.json().await?;
        Ok(body.entry.into())
    }

    pub async fn inclusion(&self, index: u64, tree_size: u64) -> Result<InclusionProof, Error> {
        let url = format!("{}/v1/log/inclusion", self.base);
        let res = self
            .http
            .get(&url)
            .query(&[("index", index), ("tree_size", tree_size)])
            .send()
            .await?
            .error_for_status()?;
        let body: WireInclusion = res.json().await?;
        Ok(body.into())
    }
}

// ---------------------------------------------------------------------------
// Witness client
// ---------------------------------------------------------------------------

pub struct WitnessClient {
    base: String,
    http: reqwest::Client,
}

impl WitnessClient {
    pub fn new(base: impl Into<String>) -> Result<Self, Error> {
        let base = base.into();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(Error::BadUrl(base));
        }
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            http: build_client(),
        })
    }

    pub async fn cosign(&self, log_url: &str, tree_size: u64) -> Result<Cosignature, Error> {
        let url = format!("{}/v1/witness/cosign", self.base);
        let res = self
            .http
            .get(&url)
            .query(&[("log", log_url), ("tree_size", &tree_size.to_string())])
            .send()
            .await?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let body: WireWitnessCosignResponse = res.json().await?;
                body.cosignature.try_into()
            }
            reqwest::StatusCode::NOT_FOUND => Err(Error::Witness(
                "cosignature not yet issued for this STH".into(),
            )),
            reqwest::StatusCode::CONFLICT => Err(Error::Witness(
                "witness reports inconsistency for this log".into(),
            )),
            s => Err(Error::Witness(format!("unexpected status {s}"))),
        }
    }
}

// ---------------------------------------------------------------------------
// Anchor builder
// ---------------------------------------------------------------------------

pub struct AnchorBuilder {
    op: OperatorClient,
    witnesses: Vec<WitnessClient>,
    log_url: String,
    min_witnesses: usize,
}

impl AnchorBuilder {
    pub fn new(op: OperatorClient) -> Self {
        let log_url = op.base.clone();
        Self {
            op,
            witnesses: Vec::new(),
            log_url,
            min_witnesses: 1,
        }
    }

    pub fn with_witnesses(mut self, ws: Vec<WitnessClient>) -> Self {
        self.witnesses = ws;
        self
    }

    pub fn with_threshold(mut self, n: usize) -> Self {
        self.min_witnesses = n.max(1);
        self
    }

    /// Drive the protocol from §9 of the operator+witness API spec.
    pub async fn build(&self, origin: &str) -> Result<OriginAnchor, Error> {
        // 1. Find the origin's most recent entry index.
        let indices = self.op.find(origin).await?;
        let index = *indices.last().expect("find() filters empty");

        // 2. Fetch current STH and inclusion proof against it.
        let sth = self.op.current_sth().await?;
        let entry = self.op.entry(index).await?;
        let inclusion = self.op.inclusion(index, sth.tree_size).await?;

        // 2a. Verify the inclusion proof against the STH's root. The
        //     operator is untrusted: a malicious or compromised operator
        //     can serve a structurally-valid inclusion proof that does
        //     NOT actually anchor the entry to the published root. The
        //     witness threshold check below catches a forged root_hash,
        //     but a forged audit_path with a legitimate root would slip
        //     past witness review. We must verify locally.
        btp::ktlog::verify_inclusion(&inclusion, &entry, &sth.root_hash)
            .map_err(|e| Error::Operator(format!("inclusion proof rejected: {e}")))?;

        // 3. Collect cosignatures from each witness independently. We do
        //    not abort on individual failures — partial witness availability
        //    is normal, and the threshold check decides success.
        let mut cosigs = Vec::new();
        for w in &self.witnesses {
            match w.cosign(&self.log_url, sth.tree_size).await {
                Ok(cs) => cosigs.push(cs),
                Err(e) => eprintln!("btp-bundle: witness failure (continuing): {e}"),
            }
        }
        if cosigs.len() < self.min_witnesses {
            return Err(Error::WitnessThresholdUnmet {
                got: cosigs.len(),
                need: self.min_witnesses,
            });
        }

        Ok(OriginAnchor {
            entry,
            inclusion,
            witnessed_sth: WitnessedSth { sth, cosigs },
        })
    }
}

#[cfg(test)]
mod tests {
    //! Integration tests use an in-process HTTP stub built on tokio.
    //! Each test spins up a server on 127.0.0.1:0, configures the client
    //! against its bound port, and tears it down on test exit.

    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Minimal HTTP/1.1 stub. Responds to a sequence of (path-substring,
    /// JSON body) entries in order. Crashes on unmatched requests so a
    /// test that requests something unexpected fails loudly.
    async fn stub(routes: Vec<(&'static str, String)>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let routes = Arc::new(routes);
        let h = tokio::spawn(async move {
            for (path_match, body) in routes.iter() {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = std::str::from_utf8(&buf[..n]).unwrap();
                assert!(
                    req.contains(path_match),
                    "stub: expected request containing {:?}, got {:?}",
                    path_match,
                    &req[..req.len().min(160)]
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{}",
                    body.len(), body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.shutdown().await.ok();
            }
        });
        (url, h)
    }

    #[tokio::test]
    async fn operator_current_sth_round_trip() {
        let body = serde_json::json!({
            "tree_size": 42,
            "root_hash": hex::encode([0xABu8; 32]),
            "timestamp": 1_700_000_000u64,
            "operator_signature": null,
        })
        .to_string();
        let (url, h) = stub(vec![("/v1/log/sth", body)]).await;
        let op = OperatorClient::new(&url).unwrap();
        let sth = op.current_sth().await.unwrap();
        assert_eq!(sth.tree_size, 42);
        assert_eq!(sth.timestamp, 1_700_000_000);
        assert_eq!(sth.root_hash.0, [0xABu8; 32]);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn operator_find_returns_indices() {
        let body = serde_json::json!({
            "origin": "example.btp",
            "indices": [10u64, 11, 17],
        })
        .to_string();
        let (url, h) = stub(vec![("/v1/log/find", body)]).await;
        let op = OperatorClient::new(&url).unwrap();
        let idx = op.find("example.btp").await.unwrap();
        assert_eq!(idx, vec![10, 11, 17]);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn operator_find_404_maps_to_not_found() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let h = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
            sock.write_all(resp).await.unwrap();
            sock.shutdown().await.ok();
        });
        let op = OperatorClient::new(&url).unwrap();
        let err = op.find("missing.btp").await.unwrap_err();
        matches!(err, Error::OriginNotFound)
            .then_some(())
            .expect("expected OriginNotFound");
        h.await.unwrap();
    }

    #[tokio::test]
    async fn operator_inclusion_round_trip() {
        let body = serde_json::json!({
            "leaf_index": 5u64,
            "tree_size": 8u64,
            "audit_path": [hex::encode([0x11u8; 32]), hex::encode([0x22u8; 32])],
        })
        .to_string();
        let (url, h) = stub(vec![("/v1/log/inclusion", body)]).await;
        let op = OperatorClient::new(&url).unwrap();
        let p = op.inclusion(5, 8).await.unwrap();
        assert_eq!(p.leaf_index, 5);
        assert_eq!(p.tree_size, 8);
        assert_eq!(p.audit_path.len(), 2);
        assert_eq!(p.audit_path[0].0, [0x11u8; 32]);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn bad_url_rejected() {
        assert!(OperatorClient::new("not-a-url").is_err());
        assert!(WitnessClient::new("ftp://nope").is_err());
    }

    #[tokio::test]
    async fn anchor_builder_threshold_unmet_when_no_witnesses_reachable() {
        // Operator stub responds OK; no witness clients are configured.
        // We construct a size-1 tree where root_hash == leaf_hash(entry),
        // so AnchorBuilder's inclusion-proof verification (added in
        // Sprint 41) accepts the proof and the test exercises ONLY the
        // witness threshold path.
        let pk_bytes = [0xAAu8; 32];
        let entry = btp::ktlog::LogEntry {
            origin: "example.btp".to_string(),
            pk: pk_bytes.to_vec(),
            timestamp: 0,
        };
        let root = entry.leaf_hash();
        let body_find = serde_json::json!({ "origin":"example.btp", "indices":[0u64] }).to_string();
        let body_sth = serde_json::json!({
            "tree_size": 1, "root_hash": hex::encode(root.0),
            "timestamp": 0, "operator_signature": null,
        })
        .to_string();
        let body_entry = serde_json::json!({
            "entry": { "origin": "example.btp", "pk": hex::encode(pk_bytes), "timestamp": 0 }
        })
        .to_string();
        let body_incl = serde_json::json!({
            "leaf_index": 0u64, "tree_size": 1u64, "audit_path": []
        })
        .to_string();
        let (url, h) = stub(vec![
            ("/v1/log/find", body_find),
            ("/v1/log/sth", body_sth),
            ("/v1/log/entry", body_entry),
            ("/v1/log/inclusion", body_incl),
        ])
        .await;
        let op = OperatorClient::new(&url).unwrap();
        let builder = AnchorBuilder::new(op).with_threshold(1);
        let err = builder.build("example.btp").await.unwrap_err();
        match err {
            Error::WitnessThresholdUnmet { got: 0, need: 1 } => {}
            other => panic!("expected ThresholdUnmet, got {other:?}"),
        }
        h.await.unwrap();
    }
}
