//! Bridge between the GUI frontend and the BTP motor crate.
//!
//! This module is the **only** place in the GUI that calls into the
//! `btp` crate. Concentrating crypto operations here makes the
//! security boundary explicit: anything the user sees on screen has
//! passed through `verify_document` exactly once.
//!
//! The bridge is deliberately thin. It does not interpret blocks; it
//! does not render. Those responsibilities belong to `render.rs`.

use btp::doc::Document;
use btp::proto::Client;
use btp::transport::TcpTransport;
use btp::url::BtpUrl;

/// Result of a successful fetch + verify. The decoded document is
/// returned along with the BLAKE3-256 fingerprint of the signing key,
/// which the GUI displays so the user can compare it against the
/// fingerprint they obtained out-of-band.
pub struct FetchedDoc {
    pub doc: Document,
    pub fingerprint_hex: String,
    pub origin_host: String,
    pub origin_port: u16,
}

/// Fetch a `btp://` URL and verify its signature.
///
/// If `expected_fingerprint` is provided (lowercase hex), the function
/// additionally enforces that the document's author fingerprint matches
/// it. This is the "trust-on-first-use plus pinning" mode used by the
/// GUI; full trust-bundle verification is a v0.2 item.
pub fn fetch_and_verify(
    url_str: &str,
    expected_fingerprint: Option<&str>,
) -> Result<FetchedDoc, String> {
    // 1. Parse the URL strictly. This rejects javascript:, http:, etc.
    let url = BtpUrl::parse(url_str).map_err(|e| format!("invalid btp:// URL: {e}"))?;

    // 2. Open a BTP connection — post-quantum handshake handled by the
    //    motor crate. Port defaults to 4434 if absent.
    let transport = TcpTransport::connect(&url.host, url.port)
        .map_err(|e| format!("connect {}:{}: {e}", url.host, url.port))?;
    let mut client = Client::new(transport);

    // 3. Fetch the document body.
    let path = if url.path.is_empty() { "/" } else { &url.path };
    let bytes = client
        .fetch(path)
        .map_err(|e| format!("fetch {path}: {e}"))?;

    // 4. Decode and verify in the motor crate. This is the security-
    //    critical step: signature failure aborts before we ever look
    //    at block content.
    let doc = Document::decode(&bytes).map_err(|e| format!("decode .btp: {e}"))?;
    doc.verify()
        .map_err(|e| format!("signature verification failed: {e}"))?;

    let fingerprint_hex = doc.manifest.author.fingerprint();

    // 5. Optional fingerprint pinning.
    if let Some(expected) = expected_fingerprint {
        let expected = expected.trim().to_lowercase();
        if !expected.is_empty() && expected != fingerprint_hex {
            return Err(format!(
                "fingerprint mismatch:\n  expected: {expected}\n  got:      {fingerprint_hex}"
            ));
        }
    }

    Ok(FetchedDoc {
        doc,
        fingerprint_hex,
        origin_host: url.host,
        origin_port: url.port,
    })
}

/// Decode a local `.btp` file and verify its signature. Used by
/// `render_local` for offline inspection of saved documents.
pub fn load_local(path: &std::path::Path) -> Result<FetchedDoc, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let doc = Document::decode(&bytes).map_err(|e| format!("decode .btp: {e}"))?;
    doc.verify()
        .map_err(|e| format!("signature verification failed: {e}"))?;
    let fingerprint_hex = doc.manifest.author.fingerprint();
    Ok(FetchedDoc {
        doc,
        fingerprint_hex,
        origin_host: String::from("(local file)"),
        origin_port: 0,
    })
}
