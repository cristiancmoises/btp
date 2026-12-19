//! `btpctl` — BTP command-line tool.
//!
//! Subcommands:
//! - `btpctl genkey`      generate an identity key (Ed25519 placeholder)
//! - `btpctl doc new`     compose a .btp document from input files
//! - `btpctl doc verify`  verify a .btp document
//! - `btpctl cap issue`   issue a capability (HMAC root key on the cmdline)
//! - `btpctl cap verify`  verify a capability against a context
//! - `btpctl echo`        run an in-process echo server (loopback transport)

use btp::cap::{CapVerifier, Capability, Caveat, ReqCtx};
use btp::crypto::{ClassicalEd25519, Digest, Signer};
use btp::dns::Resolver;
use btp::doc::{AttachmentRef, BlockType, Document};
use btp::proto::{Client, HandlerFn, Server};
use btp::transport::{Loopback, TcpTransport};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;

mod conformance;

#[derive(Parser)]
#[command(name = "btpctl", version, about = "BTP protocol command-line tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a fresh identity key (development placeholder; production = ML-DSA-87).
    Genkey {
        #[arg(short, long)]
        out: PathBuf,
        /// Generate an ML-DSA-87 keypair (FIPS 204) and write
        /// `{sk, pk}` JSON with both fields hex-encoded — the shape
        /// consumed by `btpctl trust submit-origin --key`, by
        /// `btp-log-operator --key`, and by `btp-witness --key`.
        /// Default (off) produces the Ed25519 dev placeholder.
        #[arg(long, default_value_t = false)]
        ml_dsa: bool,
    },
    /// Document operations.
    #[command(subcommand)]
    Doc(DocCmd),
    /// Capability operations.
    #[command(subcommand)]
    Cap(CapCmd),
    /// Run a loopback echo demo (one client, one server, in-process).
    Echo,
    /// Fetch a BTP resource over the network. URL form: btp://host:port/path
    Fetch {
        url: String,
        /// Use PQ-secure transport (ML-KEM-1024 + ChaCha20-Poly1305).
        #[arg(long, default_value_t = false)]
        pq: bool,
        /// Path to a trust bundle (JSON). If set, the response MUST be a
        /// `.btp` doc whose author is anchored in the bundle.
        #[arg(long)]
        trust: Option<PathBuf>,
    },
    /// Trust-bundle operations (anchor management).
    #[command(subcommand)]
    Trust(TrustCmd),
    /// Run the BTP conformance test suite against the reference
    /// implementation. Implementers running a non-reference
    /// implementation should adapt the runner (`src/conformance.rs`)
    /// to drive their own code instead. The suite + schemas live at
    /// `crates/btp/tests/conformance/`.
    Conformance {
        /// Directory containing the suite (defaults to the bundled
        /// location relative to the running binary).
        #[arg(long)]
        suite: Option<PathBuf>,
        /// Write a machine-readable JSON report to this path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Implementation name to record in the report. Default:
        /// "btp reference implementation".
        #[arg(long, default_value = "btp reference implementation")]
        name: String,
        /// Implementation version. Default: this crate's version.
        #[arg(long)]
        version: Option<String>,
    },
}

#[derive(Subcommand)]
enum DocCmd {
    /// Compose and sign a .btp document from a single Markdown input.
    /// Either `--key` (32-byte Ed25519 secret, dev-only) or
    /// `--ml-dsa-key` (JSON {sk, pk} from `btpctl genkey --ml-dsa`) must
    /// be provided.
    New {
        /// 32-byte Ed25519 secret-key file (dev / placeholder).
        #[arg(long, conflicts_with = "ml_dsa_key")]
        key: Option<PathBuf>,
        /// ML-DSA-87 keypair JSON (production signer).
        #[arg(long, conflicts_with = "key")]
        ml_dsa_key: Option<PathBuf>,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "en")]
        lang: String,
        /// Convenience: single TextMarkdown block from this file.
        /// Equivalent to `--add-block markdown:PATH`. Optional if
        /// `--add-block` is given.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Add a block. Format: `KIND:PATH`. Repeatable; blocks are
        /// emitted in the order specified.
        /// `KIND` ∈ {plain, markdown, html, png, webp, avif, link, embed}.
        /// `html` carries a sandbox policy bit per SPEC §9.3.
        #[arg(long = "add-block", value_name = "KIND:PATH")]
        add_block: Vec<String>,
        /// Add an attachment block (SPEC-ATTACHMENTS-v0.7). Format:
        /// `NAME:MIME:PATH`. Repeatable. The CLI hashes the file with
        /// BLAKE3, embeds the hash + size + MIME in the manifest, signs
        /// the doc, and writes the raw file to a sibling directory at
        /// `<out-dir>/_a/<blake3-hex>` (or `<attachments-dir>/<hex>` if
        /// `--attachments-dir` is given) so btpd can serve it.
        ///
        /// Example:
        ///
        ///     btpctl doc new --ml-dsa-key origin --title Post \
        ///         --input post.md \
        ///         --attach report.pdf:application/pdf:./report.pdf \
        ///         --attach demo.mp4:video/mp4:./demo.mp4 \
        ///         --out post.btp
        // This text is also the `--help` output, so the example stays a
        // plain indented block rather than a fenced code block.
        #[allow(rustdoc::invalid_rust_codeblocks)]
        #[arg(long = "attach", value_name = "NAME:MIME:PATH")]
        attach: Vec<String>,
        /// Directory to write the raw attachment bytes into. Defaults
        /// to `<dir-of-out>/_a/`. Must already exist or be createable.
        #[arg(long, value_name = "DIR")]
        attachments_dir: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a .btp document.
    Verify { path: PathBuf },
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Build a trust bundle (JSON) anchoring one origin under a
    /// witnessed STH. Inputs are dev-shape JSON files for the anchor
    /// components; a production deployment fetches these from the operator
    /// and witness endpoints. For now this is a stub that pretty-prints a
    /// bundle wrapping a serialized OriginAnchor.
    Show {
        /// Path to a bundle JSON file.
        bundle: PathBuf,
    },
    /// List anchored origin fingerprints in a bundle.
    List { bundle: PathBuf },
    /// Fetch an OriginAnchor from a live operator + witness deployment,
    /// per SPEC-OPERATOR-WITNESS-API.md, and write the resulting trust
    /// bundle to disk. The bundle is a JSON array of OriginAnchors —
    /// compatible with `--trust` on `btpctl fetch`.
    ///
    /// The threshold defaults to the number of `--witness` flags
    /// supplied; pass `--threshold` explicitly to require fewer
    /// (graceful degradation when some witnesses are unreachable).
    FetchAnchor {
        /// Base URL of the operator (e.g. https://log.example/)
        // Shown verbatim by `--help`, so the URL stays bare.
        #[allow(rustdoc::bare_urls)]
        #[arg(long)]
        operator: String,
        /// Base URL of a witness. May be repeated; pass at least one.
        #[arg(long = "witness", value_name = "URL")]
        witnesses: Vec<String>,
        /// Origin name to anchor (as appears in the BTP DNS RR).
        #[arg(long)]
        origin: String,
        /// Minimum number of valid witness cosignatures required.
        /// Defaults to the count of --witness flags.
        #[arg(long)]
        threshold: Option<usize>,
        /// Output bundle path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Display the Compiled Witness Manifest baked into this binary, if any.
    /// Production builds embed a CWM via `BTP_CWM_PATH` at build time
    /// (see SPEC-WITNESS-BOOTSTRAP §2.1).
    ShowCwm,
    /// Submit an origin → public-key binding to an operator's log
    /// (SPEC-OPERATOR-WITNESS-API §3.7). Reads an ML-DSA-87 signing
    /// key from `--key` (the same JSON shape `btpctl genkey` produces),
    /// constructs the self-signature with context `b"BTP/v1/log-submit"`,
    /// and POSTs to `/v1/log/submit`. On success prints the assigned
    /// log index and the resulting STH.
    SubmitOrigin {
        /// Operator base URL.
        #[arg(long)]
        operator: String,
        /// Origin name to register.
        #[arg(long)]
        origin: String,
        /// Path to an MlDsa87 keypair JSON (as produced by `btpctl genkey`).
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
enum CapCmd {
    /// Issue a capability. Root key is provided as hex on the cmdline (dev convenience).
    Issue {
        #[arg(long)]
        root_id: String,
        #[arg(long, value_parser = parse_hex32)]
        root_key: [u8; 32],
        #[arg(long)]
        path_prefix: Option<String>,
        #[arg(long)]
        expires_in_secs: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a capability against a synthetic request context.
    Verify {
        #[arg(long)]
        cap: PathBuf,
        #[arg(long, value_parser = parse_hex32)]
        root_key: [u8; 32],
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long, default_value = "*")]
        audience: String,
    },
}

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Load a [`StaticResolver`](btp::dns::StaticResolver) from a hosts-file at `$BTP_HOSTS` or
/// `./btp.hosts`. Each non-empty, non-`#` line is:
///
///   `<name> <host>:<port> <fingerprint-hex>`
///
/// Lines that fail to parse are skipped with a warning. Returns an empty
/// resolver if the file doesn't exist, so `--pq btp://1.2.3.4:14439/`
/// (explicit-port URLs) still work without a hosts file.
fn load_hosts_resolver() -> Result<btp::dns::StaticResolver, Box<dyn std::error::Error>> {
    let r = btp::dns::StaticResolver::new();
    let path = std::env::var("BTP_HOSTS").unwrap_or_else(|_| "btp.hosts".to_string());
    let Ok(s) = std::fs::read_to_string(&path) else {
        return Ok(r);
    };
    for (lineno, line) in s.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 {
            eprintln!("{path}:{}: expected 3 fields, skipping", lineno + 1);
            continue;
        }
        let (host, port_opt) = btp::dns::split_authority(parts[1]);
        let Some(port) = port_opt else {
            eprintln!("{path}:{}: authority must include :port", lineno + 1);
            continue;
        };
        let Ok(fpr_bytes) = parse_hex32(parts[2]) else {
            eprintln!("{path}:{}: bad fingerprint hex", lineno + 1);
            continue;
        };
        r.insert(
            parts[0],
            btp::dns::Endpoint {
                host: host.to_string(),
                port,
                fingerprint: btp::crypto::Digest(fpr_bytes),
            },
        );
    }
    Ok(r)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Genkey { out, ml_dsa } => {
            if ml_dsa {
                let s = btp::crypto::MlDsa87Signer::generate();
                let pk = s.public_key();
                let json = serde_json::json!({
                    "sk": hex::encode(s.secret_bytes()),
                    "pk": hex::encode(&pk.bytes),
                });
                fs::write(&out, serde_json::to_string_pretty(&json)?)?;
                println!("wrote ML-DSA-87 keypair JSON to {}", out.display());
                println!("public key fingerprint: {}", pk.fingerprint());
            } else {
                let s = ClassicalEd25519::generate();
                fs::write(&out, s.secret_bytes())?;
                let pk = s.public_key();
                println!("wrote secret key to {}", out.display());
                println!("public key fingerprint: {}", pk.fingerprint());
            }
        }
        Cmd::Doc(DocCmd::New {
            key,
            ml_dsa_key,
            title,
            lang,
            input,
            add_block,
            attach,
            attachments_dir,
            out,
        }) => {
            // Collect blocks from --input (convenience: single Markdown
            // block) and --add-block KIND:PATH (repeatable).
            let mut blocks: Vec<(BlockType, Vec<u8>)> = Vec::new();
            if let Some(p) = &input {
                let body = fs::read(p)?;
                blocks.push((BlockType::TextMarkdown, body));
            }
            for spec in &add_block {
                let (kind_str, path_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("--add-block: expected KIND:PATH, got {spec:?}"))?;
                let kind = match kind_str.to_ascii_lowercase().as_str() {
                    "plain" | "text" | "txt" => BlockType::TextPlain,
                    "markdown" | "md" => BlockType::TextMarkdown,
                    "html" => BlockType::TextHtmlSandboxed,
                    "png" => BlockType::ImagePng,
                    "webp" => BlockType::ImageWebp,
                    "avif" => BlockType::ImageAvif,
                    "jpeg" | "jpg" => BlockType::ImageJpeg,
                    "gif" => BlockType::ImageGif,
                    "webm" => BlockType::VideoWebm,
                    "link" => BlockType::LinkBTP,
                    "embed" => BlockType::EmbedBTP,
                    other => return Err(format!("--add-block: unknown KIND {other:?}").into()),
                };
                let body = fs::read(path_str)
                    .map_err(|e| format!("--add-block: reading {path_str}: {e}"))?;
                blocks.push((kind, body));
            }

            // SPEC-ATTACHMENTS-v0.7: process each --attach NAME:MIME:PATH.
            //
            // Two things happen per attachment:
            //   1. Hash the file with BLAKE3, build the AttachmentRef,
            //      and append it as an Attachment block whose body is
            //      CBOR(AttachmentRef).
            //   2. Copy the raw file into the on-disk `_a/<hex>` location
            //      so btpd can serve it.
            //
            // AttachmentRef::new validates name/mime/size at construction,
            // so the CLI fails fast on operator errors (forbidden MIME,
            // path-traversal name, oversized file).
            let attach_target_dir: Option<PathBuf> = if attach.is_empty() {
                None
            } else {
                let dir = match attachments_dir {
                    Some(d) => d,
                    None => {
                        // Default: <dir-of-out>/_a/
                        let parent = out.parent().unwrap_or_else(|| std::path::Path::new("."));
                        parent.join("_a")
                    }
                };
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("creating attachments dir {}: {e}", dir.display()))?;
                Some(dir)
            };

            for spec in &attach {
                // Split into 3 fields exactly: NAME, MIME, PATH. The PATH
                // may itself contain colons (e.g. Windows-style on a Unix
                // host), so we use rsplit on the FIRST two ':' chars.
                let (name, rest) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("--attach: expected NAME:MIME:PATH, got {spec:?}"))?;
                let (mime, path_str) = rest
                    .split_once(':')
                    .ok_or_else(|| format!("--attach: expected NAME:MIME:PATH, got {spec:?}"))?;
                let raw =
                    fs::read(path_str).map_err(|e| format!("--attach: reading {path_str}: {e}"))?;
                let blake3 = Digest::of(&raw);
                let size = raw.len() as u64;
                let aref = AttachmentRef::new(name, mime, blake3, size)
                    .map_err(|e| format!("--attach {spec:?}: {e}"))?;
                let body = aref.encode()?;
                blocks.push((BlockType::Attachment, body));

                // Write raw bytes to <attachments_dir>/<blake3-hex>.
                // Idempotent: the filename is the hash so re-writing the
                // same content is a no-op.
                if let Some(dir) = &attach_target_dir {
                    let dest = dir.join(blake3.hex());
                    fs::write(&dest, &raw)
                        .map_err(|e| format!("writing attachment blob {}: {e}", dest.display()))?;
                    eprintln!(
                        "  attached: {} ({} bytes, blake3={}) → {}",
                        name,
                        size,
                        blake3.hex(),
                        dest.display()
                    );
                }
            }

            if blocks.is_empty() {
                return Err(
                    "provide --input, at least one --add-block, or at least one --attach".into(),
                );
            }
            let doc = if let Some(p) = ml_dsa_key {
                let raw = fs::read_to_string(&p)?;
                let kj: serde_json::Value = serde_json::from_str(&raw)?;
                let sk_hex = kj
                    .get("sk")
                    .and_then(|v| v.as_str())
                    .ok_or("key JSON missing 'sk'")?;
                let pk_hex = kj
                    .get("pk")
                    .and_then(|v| v.as_str())
                    .ok_or("key JSON missing 'pk'")?;
                let sk = hex::decode(sk_hex)?;
                let pk = hex::decode(pk_hex)?;
                let signer = btp::crypto::MlDsa87Signer::from_keypair_bytes(&sk, &pk)?;
                Document::build(title, lang, &signer, blocks)?
            } else if let Some(p) = key {
                let key_bytes: [u8; 32] = fs::read(&p)?
                    .try_into()
                    .map_err(|_| "Ed25519 key file must be 32 bytes")?;
                let signer = ClassicalEd25519::from_bytes(key_bytes);
                Document::build(title, lang, &signer, blocks)?
            } else {
                return Err("provide either --key or --ml-dsa-key".into());
            };
            fs::write(&out, doc.encode()?)?;
            println!("wrote {} ({} block(s))", out.display(), doc.bodies.len());
            for (i, h) in doc.manifest.blocks.iter().enumerate() {
                println!(
                    "  block {i}: {:?}  digest={}  size={}",
                    h.kind, h.digest, h.size
                );
            }
        }
        Cmd::Doc(DocCmd::Verify { path }) => {
            let bytes = fs::read(&path)?;
            let doc = Document::decode(&bytes)?;
            doc.verify()?;
            println!("verified ✓");
            println!("  title:  {}", doc.manifest.title);
            println!("  lang:   {}", doc.manifest.lang);
            println!("  author: {}", doc.manifest.author.fingerprint());
            println!("  blocks: {}", doc.manifest.blocks.len());
            // SPEC-ATTACHMENTS-v0.7: machine-parsable attachment summary
            // lines, one per Attachment block. The HTTPS gateway parses
            // these to build download cards in render_html(). Format
            // is intentionally simple (tab-separated, no escaping needed
            // because name forbids tab) and stable across versions.
            for (hdr, body) in doc.manifest.blocks.iter().zip(doc.bodies.iter()) {
                if matches!(hdr.kind, BlockType::Attachment) {
                    let r = AttachmentRef::decode(body)?;
                    println!(
                        "  attachment\t{}\t{}\t{}\t{}",
                        r.blake3.hex(),
                        r.size,
                        r.mime,
                        r.name,
                    );
                }
            }
        }
        Cmd::Cap(CapCmd::Issue {
            root_id,
            root_key,
            path_prefix,
            expires_in_secs,
            out,
        }) => {
            let mut caveats: Vec<Caveat> = vec![];
            if let Some(prefix) = path_prefix {
                caveats.push(Caveat::PathPrefix { prefix });
            }
            if let Some(secs) = expires_in_secs {
                let now = btp::cap::now_unix();
                caveats.push(Caveat::Before {
                    unix_secs: now + secs,
                });
            }
            let cap = Capability::issue(root_id, &root_key, caveats)?;
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&cap, &mut buf)?;
            fs::write(&out, &buf)?;
            println!(
                "wrote capability to {} ({} bytes)",
                out.display(),
                buf.len()
            );
            println!("digest: {}", cap.digest()?);
        }
        Cmd::Cap(CapCmd::Verify {
            cap,
            root_key,
            path,
            audience,
        }) => {
            let bytes = fs::read(&cap)?;
            let cap: Capability = ciborium::de::from_reader(bytes.as_slice())?;
            let root_id_owned = cap.root_id.clone();
            let keys = move |id: &str| -> Option<[u8; 32]> {
                (id == root_id_owned.as_str()).then_some(root_key)
            };
            let v = CapVerifier { root_keys: &keys };
            let ctx = ReqCtx {
                method: 1,
                path: &path,
                audience: &audience,
                now_unix_secs: btp::cap::now_unix(),
            };
            v.verify(&cap, &ctx)?;
            println!("capability verified ✓");
            for c in &cap.caveats {
                println!("  caveat: {c:?}");
            }
        }
        Cmd::Echo => {
            let (client_t, server_t) = Loopback::pair();
            let handler: HandlerFn = Box::new(|path: &str| {
                if path == "/" {
                    Ok((
                        "text/markdown".to_string(),
                        b"# Welcome to BTP\n\nThis is the post-quantum web.\n".to_vec(),
                    ))
                } else {
                    Err(btp::frame::Status::NotFound)
                }
            });
            let server = Server::new(server_t, handler);
            let h = std::thread::spawn(move || server.serve_once().unwrap());
            let client = Client::new(client_t);
            let resp = client.get("/", None)?;
            println!("status:  {:?}", resp.status);
            println!("type:    {:?}", resp.content_type);
            println!(
                "digest:  {}",
                resp.content_digest
                    .map(|d| d.to_string())
                    .unwrap_or_default()
            );
            println!("---");
            println!("{}", String::from_utf8_lossy(&resp.body));
            h.join().unwrap();
        }
        Cmd::Fetch { url, pq, trust } => {
            // Strict btp:// parsing — rejects userinfo, fragments, control
            // chars, path traversal, out-of-range ports. See btp::url.
            let parsed = btp::url::parse(&url).map_err(|e| format!("url: {e}"))?;
            let authority = parsed.authority();
            let path = parsed.path.clone();

            // Resolve authority: the strict parser always returns an
            // explicit port, but we still consult BTP_HOSTS to obtain the
            // expected fingerprint for the host when one is configured.
            let host = &parsed.host;
            let resolver_lookup = (!parsed.ipv6).then(load_hosts_resolver).transpose()?;
            let expected_fpr = resolver_lookup
                .as_ref()
                .and_then(|r| r.resolve(host).ok())
                .map(|ep| {
                    eprintln!("authority {authority}; hosts-pinned fpr {}", ep.fingerprint);
                    ep.fingerprint
                });
            let dial_authority = authority;

            let resp = if pq {
                eprintln!("using PQ transport (ML-KEM-1024 + ChaCha20-Poly1305)");
                let t = btp::pqtransport::PqTransport::connect(&dial_authority)
                    .map_err(|e| format!("pq connect {dial_authority}: {e}"))?;
                Client::new(t).get(&path, None)?
            } else {
                let t = TcpTransport::connect(&dial_authority)
                    .map_err(|e| format!("connect {dial_authority}: {e}"))?;
                Client::new(t).get(&path, None)?
            };

            // If a --trust bundle was supplied, load it and require the
            // response body to be a .btp doc whose author is anchored.
            if let Some(bundle_path) = trust {
                let s = fs::read_to_string(&bundle_path)
                    .map_err(|e| format!("read {}: {e}", bundle_path.display()))?;
                let anchors: Vec<btp::trust::OriginAnchor> =
                    serde_json::from_str(&s).map_err(|e| format!("parse trust bundle: {e}"))?;
                let doc = Document::decode(&resp.body)
                    .map_err(|e| format!("trust: response is not a .btp doc: {e}"))?;
                doc.verify().map_err(|e| format!("trust: signature: {e}"))?;
                let author_fpr = doc.manifest.author.fingerprint();
                let matched = anchors.iter().any(|a| {
                    let pk = btp::crypto::PublicKey {
                        suite: btp::crypto::Suite::MlDsa87,
                        bytes: a.entry.pk.clone(),
                    };
                    pk.fingerprint() == author_fpr
                });
                if !matched {
                    return Err(format!("trust: author {author_fpr} not in bundle").into());
                }
                eprintln!("trust: ✓ author {} anchored", author_fpr);
            }

            // If DNS gave us an expected fingerprint, verify the served body
            // is a .btp document whose author matches. Without this binding
            // an attacker controlling the network can substitute any signed
            // doc; with it, mismatch is a hard error.
            if let Some(want) = expected_fpr {
                match Document::decode(&resp.body) {
                    Ok(doc) => {
                        let got = doc.manifest.author.fingerprint();
                        if got != want {
                            return Err(format!(
                                "dns: fingerprint mismatch — want {want}, got {got}"
                            )
                            .into());
                        }
                        doc.verify().map_err(|e| format!("signature: {e}"))?;
                        eprintln!("dns binding: ✓ author fingerprint matches RR");
                    }
                    Err(_) => eprintln!(
                        "warning: response is not a .btp document; dns binding not enforced"
                    ),
                }
            }

            eprintln!("status:  {:?}", resp.status);
            eprintln!("type:    {:?}", resp.content_type);
            eprintln!(
                "digest:  {}",
                resp.content_digest
                    .map(|d| d.to_string())
                    .unwrap_or_default()
            );
            eprintln!("bytes:   {}", resp.body.len());
            eprintln!("---");
            use std::io::Write;
            std::io::stdout().write_all(&resp.body)?;
        }
        Cmd::Trust(TrustCmd::Show { bundle }) => {
            let s = fs::read_to_string(&bundle)?;
            let v: serde_json::Value = serde_json::from_str(&s)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Cmd::Trust(TrustCmd::List { bundle }) => {
            let s = fs::read_to_string(&bundle)?;
            let anchors: Vec<btp::trust::OriginAnchor> = serde_json::from_str(&s)?;
            for a in &anchors {
                let pk = btp::crypto::PublicKey {
                    suite: btp::crypto::Suite::MlDsa87,
                    bytes: a.entry.pk.clone(),
                };
                println!(
                    "{}  origin={}  tree_size={}",
                    pk.fingerprint(),
                    a.entry.origin,
                    a.witnessed_sth.sth.tree_size
                );
            }
            if anchors.is_empty() {
                println!("(empty bundle)");
            }
        }
        Cmd::Trust(TrustCmd::FetchAnchor {
            operator,
            witnesses,
            origin,
            threshold,
            out,
        }) => {
            if witnesses.is_empty() {
                return Err("trust fetch-anchor: at least one --witness is required".into());
            }
            let threshold = threshold.unwrap_or(witnesses.len());
            if threshold > witnesses.len() {
                return Err(format!(
                    "trust fetch-anchor: threshold {threshold} exceeds witness count {}",
                    witnesses.len()
                )
                .into());
            }
            eprintln!(
                "trust: fetching anchor for {origin} from {operator} with {} witness(es), threshold {threshold}",
                witnesses.len()
            );
            // Build a small tokio runtime just for this call. The CLI is
            // otherwise synchronous; we don't want to infect the whole
            // binary with async.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("trust: tokio runtime: {e}"))?;
            let anchor = rt.block_on(async move {
                let op = btp_bundle::OperatorClient::new(operator)
                    .map_err(|e| format!("operator client: {e}"))?;
                let mut ws = Vec::with_capacity(witnesses.len());
                for w in witnesses {
                    ws.push(
                        btp_bundle::WitnessClient::new(w)
                            .map_err(|e| format!("witness client: {e}"))?,
                    );
                }
                btp_bundle::AnchorBuilder::new(op)
                    .with_witnesses(ws)
                    .with_threshold(threshold)
                    .build(&origin)
                    .await
                    .map_err(|e| format!("build anchor: {e}"))
            })?;
            let pk = btp::crypto::PublicKey {
                suite: btp::crypto::Suite::MlDsa87,
                bytes: anchor.entry.pk.clone(),
            };
            eprintln!(
                "trust: ✓ anchor for origin={} fpr={} tree_size={} cosigs={}",
                anchor.entry.origin,
                pk.fingerprint(),
                anchor.witnessed_sth.sth.tree_size,
                anchor.witnessed_sth.cosigs.len(),
            );
            let bundle = vec![anchor];
            fs::write(&out, serde_json::to_string_pretty(&bundle)?)?;
            eprintln!("trust: wrote {} ({} anchor)", out.display(), bundle.len());
        }
        Cmd::Trust(TrustCmd::SubmitOrigin {
            operator,
            origin,
            key,
        }) => {
            let raw = fs::read_to_string(&key)?;
            let kj: serde_json::Value = serde_json::from_str(&raw)?;
            let sk_hex = kj
                .get("sk")
                .and_then(|v| v.as_str())
                .ok_or("key JSON missing 'sk' field")?;
            let pk_hex = kj
                .get("pk")
                .and_then(|v| v.as_str())
                .ok_or("key JSON missing 'pk' field")?;
            let sk_bytes = hex::decode(sk_hex)?;
            let pk_bytes = hex::decode(pk_hex)?;
            let signer = btp::crypto::MlDsa87Signer::from_keypair_bytes(&sk_bytes, &pk_bytes)?;
            use btp::crypto::Signer;
            let pk = signer.public_key();
            let submission_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // Canonical CBOR over (origin, pk, submission_time).
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&(&origin, &pk, submission_time), &mut buf)?;
            let self_sig = signer.sign(&buf);
            let body = serde_json::json!({
                "origin": origin,
                "pk": hex::encode(&pk.bytes),
                "self_sig": hex::encode(&self_sig.bytes),
                "submission_time": submission_time,
            });
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let url = format!("{}/v1/log/submit", operator.trim_end_matches('/'));
            let resp: serde_json::Value = rt
                .block_on(async {
                    reqwest::Client::new()
                        .post(&url)
                        .json(&body)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await
                })
                .map_err(|e: reqwest::Error| format!("submit: {e}"))?;
            eprintln!(
                "trust: ✓ submitted origin={} fpr={}",
                origin,
                pk.fingerprint()
            );
            eprintln!(
                "trust:   assigned index = {}",
                resp.get("index").map(|v| v.to_string()).unwrap_or_default()
            );
            if let Some(sth) = resp.get("sth") {
                eprintln!(
                    "trust:   resulting STH tree_size = {}",
                    sth.get("tree_size")
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                );
            }
        }
        Cmd::Trust(TrustCmd::ShowCwm) => {
            let src = btp::cwm::embedded_source();
            if src.is_empty() {
                eprintln!("trust: no CWM embedded in this binary.");
                eprintln!("trust: build with BTP_CWM_PATH=/path/to/cwm.cbor to embed one.");
                return Ok(());
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            match btp::cwm::embedded(now) {
                Ok(Some(m)) => {
                    println!("CWM source:          {src}");
                    println!("Format version:      {}", m.format_version);
                    println!("Built (unix):        {}", m.built_unix);
                    println!("Expires (unix):      {}", m.expiry_unix);
                    println!("Witness threshold:   {}", m.witness_threshold);
                    println!("Super-witness thr.:  {}", m.super_witness_threshold);
                    println!("Entries ({}):", m.entries.len());
                    for e in &m.entries {
                        let role = match e.role {
                            0x01 => "sth_cosigner",
                            0x02 => "super_witness",
                            0x03 => "both",
                            _ => "?",
                        };
                        println!(
                            "  {}  {:30}  jurisdiction={}  role={}  not_after={}",
                            e.pk.fingerprint(),
                            e.name,
                            e.jurisdiction,
                            role,
                            e.not_after,
                        );
                    }
                }
                Ok(None) => unreachable!("source non-empty but no CWM decoded"),
                Err(e) => {
                    eprintln!("trust: embedded CWM is invalid: {e}");
                    return Err(format!("{e}").into());
                }
            }
        }
        Cmd::Conformance {
            suite,
            report,
            name,
            version,
        } => {
            let suite = suite.unwrap_or_else(default_suite_path);
            let version = version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
            let summary = conformance::run(&suite, &name, &version, report.as_deref())?;
            // Exit nonzero if any MUST failed or any vector was UNSUPPORTED.
            if !summary.certified() {
                eprintln!();
                eprintln!("CONFORMANCE FAIL — see report for per-vector details");
                std::process::exit(1);
            }
            println!();
            println!(
                "CONFORMANCE PASS — {} MUST-level vectors",
                summary.must_pass
            );
        }
    }
    Ok(())
}

/// Locate the conformance suite. Tries, in order:
/// 1. `$CARGO_MANIFEST_DIR/../btp/tests/conformance` (running from
///    workspace via `cargo run`)
/// 2. `./tests/conformance` (running from inside crates/btp)
/// 3. `./crates/btp/tests/conformance` (running from workspace root)
fn default_suite_path() -> std::path::PathBuf {
    let candidates = [
        // From workspace root.
        std::path::PathBuf::from("crates/btp/tests/conformance"),
        // From crates/btp itself.
        std::path::PathBuf::from("tests/conformance"),
        // From crates/btp-cli during `cargo run`.
        std::path::PathBuf::from("../btp/tests/conformance"),
    ];
    for c in candidates {
        if c.is_dir() {
            return c;
        }
    }
    // Last resort — assume workspace root layout. The runner will error
    // cleanly if it isn't there.
    std::path::PathBuf::from("crates/btp/tests/conformance")
}
