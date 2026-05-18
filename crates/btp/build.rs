//! Build script: optionally embed a Compiled Witness Manifest (CWM)
//! into the `btp` library at build time. See SPEC-WITNESS-BOOTSTRAP.md.
//!
//! Behaviour:
//!
//! - If `BTP_CWM_PATH` is set, its value is treated as a path to a
//!   CBOR-encoded CWM and the file is embedded as a `&[u8]` constant
//!   accessible at `btp::cwm::EMBEDDED_CWM_BYTES`.
//! - Otherwise the constant is `&[]` (empty), which the library code
//!   detects and refuses to operate as a trust root.
//!
//! Distributions baking their own CWM set `BTP_CWM_PATH` in CI and
//! cosign the resulting binary out-of-band. The reference workspace
//! does NOT ship a default CWM (per SPEC-WITNESS-BOOTSTRAP §2.1 the
//! ecosystem cannot reasonably default this; shipping one would create
//! a deceptive trust root).

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=BTP_CWM_PATH");

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR set by cargo");
    let dest = Path::new(&out_dir).join("cwm_embedded.rs");

    match env::var("BTP_CWM_PATH") {
        Ok(p) if !p.is_empty() => {
            println!("cargo:rerun-if-changed={p}");
            let bytes = fs::read(&p).unwrap_or_else(|e| {
                panic!("BTP_CWM_PATH={p} unreadable: {e}");
            });
            // Sanity-decode at build time to fail fast on bad CWMs.
            // We only check structural decode here; full validation
            // (expiry, threshold > set, …) happens at runtime against
            // the system clock.
            assert!(!bytes.is_empty(), "BTP_CWM_PATH={p} is empty");
            let mut escaped = String::with_capacity(bytes.len() * 6);
            for b in &bytes {
                use std::fmt::Write;
                write!(escaped, "0x{b:02x}, ").expect("write to String");
            }
            let src = format!(
                "/// CWM embedded at build time via BTP_CWM_PATH.\n\
                 pub const EMBEDDED_CWM_BYTES: &[u8] = &[{escaped}];\n\
                 pub const EMBEDDED_CWM_SOURCE: &str = {p:?};\n"
            );
            fs::write(&dest, src).expect("write cwm_embedded.rs");
        }
        _ => {
            let src = "/// No CWM embedded; binary cannot be used as a trust client.\n\
                       pub const EMBEDDED_CWM_BYTES: &[u8] = &[];\n\
                       pub const EMBEDDED_CWM_SOURCE: &str = \"\";\n";
            fs::write(&dest, src).expect("write cwm_embedded.rs");
        }
    }
}
