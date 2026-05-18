#![no_main]
//! Fuzz the capability CBOR decoder. Attacker-controlled cap bytes must
//! never crash the verifier.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let res: std::result::Result<btp::cap::Capability, _> = ciborium::de::from_reader(data);
    if let Ok(cap) = res {
        // Try to verify it under a fixed (wrong) key. Must not panic.
        let keys = |_id: &str| Some([0u8; 32]);
        let v = btp::cap::CapVerifier { root_keys: &keys };
        let ctx = btp::cap::ReqCtx {
            method: 1,
            path: "/",
            audience: "",
            now_unix_secs: 1_700_000_000,
        };
        let _ = v.verify(&cap, &ctx);
    }
});
