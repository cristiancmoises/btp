#![no_main]
//! Fuzz the BTP DNS RDATA decoder. Decoder must never panic on
//! arbitrary attacker bytes; it returns Result, never aborts.
//! Also: if decode succeeds, re-encoding the result must round-trip
//! to the same bytes (canonical encoding).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ep) = btp::dns::decode_rdata(data) {
        // Round-trip: encoding the decoded endpoint must produce the
        // same bytes back. If not, the decoder accepts ambiguous
        // inputs and the canonical-encoding property is broken.
        if let Ok(reenc) = btp::dns::encode_rdata(&ep) {
            assert_eq!(reenc.as_slice(), data,
                "dns: decode→encode not canonical");
        }
    }
});
