#![no_main]
//! Fuzz the .btp document decoder.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(doc) = btp::doc::Document::decode(data) {
        // If decode succeeds, verify must not panic either (it can fail).
        let _ = doc.verify();
    }
});
