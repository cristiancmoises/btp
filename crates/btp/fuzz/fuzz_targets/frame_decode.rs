#![no_main]
//! Fuzz the BTP frame decoder. The decoder must never panic on arbitrary
//! attacker bytes; it returns Result, never aborts.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = btp::frame::Frame::decode(data);
});
