#![no_main]
#![forbid(unsafe_code)]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|d: &[u8]| { let _ = kestrel_stealth::unwrap_app_data(d); let _ = kestrel_crypto::rekey_aad(d.first().copied().unwrap_or(0) as u64, d.len() as u64); });
