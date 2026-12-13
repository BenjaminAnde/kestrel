#![no_main]
#![forbid(unsafe_code)]

use kestrel_stealth::{inspect_first_bytes, parse_client_hello, parse_server_hello, ReplayCache};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = (parse_client_hello(data), parse_server_hello(data), inspect_first_bytes(data, &kestrel_stealth::stealth_key(&[0; 32]), &ReplayCache::default(), 1_700_000_000));
});
