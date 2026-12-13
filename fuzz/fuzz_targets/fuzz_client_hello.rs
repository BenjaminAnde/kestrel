#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use kestrel_stealth::{
    inspect_first_bytes, parse_client_hello, parse_server_hello, ReplayCache,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_client_hello(data);
    let _ = parse_server_hello(data);
    let secret = kestrel_stealth::stealth_key(&[0u8; 32]);
    let cache = ReplayCache::default();
    let _ = inspect_first_bytes(data, &secret, &cache, 1_700_000_000);
});
