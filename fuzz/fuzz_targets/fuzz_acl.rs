#![no_main]
#![forbid(unsafe_code)]
libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let mut t = kestrel_tun::AllowedIps::new();
    if let Ok(s) = std::str::from_utf8(d) {
        let _ = t.add(s, 1);
    }
    if let Some((a, _)) = kestrel_tun::extract_addrs(d) {
        let _ = t.longest_match(a);
    }
});
