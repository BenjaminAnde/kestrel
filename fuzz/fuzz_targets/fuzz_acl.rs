#![no_main]
#![forbid(unsafe_code)]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|d: &[u8]| { let _ = kestrel_tun::extract_addrs(d); let mut t = kestrel_tun::AllowedIps::new(); if let Ok(s) = std::str::from_utf8(d) { let _ = t.add(s, 1); } if let Some((a, _)) = kestrel_tun::extract_addrs(d) { let _ = t.longest_match(a); } });
