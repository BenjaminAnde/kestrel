#![no_main]
#![forbid(unsafe_code)]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|d: &[u8]| { let _ = kestrel_transport::parse_header(d); let _ = kestrel_transport::ServerTransport::is_probe(d, &[0; 32]); let _ = kestrel_tun::extract_addrs(d); let s = d.first().copied().unwrap_or(0) as u64; let mut x = kestrel_transport::FecDecoder::default(); let _ = x.on_data(s, d); let mut e = kestrel_transport::FecEncoder::default(); if let Some(f) = e.push(s, d) { let _ = x.on_fec(s, [d.len() as u16; 8], &f); } x.prune(s.saturating_sub(4096)); });
