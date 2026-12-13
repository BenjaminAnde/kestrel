#![no_main]
#![forbid(unsafe_code)]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|d: &[u8]| { let s = d.first().copied().unwrap_or(0) as u64; let mut e = kestrel_transport::FecEncoder::default(); let mut x = kestrel_transport::FecDecoder::default(); if let Some(f) = e.push(s, d) { let _ = x.on_data(s, d); let _ = x.on_fec(s, [d.len() as u16; 8], &f); } x.prune(s.saturating_sub(4096)); });
