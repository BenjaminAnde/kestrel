#![no_main]
#![forbid(unsafe_code)]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|d: &[u8]| { let mut b = bytes::BytesMut::from(d); let c = kestrel_crypto::Cipher::new(&[7; 32]).unwrap_or_else(|_| unreachable!()); let _ = kestrel_crypto::open(&c, &[0; 16], d.first().copied().unwrap_or(0) as u64, b"", &mut b); let _ = kestrel_crypto::rekey_aad(0, b.len() as u64); });
