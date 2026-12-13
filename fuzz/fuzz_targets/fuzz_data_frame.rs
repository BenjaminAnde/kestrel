#![no_main]
#![forbid(unsafe_code)]

use bytes::BytesMut;
use kestrel_crypto::{open, Cipher};
use kestrel_transport::{data_aad, header_mask, parse_header, UdpHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_header(data);
    let _ = data_aad(UdpHeader { flags: 0, conn_id: 0, seq: 0 });
    let key = [7u8; 32];
    let _ = header_mask(&key, data);
    if let Ok(cipher) = Cipher::new(&key) {
        let mut raw = BytesMut::from(data);
        let _ = open(&cipher, &[0u8; 16], 0, b"aad", &mut raw);
    }
});
