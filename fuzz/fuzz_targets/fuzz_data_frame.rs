#![no_main]

use bytes::BytesMut;
use kestrel_crypto::{open, Cipher};
use kestrel_stealth::{frame_packet, parse_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_frame(data);
    let mut b = BytesMut::from(data);
    let _ = frame_packet(&mut b, 0, Some(900 + (data.len() % 480)));
    let _ = parse_frame(&b);
    if let Ok(cipher) = Cipher::new(&[7u8; 32]) {
        let mut raw = BytesMut::from(data);
        let _ = open(&cipher, &[0u8; 16], 0, b"aad", &mut raw);
    }
});
