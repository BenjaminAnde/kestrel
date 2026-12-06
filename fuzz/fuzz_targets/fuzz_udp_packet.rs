#![no_main]

use kestrel_transport::{parse_header, FecDecoder, ServerTransport};
use kestrel_tun::extract_addrs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_header(data);
    let _ = ServerTransport::is_probe(data, &[0u8; 32]);
    let _ = extract_addrs(data);
    let mut dec = FecDecoder::default();
    let seq = data.first().copied().unwrap_or(0) as u64;
    let _ = dec.on_data(seq, data);
    let mut lens = [0u16; 8];
    for (i, l) in lens.iter_mut().enumerate() {
        *l = u16::from_be_bytes([
            data.get(i * 2).copied().unwrap_or(0),
            data.get(i * 2 + 1).copied().unwrap_or(0),
        ]);
    }
    let _ = dec.on_fec(seq, lens, data);
});
