#![no_main]
#![forbid(unsafe_code)]
libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let _ = (kestrel_transport::parse_header(d), kestrel_transport::ServerTransport::is_probe(d, &[0; 32]), kestrel_tun::extract_addrs(d));
    let s = d.first().copied().unwrap_or(0) as u64;
    let mut x = kestrel_transport::FecDecoder::default();
    let _ = x.on_data(s, d);
    if let Some(f) = kestrel_transport::FecEncoder::default().push(s, d) {
        let _ = x.on_fec(s, [d.len() as u16; 8], &f);
    }
    x.prune(s.saturating_sub(4096));
});
