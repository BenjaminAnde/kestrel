#![no_main]
#![forbid(unsafe_code)]
libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let (s, mut x) = (d.first().copied().unwrap_or(0) as u64, kestrel_transport::FecDecoder::default());
    if let Some(f) = kestrel_transport::FecEncoder::default().push(s, d) {
        let _ = x.on_data(s, d);
        let _ = x.on_fec(s, [d.len() as u16; 8], &f);
    }
    x.prune(s.saturating_sub(4096));
});
