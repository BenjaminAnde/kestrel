#![no_main]
#![forbid(unsafe_code)]
use kestrel_transport::{FecDecoder, MAX_FEC_BYTES_PER_PEER, MAX_FEC_GROUPS, UDP_BUFFER_LEN as N};

libfuzzer_sys::fuzz_target!(|ops: &[u8]| {
    let mut dec = FecDecoder::default();
    // Eight aligned sequence bytes XOR to zero. Replacing slot zero gives parity 0xff ^ base.
    let data = |seq: u64| [if seq % 8 == 0 { 0xff } else { seq as u8 }; N];
    if ops.first().is_some_and(|op| op & 128 != 0) {
        for seq in 0..128 {
            dec.on_data(seq, &data(seq));
        }
        assert_eq!(dec.buffered_bytes(), MAX_FEC_BYTES_PER_PEER);
    }
    for &op in ops.iter().take(512) {
        let base = u64::from(op & 0x78);
        let recovered = if op < 128 { dec.on_data(op.into(), &data(op.into())) } else { dec.on_fec(base, [N as u16; 8], &[0xff ^ base as u8; N]) };
        assert!(dec.buffered_bytes() <= MAX_FEC_BYTES_PER_PEER && dec.len() <= MAX_FEC_GROUPS);
        if let Some((seq, bytes)) = recovered {
            assert_eq!((seq & !7, bytes.as_slice()), (base, data(seq).as_slice()));
            dec.confirm(base);
        }
    }
});
