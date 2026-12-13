#![no_main]
#![forbid(unsafe_code)]
use kestrel_stealth::{session_id_hash, ClientHelloInfo, ReplayFilter};

libfuzzer_sys::fuzz_target!(|ops: &[u8]| tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("runtime").block_on(async {
    let (filter, quotas) = (ReplayFilter::default(), Default::default());
    let mut hello = ClientHelloInfo { x_pk: [0; 32], kem_ct: vec![], session_id: [0; 32], sni: String::new(), ek_id: None, client_id: [0; 4] };
    for &op in ops.iter().take(16) {
        tokio::time::advance(std::time::Duration::from_secs([0, 44, 45, 90][usize::from(op >> 6)])).await;
        // Exercise admission and Bloom insertion independently, including rejected attempts.
        for i in 0u32..[1, 64, 65, 2100][usize::from((op >> 4) & 3)] {
            hello.client_id = (u32::from(op & 15) + i / 65).to_be_bytes();
            hello.session_id[..8].copy_from_slice(&[hello.client_id, i.to_be_bytes()].concat());
            let hash = session_id_hash(&hello);
            let allowed = filter.allow_client(hello.client_id, &quotas);
            // A fresh generation fits exactly 32 complete clients (64 admissions + one rejection each).
            if op >= 128 {
                assert_eq!(allowed, i < 32 * 65 && i % 65 < 64 && !filter.budget_exhausted());
            }
            assert_eq!(!filter.seen(hash) && !filter.budget_exhausted(), filter.insert_if_new(hash));
            assert!(!filter.insert_if_new(hash));
        }
    }
}));
