#![no_main]
#![forbid(unsafe_code)]
use kestrel_crypto::{session_pair, REKEY_MAGIC, REKEY_THRESHOLD};
use kestrel_transport::{frame_parts, Epoch, FLAG_REKEY_ACK};

libfuzzer_sys::fuzz_target!(|ops: &[u8]| tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("runtime").block_on(async {
    let (client, server) = session_pair().expect("sessions");
    let mut peers = [client, server].map(|s| (Epoch::new(&s).expect("epoch"), std::sync::Mutex::new(s)));
    // Retain both directions and both frame types for collisions, delayed delivery and duplicates.
    let mut frames = [const { Vec::new() }; 4];
    for &op in ops.iter().take(128) {
        tokio::time::advance(std::time::Duration::from_millis([0, 100, 3001, 31000][usize::from(op >> 6)])).await;
        let i = usize::from(op & 1);
        let (epoch, session) = &mut peers[i];
        if op & 2 == 0 {
            if op & 4 == 0 {
                session.lock().expect("session").set_tx_seq(REKEY_THRESHOLD);
            }
            if let Ok(Some((request, _))) = epoch.poll(session, 7) {
                assert_eq!(request[0], REKEY_MAGIC);
                frames[1 - i] = request;
            }
        } else if let Some((h, ct)) = frame_parts(&frames[i + usize::from(op & 4) / 2]) {
            if let Ok(Some(ack)) = epoch.control(session, h, ct, false) {
                assert_eq!(ack[0], FLAG_REKEY_ACK);
                frames[3 - i] = ack;
            }
        }
    }
}));
