#![no_main]
#![forbid(unsafe_code)]
use kestrel_crypto::{alloc, session_pair, HEADROOM};
use kestrel_transport::{migrate_aad, migration_proof, parse_tcp_message, write_migration_frame, ServerTransport, TcpMsg};

libfuzzer_sys::fuzz_target!(|input: (u64, u64, &[u8])| tokio::runtime::Builder::new_current_thread().enable_io().build().expect("runtime").block_on(async {
    let (old, new, ops) = input;
    let addr = ([127, 0, 0, 1], 0).into();
    let srv = ServerTransport::new(addr).expect("bind");
    let [(owner, prior), (mut client, peer)] = [(); 2].map(|_| session_pair().expect("sessions"));
    srv.register(old, addr, prior).expect("register");
    assert_eq!(srv.register(new, addr, peer).is_ok(), old != new);
    for &op in ops.iter().take(32) {
        let (seq, mut body, mut wire) = (client.tx_seq(), alloc(24), Vec::new());
        body[HEADROOM..].copy_from_slice(&[old.to_be_bytes().as_slice(), &migration_proof(owner.master_secret(), old, new, seq)].concat());
        // Mutate the proof before sealing and independently vary the clear old ID.
        body[HEADROOM + 8 + usize::from(op & 15)] ^= op >> 5;
        client.seal(&migrate_aad(old, new, seq), &mut body).expect("seal");
        write_migration_frame(&mut wire, old ^ u64::from(op & 16), new, seq, &body[HEADROOM..]).await.expect("0x4D");
        let Some(TcpMsg::Migration(a, b, n, ct)) = parse_tcp_message(wire.as_slice().into()) else { panic!("migration frame") };
        let verify = || srv.verify_migration(a, b, n, &ct, std::time::Duration::from_secs(180));
        assert_eq!((verify().is_ok(), verify().is_ok()), (old != new && op < 16, false));
    }
}));
