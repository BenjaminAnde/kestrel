#![forbid(unsafe_code)]

//! Regression tests for unauthenticated UDP forgery (A-003/A-004 in v1.1).

use std::net::SocketAddr;
use std::time::Duration;

use bytes::BytesMut;
use kestrel_crypto::{HandshakeInput, KemKeySet, KemKeypair, Session, client_finish, client_offer, server_accept, server_offer};
use kestrel_transport::{ClientTransport, FLAG_PROBE, HEADER_LEN, RecvEvent, ServerTransport, UdpHeader, apply_mask, header_key, header_mask, key_hint, write_header};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("unexpected error: {e:?}"),
    }
}

fn pair() -> (Session, Session) {
    let kp = KemKeypair::generate();
    let offer = ok(client_offer(&kp.ek));
    let acc = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
    (ok(client_finish(offer, &acc.x_pk, &[], &[])), acc.session)
}

fn addr(s: &str) -> SocketAddr {
    match s.parse() {
        Ok(v) => v,
        Err(e) => panic!("bad addr: {e}"),
    }
}

fn forged(flags: u8, cid: u64, seq: u64, payload: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0u8; HEADER_LEN];
    let _ = write_header(&mut out, UdpHeader { flags, conn_id: cid, seq });
    out.extend_from_slice(payload);
    let mask = header_mask(key, out.get(HEADER_LEN..).unwrap_or_default());
    apply_mask(out.get_mut(..HEADER_LEN).unwrap_or_default(), &mask);
    let mut wire = key_hint(key).to_vec();
    wire.extend_from_slice(&out);
    wire
}

#[tokio::test]
async fn forged_replay_seq_does_not_poison_the_session() {
    let (client_s, server_s) = pair();
    let srv = ok(ServerTransport::new(addr("127.0.0.1:0")));
    let srv_addr = ok(srv.socket().local_addr());
    let cid = 0xC0FFEEu64;
    let hkey = header_key(client_s.master_secret());
    let _ = srv.register(cid, srv_addr, server_s);
    let mut client = ok(ClientTransport::new(addr("127.0.0.1:0"), srv_addr, srv_addr, cid, client_s, None));

    ok(client.send(b"legit").await);
    let mut buf = BytesMut::with_capacity(2048);
    let (n, from) = ok(srv.recv_from(&mut buf).await);
    let raw = match buf.get(..n).map(|v| v.to_vec()) {
        Some(v) => v,
        None => panic!("short"),
    };
    assert!(ok(srv.handle_datagram(&raw, from)).is_some());

    // Unauthenticated seq=u64::MAX with a garbage tag must fail AEAD and leave
    // the replay window untouched (A-004).
    let attack = forged(0, cid, u64::MAX, &[0xA5u8; 16], &hkey);
    assert!(srv.handle_datagram(&attack, from).is_err());

    ok(client.send(b"after").await);
    let (n, from) = ok(srv.recv_from(&mut buf).await);
    let raw = match buf.get(..n).map(|v| v.to_vec()) {
        Some(v) => v,
        None => panic!("short"),
    };
    let out = ok(srv.handle_datagram(&raw, from));
    assert_eq!(out.map(|v| v.2), Some(b"after".to_vec()));
}

#[tokio::test]
async fn pong_in_tcp_fallback_restores_udp_without_blocking() {
    let (client_s, server_s) = pair();
    let srv = ok(ServerTransport::new(addr("127.0.0.1:0")));
    let srv_addr = ok(srv.socket().local_addr());
    let cid = 0x5152u64;
    let _ = srv.register(cid, srv_addr, server_s);
    let mut c = ok(ClientTransport::new(addr("127.0.0.1:0"), srv_addr, srv_addr, cid, client_s, None));
    c.set_verbose(true);
    let listener = ok(TcpListener::bind(addr("127.0.0.1:0")).await);
    let stream = ok(TcpStream::connect(ok(listener.local_addr())).await);
    let (peer, _) = ok(listener.accept().await);
    let (r, w) = stream.into_split();
    c.install_tcp_fallback(r, w);
    let _peer = peer;
    assert!(!c.failback_done());

    let old_port = c.probe_source_port();
    c.rebind_primary_socket();
    assert_ne!(c.probe_source_port(), old_port, "rebind must be visible via the shared cell");
    let stable_port = c.probe_source_port();
    ok(c.send_probes().await);
    assert_eq!(c.probe_source_port(), stable_port, "probe source port changed");
    let mut buf = BytesMut::with_capacity(2048);
    let (n, from) = ok(srv.recv_from(&mut buf).await);
    assert_eq!(from.port(), c.probe_source_port(), "probe source port differs from client log");
    let raw = match buf.get(..n).map(|v| v.to_vec()) {
        Some(v) => v,
        None => panic!("short"),
    };
    let hdr = match srv.check_probe(&raw) {
        Some(v) => v,
        None => panic!("probe rejected"),
    };
    ok(srv.reply_probe(hdr, from).await);

    let mut sentinel = false;
    for _ in 0..8 {
        if let Some(Ok(RecvEvent::Pong)) = c.recv_once().await {
            sentinel = true;
            break;
        }
        if c.failback_done() {
            break;
        }
    }
    assert!(sentinel, "main loop never saw the Pong");
    assert!(c.failback_done(), "client stayed in TCP_FALLBACK");
}

#[tokio::test]
async fn forged_probe_is_never_answered() {
    for masked in [true, false] {
        let (_client_s, server_s) = pair();
        let srv = ok(ServerTransport::new(addr("127.0.0.1:0")));
        let srv_addr = ok(srv.socket().local_addr());
        let cid = 0x5150u64;
        let hkey = header_key(server_s.master_secret());
        let _ = srv.register(cid, srv_addr, server_s);

        let attacker = ok(UdpSocket::bind(addr("127.0.0.1:0")).await);
        let from = ok(attacker.local_addr());
        let mut wire = vec![0u8; HEADER_LEN];
        let _ = write_header(&mut wire, UdpHeader { flags: FLAG_PROBE, conn_id: cid, seq: 1 });
        wire.extend_from_slice(&[0u8; 16]);
        if masked {
            let mask = header_mask(&hkey, wire.get(HEADER_LEN..).unwrap_or_default());
            apply_mask(wire.get_mut(..HEADER_LEN).unwrap_or_default(), &mask);
        }
        ok(attacker.send_to(&wire, srv_addr).await);

        let mut buf = BytesMut::with_capacity(2048);
        let (n, _) = ok(srv.recv_from(&mut buf).await);
        let raw = match buf.get(..n).map(|v| v.to_vec()) {
            Some(v) => v,
            None => panic!("short"),
        };
        // Same responder path as kestreld: check first, then reply.
        let mut replied = false;
        if let Some(h) = srv.check_probe(&raw) {
            ok(srv.reply_probe(h, from).await);
            replied = true;
        }
        assert!(!replied, "unauthenticated probe was accepted (masked={masked})");
        let mut sink = [0u8; 64];
        assert!(tokio::time::timeout(Duration::from_millis(120), attacker.recv_from(&mut sink)).await.is_err());
    }
}
