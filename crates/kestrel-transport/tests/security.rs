#![forbid(unsafe_code)]

//! Regression tests for unauthenticated UDP forgery.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::BytesMut;
use kestrel_crypto::{HandshakeInput, KemKeySet, KemKeypair, Session, client_finish, client_offer, server_accept, server_offer};
use kestrel_transport::{ClientTransport, FLAG_PROBE, HEADER_LEN, RecvEvent, ServerTransport, UdpHeader, apply_mask, header_key, header_mask, key_hint, write_header};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("unexpected error: {e:?}"))
}

async fn datagram(srv: &ServerTransport) -> (BytesMut, SocketAddr) {
    let mut buf = BytesMut::new();
    let (_, from) = ok(ok(tokio::time::timeout(Duration::from_secs(2), srv.recv_from(&mut buf)).await));
    (buf, from)
}

fn pair() -> (Session, Session) {
    let kp = KemKeypair::generate();
    let offer = ok(client_offer(&kp.ek));
    let acc = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
    (ok(client_finish(offer, &acc.x_pk, &[], &[])), acc.session)
}

fn addr(s: &str) -> SocketAddr {
    ok(s.parse())
}

fn transports(cid: u64) -> (ClientTransport, ServerTransport, [u8; 32]) {
    let (client, server) = pair();
    let key = header_key(client.master_secret());
    let srv = ok(ServerTransport::new(addr("127.0.0.1:0")));
    let dest = ok(srv.socket().local_addr());
    ok(srv.register(cid, dest, server));
    (ok(ClientTransport::new(addr("127.0.0.1:0"), dest, dest, cid, client, None)), srv, key)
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
    let cid = 0xC0FFEEu64;
    let (mut client, srv, hkey) = transports(cid);

    ok(client.send(b"legit").await);
    let (raw, from) = datagram(&srv).await;
    assert_eq!(ok(srv.handle_datagram(&raw, from)).len(), 1);

    // Unauthenticated seq=u64::MAX with a garbage tag must fail AEAD and leave
    // the replay window untouched (A-004).
    let attack = forged(0, cid, u64::MAX, &[0xA5u8; 16], &hkey);
    assert!(srv.handle_datagram(&attack, from).is_err());

    ok(client.send(b"after").await);
    let (raw, from) = datagram(&srv).await;
    let out = ok(srv.handle_datagram(&raw, from));
    assert_eq!(out.into_iter().map(|v| v.2).collect::<Vec<_>>(), [b"after".to_vec()]);
}

#[tokio::test]
async fn pong_in_tcp_fallback_restores_udp_without_blocking() {
    let cid = 0x5152u64;
    let (mut c, srv, _) = transports(cid);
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
    let (raw, from) = datagram(&srv).await;
    assert_eq!(from.port(), c.probe_source_port(), "probe source port differs from client log");
    let hdr = srv.check_probe(&raw).expect("probe rejected");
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
        let cid = 0x5150u64;
        let (_, srv, hkey) = transports(cid);

        let attacker = ok(UdpSocket::bind(addr("127.0.0.1:0")).await);
        let from = ok(attacker.local_addr());
        let mut wire = vec![0u8; HEADER_LEN];
        let _ = write_header(&mut wire, UdpHeader { flags: FLAG_PROBE, conn_id: cid, seq: 1 });
        wire.extend_from_slice(&[0u8; 16]);
        if masked {
            let mask = header_mask(&hkey, wire.get(HEADER_LEN..).unwrap_or_default());
            apply_mask(wire.get_mut(..HEADER_LEN).unwrap_or_default(), &mask);
        }
        ok(attacker.send_to(&wire, ok(srv.socket().local_addr())).await);
        let (raw, _) = datagram(&srv).await;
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
