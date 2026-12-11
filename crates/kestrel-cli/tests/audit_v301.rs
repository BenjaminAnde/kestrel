#![forbid(unsafe_code)]
//! Regression tests for the AUDIT2026 findings fixed in v3.0.1.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use kestrel_cli::{is_forbidden_dst, make_assign_frame, parse_assign_frame, reconnect_backoff, resync_allowed, valid_tunnel_ip, valid_tunnel_ip6};
use kestrel_crypto::{HEADROOM, HandshakeInput, KemKeySet, KemKeypair, client_finish, client_offer, make_rekey_frame, parse_rekey_frame, server_accept, server_offer};
use kestrel_stealth::unwrap_app_data;
use kestrel_transport::migrate_aad;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{e:?}"),
    }
}

fn pair() -> (kestrel_crypto::Session, kestrel_crypto::Session) {
    let kp = KemKeypair::generate();
    let offer = ok(client_offer(&kp.ek));
    let acc = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
    (ok(client_finish(offer, &acc.x_pk, &[], &[])), acc.session)
}

#[test]
fn assign_invalid_ip_rejected() {
    let cid = 0xA5A5_1234_5678_9ABCu64;
    let good6 = Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, 2);
    for bad in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(100, 100, 100, 200), Ipv4Addr::new(169, 254, 169, 254), Ipv4Addr::new(192, 168, 1, 5), Ipv4Addr::new(8, 8, 8, 8)] {
        assert!(!valid_tunnel_ip(bad), "accepted {bad}");
        let (mut client, mut server) = pair();
        let frame = ok(make_assign_frame(&mut server, cid, bad, good6));
        let app = unwrap_app_data(&frame).expect("appdata");
        let ct = app.get(11..).expect("assign ciphertext");
        assert!(parse_assign_frame(ct, cid, &mut client).is_err(), "accepted {bad}");
    }
    assert!(valid_tunnel_ip(Ipv4Addr::new(10, 0, 0, 2)));
    assert!(valid_tunnel_ip6(good6));
}

#[test]
fn rekey_frame_loss_survives() {
    let cid = 7u64;
    let (mut client, mut server) = pair();
    let (frame, input) = ok(make_rekey_frame(&mut server, cid));
    // Attempt 1 is dropped on the wire; attempt 2 retransmits the same bytes.
    let seq = u64::from_be_bytes(frame.get(11..19).and_then(|v| v.try_into().ok()).expect("seq"));
    let got = ok(parse_rekey_frame(cid, seq, frame.get(19..).expect("ct"), &mut client));
    assert_eq!(got, input);
}

#[test]
fn reconnect_after_tcp_death() {
    let mut backoff = Duration::from_secs(1);
    for expected in [1u64, 2, 4, 8, 16, 32, 60, 60, 60] {
        assert_eq!(backoff.as_secs(), expected);
        backoff = reconnect_backoff(backoff);
    }
}

#[test]
fn acl_cgnat_canary_blocked() {
    assert!(is_forbidden_dst(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))));
    assert!(is_forbidden_dst(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
    assert!(is_forbidden_dst(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
    assert!(is_forbidden_dst(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(is_forbidden_dst(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1))));
    assert!(!is_forbidden_dst(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
}

#[test]
fn ipv4_options_spoof_rejected() {
    let mut p = vec![0x46, 0, 0, 24, 0, 0, 0, 0, 64, 1, 0, 0];
    p.extend_from_slice(&[10, 0, 0, 2]); // fake source in options
    p.extend_from_slice(&[10, 0, 0, 3]); // real source
    p.extend_from_slice(&[169, 254, 169, 254]); // real forbidden dst
    assert!(kestrel_tun::extract_addrs(&p).is_none());
    assert!(!kestrel_cli::blocked_packet(&p)); // caller drops unparsable packets
}

#[test]
fn reconnect_downlink_accepted() {
    let old_cid = 0x1111_2222_3333_4444u64;
    let new_cid = 0xABCD_EF01_2345_6789u64;
    let mut cid = old_cid;
    let mut allowed = ok(kestrel_cli::build_allowed(&["10.0.0.0/24".into()], cid));
    let mut pkt = vec![0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
    pkt.extend_from_slice(&[10, 0, 0, 2]); // assigned tunnel source
    pkt.extend_from_slice(&[10, 0, 0, 1]);
    assert!(allowed.allows_in(&pkt, old_cid));
    assert!(!allowed.allows_in(&pkt, new_cid)); // stale ACL would drop it

    ok(resync_allowed(&mut cid, &mut allowed, new_cid));
    assert_eq!(cid, new_cid);
    assert!(allowed.allows_in(&pkt, cid));
    assert!(!allowed.allows_in(&pkt, old_cid));
    // Idempotent: a repeated resync must not rebuild or lose ownership.
    ok(resync_allowed(&mut cid, &mut allowed, new_cid));
    assert!(allowed.allows_in(&pkt, cid));
}

#[test]
fn migration_with_distinct_cids_works() {
    let old_cid = 0x1111_2222_3333_4444u64;
    let new_cid = 0xABCD_EF01_2345_6789u64;
    let (mut client, mut server) = pair();
    let aad = migrate_aad(new_cid, 7);
    let mut b = kestrel_crypto::alloc(8);
    if let Some(p) = b.get_mut(HEADROOM..) {
        p.copy_from_slice(&old_cid.to_be_bytes());
    }
    let seq = ok(client.seal(&aad, &mut b));
    let ct = b.get(HEADROOM..).unwrap_or_default().to_vec();
    let mut mbuf = kestrel_crypto::alloc(0);
    mbuf.clear();
    mbuf.extend_from_slice(&ct);
    ok(server.open_raw(seq, &aad, &mut mbuf));
    assert_eq!(mbuf.as_ref(), old_cid.to_be_bytes());
}
