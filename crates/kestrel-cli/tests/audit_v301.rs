#![forbid(unsafe_code)]
//! Regression tests for the AUDIT2026 findings fixed in v3.0.1.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use kestrel_cli::{
    ClientConfig, RotationKeyConfig, ServerConfig, build_allowed, is_forbidden_dst, load_client, make_assign_frame, parse_assign_frame, reconnect_backoff, resync_allowed, valid_tunnel_ip,
    valid_tunnel_ip6,
};
use kestrel_crypto::{HEADROOM, HandshakeInput, KemKeySet, KemKeypair, client_finish, client_offer, make_rekey_frame, parse_rekey_frame, server_accept, server_offer};
use kestrel_stealth::unwrap_app_data;
use kestrel_transport::migrate_aad;

#[test]
fn app_data_roundtrip_preserves_mtu_frame() {
    for frame in [0, 768, 769, 770, 1340, 1379, 1400].map(|n| vec![0x18; n]) {
        let mut record = kestrel_stealth::wrap_app_data(&frame);
        assert_eq!(unwrap_app_data(&record).as_deref(), Some(frame.as_slice()));
        record.pop();
        assert!(unwrap_app_data(&record).is_none(), "truncated TLS record accepted at {}", frame.len());
    }
}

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
    for ip in [
        IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
    ] {
        assert!(is_forbidden_dst(ip), "{ip}");
    }
    assert!(!is_forbidden_dst(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
}

#[test]
fn ipv4_options_spoof_rejected() {
    let mut p = vec![0x46, 0, 0, 24, 0, 0, 0, 0, 64, 1, 0, 0];
    p.extend_from_slice(&[10, 0, 0, 2, 10, 0, 0, 3, 169, 254, 169, 254]); // options, real src, real dst
    assert!(kestrel_tun::extract_addrs(&p).is_none());
    assert!(!kestrel_cli::blocked_packet(&p)); // caller drops unparsable packets
}

#[test]
fn config_debug_does_not_leak_secrets() {
    let server = ServerConfig {
        listen: "127.0.0.1:58321".into(),
        fallback_addr: "1.1.1.1:443".into(),
        sni: "cloudflare.com".into(),
        stealth_psk: "DEADBEEFDEADBEEF".into(),
        server_seed_hex: "CAFEBABECAFEBABE".into(),
        tun_name: "kestrel0".into(),
        tun_ip: "10.0.0.1".into(),
        tun_ip6: "fd00:6b65:7374::1".into(),
        allowed_ips: vec!["10.0.0.0/24".into()],
        brutal_mbps: None,
        udp_port_range: None,
        auto_route: true,
        rotation_keys: vec![RotationKeyConfig { seed_hex: "BADSEEDBADSEED".into(), valid_from: 0, valid_until: 1 }],
    };
    let d = format!("{server:?}");
    assert!(!d.contains("DEADBEEF"), "PSK leaked: {d}");
    assert!(!d.contains("CAFEBABE"), "KEM seed leaked: {d}");
    assert!(!d.contains("BADSEED"), "rotation seed leaked: {d}");
    assert!(d.contains("<redacted>"));

    let client = ClientConfig {
        server: "127.0.0.1:58321".into(),
        server_ek_b64: "AAAA".into(),
        stealth_psk: "DEADBEEFDEADBEEF".into(),
        sni: "cloudflare.com".into(),
        tun_name: "kestrel0".into(),
        tun_ip: "10.0.0.2".into(),
        tun_ip6: "fd00:6b65:7374::2".into(),
        allowed_ips: vec!["0.0.0.0/0".into()],
        brutal_mbps: None,
        fallback_addr: "1.1.1.1:443".into(),
        assign_ip_from_server: true,
        udp_port_range: None,
        auto_route: true,
    };
    let d = format!("{client:?}");
    assert!(!d.contains("DEADBEEF"), "PSK leaked: {d}");

    let stealth = kestrel_stealth::StealthConfig { stealth_psk: [0xAB; 32], ..Default::default() };
    let d = format!("{stealth:?}");
    assert!(!d.contains("171"), "stealth PSK bytes leaked: {d}");
}

#[test]
fn config_rejects_world_readable() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!("kestrel-world-readable-{}.toml", std::process::id()));
    {
        let mut f = ok(std::fs::File::create(&path));
        ok(f.write_all(b"server = \"127.0.0.1:58321\"\n"));
        ok(std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)));
    }
    let result = load_client(path.to_str().unwrap_or(""));
    let _ = std::fs::remove_file(&path);
    assert!(result.is_err(), "world-readable config was accepted");
}

#[test]
fn reconnect_downlink_accepted() {
    let (old_cid, new_cid) = (0x1111_2222_3333_4444u64, 0xABCD_EF01_2345_6789u64);
    let mut cid = old_cid;
    let mut allowed = ok(kestrel_cli::build_allowed(&["10.0.0.0/24".into()], cid));
    let mut pkt = vec![0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
    pkt.extend_from_slice(&[10, 0, 0, 2, 10, 0, 0, 1]);
    assert!(allowed.allows_in(&pkt, old_cid));
    assert!(!allowed.allows_in(&pkt, new_cid));
    ok(resync_allowed(&mut cid, &mut allowed, new_cid));
    assert_eq!(cid, new_cid);
    assert!(allowed.allows_in(&pkt, cid));
    assert!(!allowed.allows_in(&pkt, old_cid));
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

#[test]
fn failback_preserves_assigned_ip_and_acl() {
    let (old, other, new) = (0x1111_2222_3333_4444u64, 0xAAAA_BBBB_CCCC_DDDDu64, 0x9999_8888_7777_6666u64);
    let mut allowed = ok(build_allowed(&["10.0.0.0/24".into()], old));
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    allowed.add_host(ip2, old);
    allowed.add_host(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), other);
    let mut cid = old;
    ok(resync_allowed(&mut cid, &mut allowed, new));
    let mut p = vec![0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
    p.extend_from_slice(&[10, 0, 0, 2, 10, 0, 0, 1]);
    assert!(allowed.allows_in(&p, new)); // same assigned IP, new cid
    p[12..16].copy_from_slice(&[10, 0, 0, 3]);
    assert!(allowed.allows_in(&p, other)); // second peer keeps its owner
}
