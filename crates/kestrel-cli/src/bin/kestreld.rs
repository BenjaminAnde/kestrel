#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use clap::Parser;
use kestrel_cli::{
    IpReservation, RouteGuard, blocked_packet, build_allowed, build_key_set, cid_tag, decode_psk, load_server, make_assign_frame, register_panic_undo, run_panic_undo, stealth_config, terminated,
};
use kestrel_crypto::alloc;
use kestrel_transport::{ServerTransport, TcpMsg, migrate_aad, spawn_tcp_reader, write_tcp_frame};
use kestrel_tun::OsTun;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::signal::unix::{SignalKind, signal};

const PEER_TTL: Duration = Duration::from_secs(180);

struct NftGuard {
    table: &'static str,
}
impl NftGuard {
    fn apply(table: &'static str, config: &str) -> Result<Self, String> {
        kestrel_cli::nft_apply(config).map_err(|e| format!("nft -f failed for {table}: {e}"))?;
        register_panic_undo(&["nft".to_string(), "delete".to_string(), "table".to_string(), "inet".to_string(), table.to_string()]);
        Ok(Self { table })
    }
    fn hop(base_port: u16, range: [u16; 2]) -> Result<Self, String> {
        let lo = range[0].min(range[1]);
        let hi = range[0].max(range[1]);
        let config = format!("table inet kestrel_hop {{\n  chain prerouting {{\n    type nat hook prerouting priority -100 ;\n    udp dport {}-{} redirect to :{}\n  }}\n}}\n", lo, hi, base_port);
        Self::apply("kestrel_hop", &config)
    }
}
impl Drop for NftGuard {
    fn drop(&mut self) {
        let _ = Command::new("nft").args(["delete", "table", "inet", self.table]).status();
    }
}

#[derive(Parser)]
struct Args {
    #[arg(long)]
    cleanup: bool,
    #[arg(long, default_value = "server.toml")]
    config: String,
    #[arg(long)]
    auto_route: bool,
    #[arg(long)]
    verbose: bool,
}

fn die<E: std::fmt::Debug>(e: E) -> ! {
    eprintln!("kestreld: {e:?}");
    // process::exit skips Drop: undo any routes/nft already installed (HIGH-01).
    run_panic_undo();
    std::process::exit(1)
}

fn random_conn_id() -> Result<u64, String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(u64::from_be_bytes(b) | 1)
}

fn assign_v6(ip: Ipv4Addr) -> Ipv6Addr {
    let last = ip.octets()[3] as u16;
    Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, last)
}

fn alloc_ip(base: Ipv4Addr, used: &HashMap<Ipv4Addr, u64>) -> Option<Ipv4Addr> {
    let oct = base.octets();
    for last in 2u8..=254 {
        if last == oct[3] {
            continue;
        }
        let ip = Ipv4Addr::new(oct[0], oct[1], oct[2], last);
        if !used.contains_key(&ip) {
            return Some(ip);
        }
    }
    None
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args = Args::parse();
    if args.cleanup {
        let _ = Command::new("nft").args(["delete", "table", "inet", "kestrel_nat"]).status();
        if let Ok(v) = std::fs::read_to_string("/run/kestrel/server.forwarding") {
            for line in v.lines() {
                let _ = Command::new("sysctl").args(["-qw", line]).status();
            }
            let _ = std::fs::remove_file("/run/kestrel/server.forwarding");
        }
        return;
    }
    let _verbose = args.verbose;
    kestrel_cli::install_panic_hook("kestreld");

    let mut cfg = match load_server(&args.config) {
        Ok(v) => v,
        Err(e) => die(e),
    };
    if args.auto_route {
        cfg.auto_route = true;
    }
    let bind: std::net::SocketAddr = match cfg.listen.parse() {
        Ok(v) => v,
        Err(e) => die(e),
    };

    let keys = match build_key_set(&cfg) {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let base_ip = match cfg.tun_ip.parse::<Ipv4Addr>() {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let base_ip6 = match cfg.tun_ip6.parse::<Ipv6Addr>() {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let mut stealth_cfg = stealth_config(&cfg.sni, &cfg.fallback_addr);
    stealth_cfg.stealth_psk = match decode_psk(&cfg.stealth_psk) {
        Some(v) => v,
        None => die("bad stealth_psk"),
    };
    let stealth = Arc::new(kestrel_stealth::StealthServer::new(keys, stealth_cfg));
    let server_transport = match ServerTransport::new(bind) {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let transport = Arc::new(tokio::sync::Mutex::new(server_transport));
    let _hop_nft = match cfg.udp_port_range {
        Some(r) => match NftGuard::hop(bind.port(), r) {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("nft port hop: {e}");
                None
            }
        },
        None => None,
    };
    let allowed = Arc::new(match build_allowed(&cfg.allowed_ips, 0) {
        Ok(v) => v,
        Err(e) => die(e),
    });
    let device = match OsTun::create_with_addr(&cfg.tun_name, &cfg.tun_ip) {
        Ok(v) => v,
        Err(e) => die(e),
    };
    if let Err(e) = device.reconfigure_v6(base_ip6) {
        die(e);
    }
    if let Err(e) = device.add_routes(&cfg.allowed_ips) {
        die(e);
    }
    let tun = Arc::new(device);
    let assigned: Arc<Mutex<HashMap<Ipv4Addr, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    // old conn_id -> (temporary TCP conn_id, reassigned address). Undone when
    // the first UDP data datagram proves the client is back on its old cid.
    type Migration = Arc<Mutex<HashMap<u64, (u64, Ipv4Addr)>>>;
    let migrated: Migration = Arc::new(Mutex::new(HashMap::new()));
    type Writer = Arc<tokio::sync::Mutex<OwnedWriteHalf>>;
    let tcp_writers: Arc<Mutex<HashMap<u64, Writer>>> = Arc::new(Mutex::new(HashMap::new()));

    let t_udp = transport.clone();
    let a_udp = allowed.clone();
    let io_udp = tun.clone();
    let tr_udp = transport.clone();
    let assigned_udp = assigned.clone();
    let migrated_udp = migrated.clone();
    let writers_udp = tcp_writers.clone();
    tokio::spawn(async move {
        let mut b = BytesMut::with_capacity(2048);
        b.resize(2048, 0);
        loop {
            let sock = t_udp.lock().await.socket();
            if let Ok((n, from)) = sock.recv_from(&mut b).await {
                let raw = match b.get(..n).map(|v| v.to_vec()) {
                    Some(v) => v,
                    None => continue,
                };
                // The MutexGuard temporary in an `if let` scrutinee lives until
                // the end of the whole block: re-locking t_udp inside would deadlock.
                let probe = { t_udp.lock().await.check_probe(&raw) };
                if let Some(h) = probe {
                    let adopted = match assigned_udp.lock() {
                        Ok(m) => m.iter().find(|(_, v)| **v == h.conn_id).map(|(k, _)| *k),
                        Err(_) => None,
                    };
                    if let Some(ip) = adopted {
                        a_udp.add_host(IpAddr::V4(ip), h.conn_id);
                    }
                    // A Pong must carry the key hint: the raw build_probe_reply()
                    // datagram is unmatchable and the client stays on TCP forever.
                    let pong = { t_udp.lock().await.build_probe_reply_with_hint(h) };
                    if let Some(dg) = pong {
                        let _ = sock.send_to(&dg, from).await;
                    }
                    continue;
                }
                let handled = { t_udp.lock().await.handle_datagram(&raw, from) };
                match handled {
                    Ok(Some((cid, _, plain))) => {
                        t_udp.lock().await.touch(cid);
                        // First UDP datagram after a TCP failover: undo the 0x4D
                        // migration. Keeping the address on the temporary TCP cid
                        // left the ACL pointing at a dead tcp_writer and dropped
                        // every failback downlink. Probes only test reachability;
                        // the client may still send uplink over TCP at that point.
                        if let Some((tcp_cid, ip)) = migrated_udp.lock().ok().and_then(|mut m| m.remove(&cid)) {
                            if let Ok(mut m) = assigned_udp.lock() {
                                m.insert(ip, cid);
                            }
                            a_udp.add_host(IpAddr::V4(ip), cid);
                            a_udp.add_host(IpAddr::V6(assign_v6(ip)), cid);
                            a_udp.remove_host(&IpAddr::V4(ip), tcp_cid);
                            a_udp.remove_host(&IpAddr::V6(assign_v6(ip)), tcp_cid);
                            if let Ok(mut w) = writers_udp.lock() {
                                w.remove(&tcp_cid);
                            }
                            t_udp.lock().await.set_peer_addr(cid, from);
                        }
                        // A valid UDP datagram means the client is back in UDP_ACTIVE:
                        // drop its (possibly dead) TCP writer and re-bind the assigned
                        // addresses to this conn_id before checking the source.
                        if let Ok(mut m) = writers_udp.lock() {
                            m.remove(&cid);
                        }
                        if let Ok(m) = assigned_udp.lock() {
                            for (ip, owner) in m.iter() {
                                if *owner == cid {
                                    a_udp.add_host(IpAddr::V4(*ip), cid);
                                    a_udp.add_host(IpAddr::V6(assign_v6(*ip)), cid);
                                }
                            }
                        }
                        if !a_udp.allows_in(&plain, cid) {
                            continue;
                        }
                        if blocked_packet(&plain) {
                            continue;
                        }
                        let _ = io_udp.send_packet(&plain).await;
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
            if tr_udp.lock().await.inactive_since(PEER_TTL).len() > 64 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });

    let t_out = transport.clone();
    let a_out = allowed.clone();
    let io_block = tun.clone();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    tokio::spawn(async move {
        let mut b = BytesMut::with_capacity(2048);
        b.resize(2048, 0);
        loop {
            match io_block.recv_packet(&mut b).await {
                Ok(n)
                    if n > 0
                        && let Some(p) = b.get(..n).map(|v| v.to_vec()) =>
                {
                    if tx.send(p).await.is_err() {
                        break;
                    }
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    });
    let writers_out = tcp_writers.clone();
    tokio::spawn(async move {
        while let Some(p) = rx.recv().await {
            let cid = match a_out.route_out(&p) {
                Some(v) => v,
                None => {
                    continue;
                }
            };
            let writer = { writers_out.lock().ok().and_then(|m| m.get(&cid).cloned()) };
            if let Some(w) = writer {
                // Reply goes through this peer's TCP fallback.
                let sess = { t_out.lock().await.session(cid) };
                let sess = match sess {
                    Some(v) => v,
                    None => continue,
                };
                let mut b = alloc(p.len());
                if let Some(dst) = b.get_mut(kestrel_crypto::HEADROOM..) {
                    dst.copy_from_slice(&p);
                }
                let (seq, ct) = {
                    let mut s = match sess.lock() {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let seq = s.tx_seq();
                    let aad = seq.to_be_bytes();
                    if s.seal(&aad, &mut b).is_err() {
                        continue;
                    }
                    (
                        seq,
                        match b.get(kestrel_crypto::HEADROOM..) {
                            Some(v) => v.to_vec(),
                            None => continue,
                        },
                    )
                };
                let mut wg = w.lock().await;
                if let Err(e) = tokio::time::timeout(Duration::from_secs(5), write_tcp_frame(&mut *wg, cid, seq, &ct)).await {
                    eprintln!("tcp reply: {e:?}");
                    drop(wg);
                    drop(w);
                    if let Ok(mut m) = writers_out.lock() {
                        m.remove(&cid);
                    }
                }
            } else {
                let prepared = t_out.lock().await.prepare_send_with_fec(cid, &p);
                match prepared {
                    Ok(((sock, dg, addr), fec)) => {
                        if let Err(e) = sock.send_to(&dg, addr).await {
                            eprintln!("udp reply: {e:?}");
                        }
                        if let Some((sock, dg, addr)) = fec
                            && let Err(e) = sock.send_to(&dg, addr).await
                        {
                            eprintln!("udp fec: {e:?}");
                        }
                    }
                    Err(e) => eprintln!("udp prepare: {e:?}"),
                }
            }
        }
    });

    let t_idle = transport.clone();
    let a_idle = allowed.clone();
    let assigned_idle = assigned.clone();
    let writers_idle = tcp_writers.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let inactive = { t_idle.lock().await.inactive_since(PEER_TTL) };
            for cid in inactive {
                if !t_idle.lock().await.remove_if_inactive(cid, PEER_TTL) {
                    continue;
                }
                if let Ok(mut m) = writers_idle.lock() {
                    m.remove(&cid);
                }
                if let Ok(mut map) = assigned_idle.lock() {
                    map.retain(|_, v| *v != cid);
                }
                a_idle.remove_cid(cid);
            }
        }
    });

    let _route_guard = if cfg.auto_route {
        let mut g = RouteGuard::empty();
        if let Err(e) = g.apply_server() {
            eprintln!("auto-route: {e}");
        }
        Some(g)
    } else {
        None
    };
    let listener = match TcpListener::bind(bind).await {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let hs_sem = Arc::new(tokio::sync::Semaphore::new(256));
    let assigned_tcp = assigned.clone();
    println!("kestreld listening on {bind} (multi-peer, ttl={:?})", PEER_TTL);
    let mut term = signal(SignalKind::terminate()).ok();
    let mut intr = signal(SignalKind::interrupt()).ok();
    loop {
        let (stream, _) = tokio::select! {
            accepted = listener.accept() => match accepted { Ok(v) => v, Err(_) => continue },
            _ = terminated(&mut term) => break,
            _ = terminated(&mut intr) => break,
        };

        let h = stealth.clone();
        let sem = hs_sem.clone();
        let t = transport.clone();
        let a = allowed.clone();
        let io = tun.clone();
        let tun_route = tun.clone();
        let assigned_c = assigned_tcp.clone();
        let migrated_c = migrated.clone();
        let writers_tcp = tcp_writers.clone();
        tokio::spawn(async move {
            let Ok(Ok(_permit)) = tokio::time::timeout(Duration::from_secs(1), sem.acquire_owned()).await else {
                return;
            };
            let (hs, mut stream) = match h.handle(stream).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let _ = stream.set_nodelay(true);
            let hs = match hs {
                Some(v) => v,
                None => return,
            };
            let cid = match random_conn_id() {
                Ok(v) if !t.lock().await.contains(v) => v,
                _ => return,
            };
            let ip = {
                let mut used = match assigned_c.lock() {
                    Ok(v) => v,
                    Err(_) => return,
                };
                match alloc_ip(base_ip, &used) {
                    Some(v) => {
                        used.insert(v, cid);
                        v
                    }
                    None => return,
                }
            };
            let mut res = IpReservation { committed: false, ip, ip6: assign_v6(ip), cid, used: assigned_c.clone(), allowed: a.clone() };

            let mut sess = hs.accepted.session;
            let ip6 = assign_v6(ip);
            let frame = match make_assign_frame(&mut sess, cid, ip, ip6) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("assign frame: {e:?}");
                    return;
                }
            };
            // Register before writing so an interrupted handshake is already
            // owned by the idle reaper and its address/IP cannot leak.
            if let Ok(addr) = stream.peer_addr() {
                if let Err(e) = t.lock().await.register(cid, addr, sess) {
                    eprintln!("peer register: {e:?}");
                    return;
                }
                res.committed = true;
            }
            a.add_host(IpAddr::V4(ip), cid);
            a.add_host(IpAddr::V6(ip6), cid);
            if let Err(e) = tun_route.add_routes(&[format!("{ip}/32")]) {
                eprintln!("tun route: {e:?}");
            }
            if stream.write_all(&frame).await.is_err() {
                return;
            }
            if stream.flush().await.is_err() {
                return;
            }

            let _ = cid_tag(cid);

            let shared = match t.lock().await.session(cid) {
                Some(v) => v,
                None => return,
            };
            let bound_addr = stream.peer_addr().ok().map(|a| a.ip());
            let (r, w) = stream.into_split();
            if let Ok(mut m) = writers_tcp.lock() {
                m.insert(cid, Arc::new(tokio::sync::Mutex::new(w)));
            }
            let mut rx = spawn_tcp_reader(r);
            let started = Instant::now();
            while let Ok(Some(msg)) = tokio::time::timeout(PEER_TTL, rx.recv()).await {
                if let TcpMsg::Migration(mcid, mseq, mct) = msg {
                    let mut mbuf = BytesMut::from(mct.as_slice());
                    let maad = migrate_aad(mcid, mseq);
                    let ok = match shared.lock() {
                        Ok(mut s) => s.open_raw(mseq, &maad, &mut mbuf).is_ok(),
                        Err(_) => false,
                    };
                    if !ok {
                        break;
                    }
                    let old_cid = mbuf.get(..8).and_then(|v| v.try_into().ok()).map(u64::from_be_bytes);
                    if let Some(old_cid) = old_cid {
                        // The old conn_id must belong to the peer that owns this
                        // TCP connection; otherwise any client could claim a victim's IP.
                        // Snapshot under a short lock: never keep the guard
                        // alive across the rest of the match/await sequence.
                        let old_addr = t.lock().await.addr_of(old_cid);
                        let stale = t.lock().await.inactive_since(PEER_TTL).contains(&old_cid);
                        let bound = match (bound_addr, old_addr) {
                            (Some(a), Some(b)) => a == b.ip(),
                            _ => false,
                        };
                        let fresh = !stale;
                        // Several conn_ids can legitimately share one public IP
                        // (CGNAT, or stale peers awaiting the 180 s reaper).
                        // `bound` + `fresh` already prove ownership of old_cid.
                        if !bound || !fresh {
                            break;
                        }
                        let adopted = match assigned_c.lock() {
                            Ok(m) => m.iter().find(|(_, v)| **v == old_cid).map(|(k, _)| *k),
                            Err(_) => None,
                        };
                        if let Some(ip) = adopted {
                            // Reuse the existing address instead of reserving a
                            // fresh one: repeated failovers must not drain the pool.
                            if let Ok(mut m) = assigned_c.lock()
                                && let Some(old_ip) = m.iter().find(|(_, v)| **v == old_cid).map(|(k, _)| *k)
                            {
                                m.remove(&old_ip);
                                m.insert(old_ip, cid);
                            }
                            a.add_host(IpAddr::V4(ip), cid);
                            a.add_host(IpAddr::V6(assign_v6(ip)), cid);
                            // Drop the stale owner so outbound replies cannot be
                            // routed to the old conn_id after migration.
                            a.remove_host(&IpAddr::V4(ip), old_cid);
                            a.remove_host(&IpAddr::V6(assign_v6(ip)), old_cid);
                            if let Ok(mut m) = migrated_c.lock() {
                                m.insert(old_cid, (cid, ip));
                            }
                            if let Err(e) = tun_route.add_routes(&[format!("{ip}/32")]) {
                                eprintln!("tun route: {e:?}");
                            }
                        }
                    }
                    continue;
                }
                if let TcpMsg::Frame(fr) = msg {
                    let mut full = BytesMut::with_capacity(kestrel_crypto::HEADROOM + fr.ciphertext.len());
                    full.resize(kestrel_crypto::HEADROOM, 0);
                    full.extend_from_slice(&fr.ciphertext);
                    let ok = match shared.lock() {
                        Ok(mut s) => s.open(fr.seq, &fr.seq.to_be_bytes(), &mut full).is_ok(),
                        Err(_) => false,
                    };
                    if !ok {
                        break;
                    }
                    let plain = full.get(kestrel_crypto::HEADROOM..).unwrap_or_default().to_vec();
                    let ok = a.allows_in(&plain, cid);
                    if !ok || blocked_packet(&plain) {
                        continue;
                    }
                    let _ = io.send_packet(&plain).await;
                    t.lock().await.touch(cid);
                    if started.elapsed() > PEER_TTL {
                        break;
                    }
                }
            }
            if let Ok(mut m) = writers_tcp.lock() {
                m.remove(&cid);
            }
        });
    }
}
