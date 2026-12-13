#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use clap::Parser;
use kestrel_cli::{
    IpReservation, RouteGuard, blocked_packet, build_allowed, build_key_set, cid_tag, decode_psk, load_server, make_assign_frame, register_panic_undo, run_panic_undo, stealth_config, terminated,
};
use kestrel_transport::{ServerTransport, TcpMsg, UDP_BUFFER_LEN, seal_tcp, spawn_tcp_reader, write_control, write_tcp_frame};
use kestrel_tun::{AllowedIps, OsTun, system_command, system_command_async};
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::UdpSocket;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::signal::unix::{SignalKind, signal};

const BATCH: usize = 8;
type DatagramBuffers = [[u8; UDP_BUFFER_LEN]; BATCH];
type Sources = [Option<(usize, SocketAddr)>; BATCH];

// Drain only datagrams already ready. Keep the non-Send syscall descriptors
// on their worker thread, never across an await. A UDP socket has one family.
#[cfg(target_os = "linux")]
fn receive_ready(sock: &UdpSocket, ipv6: bool, buffers: &mut DatagramBuffers) -> std::io::Result<Sources> {
    use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrIn, SockaddrIn6, SockaddrLike, recvmmsg};
    use std::{cell::RefCell, io::IoSliceMut, os::fd::AsRawFd};
    thread_local! {
        static V4: RefCell<MultiHeaders<SockaddrIn>> = RefCell::new(MultiHeaders::preallocate(BATCH, None));
        static V6: RefCell<MultiHeaders<SockaddrIn6>> = RefCell::new(MultiHeaders::preallocate(BATCH, None));
    }
    fn drain<S: SockaddrLike + Copy + Into<SocketAddr>>(sock: &UdpSocket, buffers: &mut DatagramBuffers, headers: &mut MultiHeaders<S>) -> std::io::Result<Sources> {
        let mut slices = buffers.each_mut().map(|b| [IoSliceMut::new(b)]);
        let mut sources = [None; BATCH];
        for (slot, msg) in sources.iter_mut().zip(recvmmsg(sock.as_raw_fd(), headers, &mut slices, MsgFlags::MSG_DONTWAIT, None)?) {
            if !msg.flags.contains(MsgFlags::MSG_TRUNC) {
                *slot = msg.address.map(|address| (msg.bytes, address.into()));
            }
        }
        Ok(sources)
    }
    if ipv6 { V6.with_borrow_mut(|h| drain(sock, buffers, h)) } else { V4.with_borrow_mut(|h| drain(sock, buffers, h)) }
}

async fn receive_batch(sock: &UdpSocket, ipv6: bool, buffers: &mut DatagramBuffers) -> std::io::Result<Sources> {
    #[cfg(target_os = "linux")]
    if let Ok(sources) = sock.async_io(tokio::io::Interest::READABLE, || receive_ready(sock, ipv6, buffers)).await {
        return Ok(sources);
    }
    let mut sources = [None; BATCH];
    sources[0] = Some(sock.recv_from(&mut buffers[0]).await?);
    Ok(sources)
}

async fn send_datagrams(sock: &UdpSocket, addr: SocketAddr, data: &[u8], parity: Option<&[u8]>) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(fec) = parity {
        use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, sendmmsg};
        let sent = sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                let target = addr.into();
                let [a, b] = [data, fec].map(|v| [std::io::IoSlice::new(v)]);
                let [mut ca, mut cb] = [SendAncillaryBuffer::default(), SendAncillaryBuffer::default()];
                let mut headers = [MMsgHdr::new_with_addr(&target, &a, &mut ca), MMsgHdr::new_with_addr(&target, &b, &mut cb)];
                sendmmsg(sock, &mut headers, SendFlags::DONTWAIT).map_err(Into::into)
            })
            .await;
        match sent {
            Ok(2) => return Ok(()),
            Ok(1) => return sock.send_to(fec, addr).await.map(|_| ()),
            _ => {} // Unsupported or filtered syscall. Neither packet was sent.
        }
    }
    sock.send_to(data, addr).await?;
    if let Some(fec) = parity {
        sock.send_to(fec, addr).await?;
    }
    Ok(())
}

const PEER_TTL: Duration = Duration::from_secs(180);
type Writer = Arc<tokio::sync::Mutex<OwnedWriteHalf>>;
type Writers = Arc<Mutex<HashMap<u64, Writer>>>;

struct PeerOwner {
    assigned: Arc<Mutex<HashMap<Ipv4Addr, u64>>>,
    allowed: Arc<AllowedIps>,
    cid: u64,
    udp: Option<u64>,
}
impl PeerOwner {
    fn adopt(&mut self, old: u64) -> Option<Ipv4Addr> {
        let mut used = self.assigned.lock().ok()?;
        let hosts = self.allowed.dynamic_hosts();
        let ip = *used.iter().find(|(ip, cid)| **cid == old || hosts.contains(&(IpAddr::V4(**ip), old)))?.0;
        let temporary: Vec<_> = used.iter().filter(|(_, cid)| **cid == self.cid).map(|(ip, _)| *ip).collect();
        for ip in temporary {
            used.remove(&ip);
            for addr in [IpAddr::V4(ip), IpAddr::V6(assign_v6(ip))] {
                self.allowed.remove_host(&addr, self.cid);
            }
        }
        used.insert(ip, self.cid);
        for addr in [IpAddr::V4(ip), IpAddr::V6(assign_v6(ip))] {
            self.allowed.add_host(addr, old);
            self.allowed.add_host(addr, self.cid);
        }
        self.udp = Some(old);
        Some(ip)
    }
}
impl Drop for PeerOwner {
    fn drop(&mut self) {
        if let Some(old) = self.udp
            && let Ok(mut used) = self.assigned.lock()
        {
            for (ip, cid) in used.iter_mut().filter(|(_, cid)| **cid == self.cid) {
                *cid = old;
                self.allowed.add_host(IpAddr::V4(*ip), old);
                self.allowed.add_host(IpAddr::V6(assign_v6(*ip)), old);
            }
            self.allowed.remove_cid(self.cid);
        }
    }
}

// Resolve the retained UDP alias while assignment is temporarily owned by TCP.
fn activate_udp(assigned: &Mutex<HashMap<Ipv4Addr, u64>>, allowed: &AllowedIps, cid: u64) {
    if let Ok(used) = assigned.lock() {
        let hosts = allowed.dynamic_hosts();
        for (ip, owner) in used.iter() {
            if *owner == cid || hosts.contains(&(IpAddr::V4(*ip), cid)) {
                allowed.add_host(IpAddr::V4(*ip), cid);
                allowed.add_host(IpAddr::V6(assign_v6(*ip)), cid);
            }
        }
    }
}

async fn read_peer<F: std::future::Future<Output = ()>>(
    mut owner: PeerOwner,
    t: Arc<tokio::sync::Mutex<ServerTransport>>,
    stream: tokio::net::TcpStream,
    writers: Writers,
    mut deliver: impl FnMut(BytesMut) -> F,
) {
    let cid = owner.cid;
    let (r, w) = stream.into_split();
    if let Ok(mut m) = writers.lock() {
        m.insert(cid, Arc::new(tokio::sync::Mutex::new(w)));
    }
    let mut rx = spawn_tcp_reader(r);
    while let Ok(Some(msg)) = tokio::time::timeout(PEER_TTL, rx.recv()).await {
        if let TcpMsg::Migration(old, mcid, seq, ct) = msg {
            if mcid != cid || t.lock().await.verify_migration(old, cid, seq, &ct, PEER_TTL).is_err() || owner.adopt(old).is_none() {
                break;
            }
        } else if let TcpMsg::Control(h, ct) = msg {
            if h.conn_id != cid {
                break;
            }
            let reply = t.lock().await.handle_control(h, &ct, false);
            match reply {
                Ok(Some(frame)) => {
                    let writer = writers.lock().ok().and_then(|m| m.get(&cid).cloned());
                    if let Some(w) = writer
                        && !matches!(tokio::time::timeout(Duration::from_secs(5), write_control(&mut *w.lock().await, &frame)).await, Ok(Ok(())))
                    {
                        break;
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
        } else if let TcpMsg::Frame(fr) = msg {
            if fr.conn_id != cid {
                break;
            }
            let Ok(plain) = t.lock().await.open_tcp_frame(fr) else { break };
            if let Some(old) = owner.udp {
                t.lock().await.touch(old);
            }
            if owner.allowed.allows_in(&plain, cid) && !blocked_packet(&plain) {
                deliver(plain).await;
            }
        }
    }
    drop(owner); // FIN, error, or timeout returns both addresses to the retained UDP cid.
    if let Ok(mut m) = writers.lock() {
        m.remove(&cid);
    }
}

struct NftGuard {
    table: &'static str,
}
impl NftGuard {
    async fn apply(table: &'static str, config: &str) -> Result<Self, String> {
        kestrel_cli::nft_apply(config).await.map_err(|e| format!("nft -f failed for {table}: {e}"))?;
        register_panic_undo(&["nft".to_string(), "delete".to_string(), "table".to_string(), "inet".to_string(), table.to_string()]);
        Ok(Self { table })
    }
    async fn hop(base_port: u16, range: [u16; 2]) -> Result<Self, String> {
        let lo = range[0].min(range[1]);
        let hi = range[0].max(range[1]);
        let config = format!("table inet kestrel_hop {{\n  chain prerouting {{\n    type nat hook prerouting priority -100 ;\n    udp dport {}-{} redirect to :{}\n  }}\n}}\n", lo, hi, base_port);
        Self::apply("kestrel_hop", &config).await
    }
}
impl Drop for NftGuard {
    fn drop(&mut self) {
        let _ = system_command(&["nft", "delete", "table", "inet", self.table], None);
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
        let _ = system_command_async(&["nft", "delete", "table", "inet", "kestrel_nat"], None).await;
        if let Ok(v) = std::fs::read_to_string("/run/kestrel/server.forwarding") {
            for line in v.lines() {
                let _ = system_command_async(&["sysctl", "-qw", line], None).await;
            }
            let _ = std::fs::remove_file("/run/kestrel/server.forwarding");
        }
        return;
    }
    kestrel_cli::install_panic_hook("kestreld");

    let mut cfg = load_server(&args.config).unwrap_or_else(|e| die(e));
    if args.auto_route {
        cfg.auto_route = true;
    }
    let bind: std::net::SocketAddr = cfg.listen.parse().unwrap_or_else(|e| die(e));
    let keys = build_key_set(&cfg).unwrap_or_else(|e| die(e));
    let base_ip = cfg.tun_ip.parse::<Ipv4Addr>().unwrap_or_else(|e| die(e));
    let base_ip6 = cfg.tun_ip6.parse::<Ipv6Addr>().unwrap_or_else(|e| die(e));
    let mut stealth_cfg = stealth_config(&cfg.sni, &cfg.fallback_addr);
    stealth_cfg.stealth_psk = decode_psk(&cfg.stealth_psk).unwrap_or_else(|| die("bad stealth_psk"));
    stealth_cfg.client_quotas = cfg.client_quotas.iter().map(|q| (q.client_id, q.handshakes)).collect();
    let stealth = Arc::new(kestrel_stealth::StealthServer::new(keys, stealth_cfg));
    let server_transport = ServerTransport::new(bind).unwrap_or_else(|e| die(e));
    let transport = Arc::new(tokio::sync::Mutex::new(server_transport));
    let _hop_nft = match cfg.udp_port_range {
        Some(r) => match NftGuard::hop(bind.port(), r).await {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("nft port hop: {e}");
                None
            }
        },
        None => None,
    };
    let allowed = Arc::new(build_allowed(&cfg.allowed_ips, 0).unwrap_or_else(|e| die(e)));
    let device = OsTun::create_with_addr(&cfg.tun_name, &cfg.tun_ip).await.unwrap_or_else(|e| die(e));
    if let Err(e) = device.reconfigure_v6(base_ip6).await {
        die(e);
    }
    if let Err(e) = device.add_routes(&cfg.allowed_ips).await {
        die(e);
    }
    let tun = Arc::new(device);
    let assigned: Arc<Mutex<HashMap<Ipv4Addr, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    let tcp_writers: Writers = Arc::new(Mutex::new(HashMap::new()));

    let t_udp = transport.clone();
    let a_udp = allowed.clone();
    let io_udp = tun.clone();
    let assigned_udp = assigned.clone();
    let writers_udp = tcp_writers.clone();
    tokio::spawn(async move {
        let mut buffers = [[0; UDP_BUFFER_LEN]; BATCH];
        let sock = t_udp.lock().await.socket();
        loop {
            let Ok(sources) = receive_batch(&sock, bind.is_ipv6(), &mut buffers).await else { continue };
            for (b, source) in buffers.iter().zip(sources) {
                let Some((n, from)) = source else { continue };
                let received = { t_udp.lock().await.receive_datagram(&b[..n], from) };
                let Ok((probe, packets)) = received else { continue };
                if let Some(h) = probe {
                    activate_udp(&assigned_udp, &a_udp, h.conn_id);
                    let reply = { t_udp.lock().await.build_probe_reply(h) };
                    if let Some(dg) = reply {
                        let _ = sock.send_to(&dg, from).await;
                    }
                    continue;
                }
                let controls = { t_udp.lock().await.take_controls() };
                for (socket, frame, addr) in controls {
                    let _ = socket.send_to(&frame, addr).await;
                }
                for (cid, _, plain) in packets {
                    // A valid UDP datagram means the client is back in UDP_ACTIVE:
                    // drop its (possibly dead) TCP writer and re-bind the assigned
                    // addresses to this conn_id before checking the source.
                    if let Ok(mut m) = writers_udp.lock() {
                        m.remove(&cid);
                    }
                    activate_udp(&assigned_udp, &a_udp, cid);
                    if !a_udp.allows_in(&plain, cid) || blocked_packet(&plain) {
                        continue;
                    }
                    let _ = io_udp.send_packet(&plain).await;
                }
            }
        }
    });

    let t_out = transport.clone();
    let a_out = allowed.clone();
    let io_block = tun.clone();
    let writers_out = tcp_writers.clone();
    tokio::spawn(async move {
        let mut b = BytesMut::zeroed(UDP_BUFFER_LEN);
        while let Ok(n) = io_block.recv_packet(&mut b).await {
            let p = &b[..n];
            if blocked_packet(p) {
                continue;
            }
            let Some(cid) = a_out.route_out(p) else { continue };
            let writer = { writers_out.lock().ok().and_then(|m| m.get(&cid).cloned()) };
            if let Some(w) = writer {
                let mut wg = w.lock().await;
                let control = t_out.lock().await.poll_control(cid, true);
                match control {
                    Ok(Some(frame)) => {
                        if !matches!(tokio::time::timeout(Duration::from_secs(5), write_control(&mut *wg, &frame)).await, Ok(Ok(()))) {
                            continue;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => continue,
                }
                // Reply goes through this peer's TCP fallback.
                let sess = { t_out.lock().await.session(cid) };
                let Some(sess) = sess else { continue };
                let Ok((seq, ct)) = seal_tcp(&sess, p) else { continue };
                if !matches!(tokio::time::timeout(Duration::from_secs(5), write_tcp_frame(&mut *wg, cid, seq, &ct)).await, Ok(Ok(()))) {
                    eprintln!("tcp reply failed");
                    drop(wg);
                    drop(w);
                    if let Ok(mut m) = writers_out.lock() {
                        m.remove(&cid);
                    }
                }
            } else {
                let control = { t_out.lock().await.poll_control(cid, false) };
                if let Ok(Some(frame)) = control {
                    let dest = t_out.lock().await.addr_of(cid);
                    let sock = t_out.lock().await.socket();
                    if let Some(dest) = dest {
                        let _ = sock.send_to(&frame, dest).await;
                    }
                }
                let prepared = t_out.lock().await.prepare_send_with_fec(cid, p);
                match prepared {
                    Ok(((sock, dg, addr), fec)) => {
                        if let Err(e) = send_datagrams(&sock, addr, &dg, fec.as_ref().map(|(_, dg, _)| dg.as_ref())).await {
                            eprintln!("udp reply: {e:?}");
                        }
                    }
                    Err(e) => eprintln!("udp prepare: {e:?}"),
                }
            }
        }
    });

    let (t_control, writers_control) = (transport.clone(), tcp_writers.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        loop {
            tick.tick().await;
            let ids = { t_control.lock().await.peers.read().map(|p| p.keys().copied().collect::<Vec<_>>()).unwrap_or_default() };
            for cid in ids {
                let writer = writers_control.lock().ok().and_then(|m| m.get(&cid).cloned());
                if let Some(w) = writer {
                    let mut w = w.lock().await;
                    let frame = { t_control.lock().await.poll_control(cid, true) };
                    if let Ok(Some(frame)) = frame {
                        let _ = tokio::time::timeout(Duration::from_secs(5), write_control(&mut *w, &frame)).await;
                    }
                } else {
                    let prepared = {
                        let t = t_control.lock().await;
                        t.poll_control(cid, false).ok().flatten().and_then(|f| t.addr_of(cid).map(|a| (t.socket(), f, a)))
                    };
                    if let Some((s, f, a)) = prepared {
                        let _ = s.send_to(&f, a).await;
                    }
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
        if let Err(e) = g.apply_server().await {
            eprintln!("auto-route: {e}");
        }
        Some(g)
    } else {
        None
    };
    let listener = TcpListener::bind(bind).await.unwrap_or_else(|e| die(e));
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
        let writers_tcp = tcp_writers.clone();
        tokio::spawn(async move {
            let Ok(Ok(_permit)) = tokio::time::timeout(Duration::from_secs(1), sem.acquire_owned()).await else {
                return;
            };
            let Ok((hs, mut stream)) = h.handle(stream).await else { return };
            let _ = stream.set_nodelay(true);
            let Some(hs) = hs else { return };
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
            let tag = cid_tag(cid);
            println!("peer {tag} assigned {ip}");
            if let Err(e) = tun_route.add_routes(&[format!("{ip}/32")]).await {
                eprintln!("tun route: {e:?}");
            }
            if stream.write_all(&frame).await.is_err() {
                return;
            }
            if stream.flush().await.is_err() {
                return;
            }

            let owner = PeerOwner { assigned: assigned_c, allowed: a, cid, udp: None };
            read_peer(owner, t, stream, writers_tcp, |plain| {
                let io = io.clone();
                async move {
                    let _ = io.send_packet(&plain).await;
                }
            })
            .await;
        });
    }
    if args.verbose {
        eprintln!("fec_recovered_total={}", kestrel_transport::fec_recovered_total());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_crypto::{KemKeySet, KemKeypair, alloc, session_pair};
    use kestrel_transport::{ClientTransport, RecvEvent};

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e:?}"))
    }
    fn packet(ip: Ipv4Addr, v6: bool, reply: bool) -> Vec<u8> {
        let (src, dst) = if reply { (Ipv4Addr::new(10, 0, 0, 1), ip) } else { (ip, Ipv4Addr::new(10, 0, 0, 1)) };
        let (header, src, dst) = if v6 {
            (vec![0x60, 0, 0, 0, 0, 0, 59, 64], assign_v6(src).octets().to_vec(), assign_v6(dst).octets().to_vec())
        } else {
            (vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0], src.octets().to_vec(), dst.octets().to_vec())
        };
        [header, src, dst].concat()
    }

    async fn migration_case(legitimate: bool) {
        let (old, new) = (7, 77);
        let (a, a_server) = ok(session_pair());
        let (mut b, b_server) = ok(session_pair());
        let master = *if legitimate { a.master_secret() } else { b.master_secret() };
        let listener = ok(TcpListener::bind("127.0.0.1:0").await);
        let mut stream = ok(tokio::net::TcpStream::connect(ok(listener.local_addr())).await);
        let (peer, addr) = ok(listener.accept().await);
        let t = Arc::new(tokio::sync::Mutex::new(ok(ServerTransport::new("127.0.0.1:0".parse().expect("bind")))));
        let source = if legitimate { "127.0.0.2:1234".parse().expect("changed IP") } else { addr };
        ok(t.lock().await.register(old, source, a_server));
        ok(t.lock().await.register(new, addr, b_server));
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        let used = Arc::new(Mutex::new(HashMap::from([(ip, old)])));
        let allowed = Arc::new(AllowedIps::new());
        activate_udp(&used, &allowed, old);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(read_peer(PeerOwner { assigned: used.clone(), allowed: allowed.clone(), cid: new, udp: None }, t, peer, Arc::new(Mutex::new(HashMap::new())), move |p| {
            ok(tx.try_send(p));
            std::future::ready(())
        }));
        let seq = b.tx_seq();
        let proof = kestrel_transport::migration_proof(&master, old, new, seq);
        let mut body = alloc(24);
        body[kestrel_crypto::HEADROOM..].copy_from_slice(&[old.to_be_bytes().as_slice(), &proof].concat());
        ok(b.seal(&kestrel_transport::migrate_aad(old, new, seq), &mut body));
        ok(kestrel_transport::write_migration_frame(&mut stream, old, new, seq, &body[kestrel_crypto::HEADROOM..]).await);
        let packet = packet(ip, false, false);
        let (seq, body) = ok(seal_tcp(&Mutex::new(b), &packet));
        let _ = write_tcp_frame(&mut stream, new, seq, &body).await;
        let delivered = ok(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await);
        assert_eq!(delivered.as_deref(), legitimate.then_some(packet.as_slice()));
        if legitimate {
            assert_eq!(ok(used.lock()).get(&ip), Some(&new));
        }
        drop(stream);
        ok(ok(tokio::time::timeout(Duration::from_secs(1), task).await));
        assert_eq!(ok(used.lock()).get(&ip), Some(&old));
    }

    #[tokio::test]
    async fn cgnat_client_cannot_migrate_another_session() {
        migration_case(false).await;
    }

    #[tokio::test]
    async fn migration_accepts_changed_source_ip() {
        migration_case(true).await;
    }

    #[tokio::test]
    async fn failback_completes_without_failover_cycle() {
        let (udp, tcp, other) = (7, 77, 9);
        let [ip, ip_other, temporary] = [2, 3, 4].map(|i| Ipv4Addr::new(10, 0, 0, i));
        let kp = KemKeypair::generate();
        let ek = kp.ek.clone();
        let (client, server_session) = ok(session_pair());
        let cfg = kestrel_stealth::StealthConfig { stealth_psk: [0x42; 32], ..Default::default() };
        let listener = ok(TcpListener::bind("127.0.0.1:0").await);
        let tcp_addr = ok(listener.local_addr());
        let t = Arc::new(tokio::sync::Mutex::new(ok(ServerTransport::new("127.0.0.1:0".parse().expect("bind")))));
        let sock = t.lock().await.socket();
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().expect("bind"), ok(sock.local_addr()), tcp_addr, udp, client, None));
        ok(t.lock().await.register(udp, ([127, 0, 0, 1], c.probe_source_port()).into(), server_session));
        let assigned = Arc::new(Mutex::new(HashMap::from([(ip, udp), (ip_other, other)])));
        let allowed = Arc::new(AllowedIps::new());
        activate_udp(&assigned, &allowed, udp);
        activate_udp(&assigned, &allowed, other);
        let writers: Writers = Arc::new(Mutex::new(HashMap::new()));
        let (delivered, mut received) = tokio::sync::mpsc::channel(4);
        let server = {
            let (t, assigned, allowed, writers, cfg) = (t.clone(), assigned.clone(), allowed.clone(), writers.clone(), cfg.clone());
            tokio::spawn(async move {
                let stealth = kestrel_stealth::StealthServer::new(KemKeySet::new(kp), cfg);
                let (stream, _) = ok(listener.accept().await);
                let (hs, mut stream) = ok(stealth.handle(stream).await);
                let mut s = hs.expect("handshake").accepted.session;
                ok(stream.write_all(&ok(make_assign_frame(&mut s, tcp, temporary, assign_v6(temporary)))).await);
                ok(t.lock().await.register(tcp, ok(stream.peer_addr()), s));
                ok(assigned.lock()).insert(temporary, tcp);
                activate_udp(&assigned, &allowed, tcp);
                read_peer(PeerOwner { assigned, allowed, cid: tcp, udp: None }, t, stream, writers, |p| {
                    ok(delivered.try_send(p));
                    std::future::ready(())
                })
                .await;
            })
        };
        (0..10).for_each(|_| c.note_sent());
        tokio::time::sleep(Duration::from_millis(2010)).await;
        assert!(ok(c.maybe_failover(&ek, &cfg).await));
        for v6 in [false, true] {
            let p = packet(ip, v6, false);
            ok(c.send(&p).await);
            assert_eq!(ok(tokio::time::timeout(Duration::from_secs(1), received.recv()).await).expect("TCP data"), p);
            assert!(allowed.allows_in(&packet(ip, v6, false), udp));
        }
        assert_eq!(ok(assigned.lock()).len(), 2); // Temporary TCP address was released.
        c.rebind_primary_socket();
        ok(c.send_probes().await);
        let mut raw = BytesMut::new();
        let (_, from) = ok(t.lock().await.recv_from(&mut raw).await);
        let h = t.lock().await.check_probe_from(&raw, from).expect("authenticated probe");
        activate_udp(&assigned, &allowed, h.conn_id);
        let dg = t.lock().await.build_probe_reply(h).expect("production Pong");
        ok(sock.send_to(&dg, from).await);
        assert!(matches!(ok(tokio::time::timeout(Duration::from_secs(1), c.recv_once()).await), Some(Ok(RecvEvent::Pong))));
        ok(ok(tokio::time::timeout(Duration::from_secs(1), server).await));
        assert!(c.failback_done());
        assert!(!c.on_tcp());
        assert_eq!(ok(assigned.lock()).get(&ip), Some(&udp));
        assert!(ok(writers.lock()).is_empty());
        for v6 in [false, true] {
            assert_eq!(allowed.route_out(&packet(ip, v6, true)), Some(udp));
            assert_eq!(allowed.route_out(&packet(ip_other, v6, true)), Some(other));
            assert!(!allowed.allows_in(&packet(ip_other, v6, false), udp));
            let p = packet(ip, v6, false);
            ok(c.send(&p).await);
            loop {
                let (_, from) = ok(ok(tokio::time::timeout(Duration::from_secs(1), t.lock().await.recv_from(&mut raw)).await));
                if let Some(h) = t.lock().await.check_probe_from(&raw, from) {
                    activate_udp(&assigned, &allowed, h.conn_id);
                    continue;
                }
                if let Some((cid, _, plain)) = ok(t.lock().await.handle_datagram(&raw, from)).into_iter().next() {
                    activate_udp(&assigned, &allowed, cid);
                    assert_eq!(cid, udp);
                    assert_eq!(plain, p);
                    assert!(allowed.allows_in(&plain, cid));
                    break;
                }
            }
            let p = packet(ip, v6, true);
            ok(t.lock().await.send(udp, &p).await);
            assert_eq!(ok(c.recv().await), p);
            assert!(!ok(c.maybe_failover(&ek, &cfg).await));
        }
        assert_eq!(ok(assigned.lock()).len(), 2);
        assert_eq!(t.lock().await.peers.read().expect("peers").len(), 2);
        let mut stale = PeerOwner { assigned: assigned.clone(), allowed: allowed.clone(), cid: tcp, udp: None };
        assert_eq!(stale.adopt(udp), Some(ip));
        let mut newer = PeerOwner { assigned: assigned.clone(), allowed: allowed.clone(), cid: 777, udp: None };
        assert_eq!(newer.adopt(udp), Some(ip));
        drop(stale);
        assert_eq!(ok(assigned.lock()).get(&ip), Some(&777));
        for v6 in [false, true] {
            assert_eq!(allowed.route_out(&packet(ip, v6, true)), Some(777));
            assert_eq!(allowed.route_out(&packet(ip_other, v6, true)), Some(other));
        }
        drop(newer);
        assert_eq!(ok(assigned.lock()).get(&ip), Some(&udp));
    }
}
