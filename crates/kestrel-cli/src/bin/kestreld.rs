#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
};
use std::time::Duration;

use bytes::BytesMut;
use clap::Parser;
use kestrel_cli::{
    IpPool, RouteGuard, ServerConfig, build_allowed, build_key_set, cid_tag, decode_psk, load_server, make_assign_frame, register_panic_undo, run_panic_undo, stealth_config, terminated, tunnel_net,
    valid_packet_in,
};
use kestrel_stealth::StealthServer;
use kestrel_transport::{ServerTransport, TcpMsg, UDP_BUFFER_LEN, parse_tcp_message, read_record, seal_tcp, write_control, write_tcp_frame};
use kestrel_tun::{AllowedIps, OsTun, system_command, system_command_async};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::timeout;

const BATCH: usize = 8;
const MAX_REGISTERED_PEERS: usize = 1024;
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
const DEADLINE: Duration = Duration::from_secs(5);

struct Link {
    ip: Ipv4Addr,
    client: [u8; 4],
    // A fallback owns a temporary session, but keeps its UDP parent's tag and traffic.
    udp: Option<u64>,
    aliases: Vec<u64>,
    writer: Option<Writer>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    tag: String,
}

// For mutations take links before pool, then the transport registry. IP
// reservations release the pool lock before encrypting the assignment.
struct Server {
    data: ServerTransport,
    stealth: StealthServer,
    config: String,
    reload_lock: tokio::sync::Mutex<()>,
    net: ipnet::Ipv4Net,
    host6: u16,
    pool: Mutex<IpPool>,
    allowed: AllowedIps,
    links: Mutex<HashMap<u64, Link>>,
    active: AtomicU64,
    registered: AtomicUsize,
    failovers: AtomicU64,
}

fn credentials(c: &ServerConfig) -> Option<(kestrel_crypto::KemKeySet, kestrel_stealth::StealthConfig)> {
    let mut cfg = stealth_config(&c.sni, &c.fallback_addr);
    cfg.stealth_psk = decode_psk(&c.stealth_psk)?;
    cfg.client_quotas = c.client_quotas.iter().map(|q| (q.client_id, q.handshakes)).collect();
    Some((build_key_set(c).ok()?, cfg))
}

impl Server {
    fn new(config: String, c: &ServerConfig) -> Option<Self> {
        let net = tunnel_net(c.tunnel_cidr.as_deref(), Some(&c.tun_ip)).ok()?;
        let (keys, cfg) = credentials(c)?;
        Some(Self {
            data: ServerTransport::new(c.listen.parse().ok()?).ok()?,
            stealth: StealthServer::new(keys, cfg),
            config,
            reload_lock: tokio::sync::Mutex::new(()),
            net,
            host6: c.tun_ip6.parse::<Ipv6Addr>().ok()?.segments()[7],
            pool: Mutex::new(IpPool::new(net)),
            allowed: build_allowed(&c.allowed_ips, 0).ok()?,
            links: Mutex::default(),
            active: AtomicU64::default(),
            registered: AtomicUsize::default(),
            failovers: AtomicU64::default(),
        })
    }
    fn ipv6(&self, ip: Ipv4Addr) -> Ipv6Addr {
        // Use the whole host portion. Swap the two server offsets if the
        // configured IPv6 suffix differs from the IPv4 server host number.
        let host = |ip: Ipv4Addr| (ip.to_bits() - self.net.network().to_bits()) as u16;
        let suffix = if host(ip) == self.host6 { host(self.net.addr()) } else { host(ip) };
        Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, suffix)
    }
    fn bind_ip(&self, ip: Ipv4Addr, cid: u64, add: bool) {
        for addr in [IpAddr::V4(ip), IpAddr::V6(self.ipv6(ip))] {
            if add { self.allowed.add_host(addr, cid) } else { self.allowed.remove_host(&addr, cid) }
        }
    }
    fn register(&self, cid: u64, addr: SocketAddr, client: [u8; 4], mut session: kestrel_crypto::Session) -> Option<Vec<u8>> {
        self.registered.try_update(Relaxed, Relaxed, |n| (n < MAX_REGISTERED_PEERS).then_some(n + 1)).ok()?;
        let result = (|| {
            let mut res = IpPool::reserve(&self.pool, cid)?;
            let ip = res.ip;
            let frame = make_assign_frame(&mut session, cid, ip, self.ipv6(ip)).ok()?;
            let mut links = self.links.lock().ok()?;
            self.data.register(cid, addr, session).ok()?;
            links.insert(cid, Link { ip, client, udp: None, aliases: Vec::new(), writer: None, stop: None, tag: cid_tag(cid) });
            self.bind_ip(ip, cid, true);
            res.committed = true;
            self.active.fetch_add(1, Relaxed);
            Some(frame)
        })();
        if result.is_none() {
            self.registered.fetch_sub(1, Relaxed);
        }
        result
    }
    fn writer(&self, cid: u64) -> Option<Writer> {
        self.links.lock().ok()?.get(&cid)?.writer.clone()
    }
    fn adopt(&self, cid: u64, old: u64) -> Option<Ipv4Addr> {
        let mut links = self.links.lock().ok()?;
        let ip = links.get(&old).filter(|p| p.udp.is_none())?.ip;
        let link = links.get_mut(&cid).filter(|p| p.udp.is_none() && p.aliases.is_empty() && cid != old)?;
        let mut pool = self.pool.lock().ok()?;
        let mut peers = self.data.peers.write().ok()?;
        let traffic = peers.get(&old)?.traffic.clone();
        peers.get_mut(&cid)?.traffic = traffic;
        drop(peers);
        self.bind_ip(link.ip, cid, false);
        pool.used.remove(&link.ip);
        pool.used.insert(ip, cid);
        link.ip = ip;
        link.udp = Some(old);
        links.get_mut(&old)?.aliases.push(cid);
        self.bind_ip(ip, cid, true);
        self.active.fetch_sub(1, Relaxed);
        self.failovers.fetch_add(1, Relaxed);
        self.data.touch(old);
        Some(ip)
    }
    fn activate_udp(&self, cid: u64) {
        if let Ok(mut links) = self.links.lock()
            && let Some(link) = links.get_mut(&cid)
        {
            if link.udp.is_some() {
                return;
            }
            link.writer = None;
            if self.allowed.lookup_out(link.ip.into()) != Some(cid) {
                self.bind_ip(link.ip, cid, true);
            }
        }
    }
    // TCP FIN after migration restores the retained UDP owner only if still current.
    fn disconnect(&self, cid: u64) -> Option<()> {
        let mut links = self.links.lock().ok()?;
        let link = links.get_mut(&cid)?;
        link.writer = None;
        drop(link.stop.take());
        let old = link.udp?;
        let ip = link.ip;
        links.get_mut(&old)?.aliases.retain(|id| *id != cid);
        let mut pool = self.pool.lock().ok()?;
        if pool.used.get(&ip) == Some(&cid) {
            pool.used.insert(ip, old);
            self.bind_ip(ip, old, true);
        }
        self.bind_ip(ip, cid, false);
        self.data.remove_if_inactive(cid, Duration::ZERO);
        links.remove(&cid);
        self.registered.fetch_sub(1, Relaxed);
        Some(())
    }
    fn remove(&self, cid: u64, ttl: Duration) -> Option<()> {
        let mut links = self.links.lock().ok()?;
        let ip = links.get(&cid).filter(|p| p.udp.is_none())?.ip;
        let mut pool = self.pool.lock().ok()?;
        self.data.remove_if_inactive(cid, ttl).then_some(())?;
        let primary = links.remove(&cid)?;
        self.bind_ip(ip, cid, false);
        let removed = 1 + primary.aliases.len();
        for alias in primary.aliases {
            self.data.remove_if_inactive(alias, Duration::ZERO);
            self.bind_ip(ip, alias, false);
            links.remove(&alias);
        }
        self.registered.fetch_sub(removed, Relaxed);
        pool.used.remove(&ip);
        self.active.fetch_sub(1, Relaxed);
        Some(())
    }
    async fn read_peer<F: std::future::Future<Output = bool>>(&self, cid: u64, stream: TcpStream, mut deliver: impl FnMut(BytesMut) -> F) {
        let (mut r, w) = stream.into_split();
        let (stop, mut closed) = tokio::sync::oneshot::channel();
        if let Ok(mut links) = self.links.lock()
            && let Some(link) = links.get_mut(&cid)
        {
            link.writer = Some(Arc::new(tokio::sync::Mutex::new(w)));
            link.stop = Some(stop);
        } else {
            return;
        }
        let mut udp = None;
        loop {
            let record = tokio::select! { _ = &mut closed => break, v = read_record(&mut r, 0x17, PEER_TTL) => v };
            let Some(msg) = record.ok().and_then(parse_tcp_message) else { break };
            if let TcpMsg::Migration(old, mcid, seq, ct) = msg {
                if mcid != cid || self.data.verify_migration(old, cid, seq, &ct, PEER_TTL).is_err() || self.adopt(cid, old).is_none() {
                    break;
                }
                udp = Some(old);
                log("failover", Some(old));
            } else if let TcpMsg::Control(h, ct) = msg {
                if h.conn_id != cid {
                    break;
                }
                let reply = match self.data.handle_control(h, &ct, false) {
                    Ok(reply) => reply,
                    Err(kestrel_transport::TransportError::Crypto(kestrel_crypto::CryptoError::Replay)) => continue,
                    Err(_) => break,
                };
                if let Some(old) = udp {
                    self.data.touch(old);
                }
                if let Some(frame) = reply
                    && let Some(w) = self.writer(cid)
                    && !matches!(timeout(DEADLINE, write_control(&mut *w.lock().await, &frame)).await, Ok(Ok(())))
                {
                    break;
                }
            } else if let TcpMsg::Frame(fr) = msg {
                if fr.conn_id != cid {
                    break;
                }
                let Ok(plain) = self.data.open_tcp_frame(fr) else { break };
                if let Some(old) = udp {
                    self.data.touch(old);
                }
                if self.allowed.allows_in(&plain, cid) && valid_packet_in(&plain, Some(self.net)) {
                    let size = plain.len();
                    if deliver(plain).await {
                        self.data.record_bytes(cid, size, false);
                    }
                }
            }
        }
        self.disconnect(cid);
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
#[command(version)]
struct Args {
    #[arg(long)]
    cleanup: bool,
    #[arg(long, default_value = "server.toml")]
    config: String,
    #[arg(long)]
    auto_route: bool,
    #[arg(long)]
    verbose: bool,
    #[arg(long)]
    log_json: bool,
}

static JSON: AtomicBool = AtomicBool::new(false);
fn event(json: bool, name: &'static str, cid: Option<u64>) -> String {
    if json {
        json!({"event":name,"cid_tag":cid.map(cid_tag)}).to_string()
    } else if let Some(id) = cid {
        format!("peer {} {name}", cid_tag(id))
    } else {
        format!("kestreld {name}")
    }
}
fn log(name: &'static str, cid: Option<u64>) {
    eprintln!("{}", event(JSON.load(Relaxed), name, cid));
}
fn die<E: std::fmt::Debug>(e: E) -> ! {
    if JSON.load(Relaxed) {
        log("startup_failed", None);
    } else {
        eprintln!("kestreld: {e:?}");
    }
    // process::exit skips Drop: undo any routes/nft already installed (HIGH-01).
    run_panic_undo();
    std::process::exit(1)
}

fn random_conn_id() -> Result<u64, String> {
    getrandom::u64().map(|n| n | 1).map_err(|e| e.to_string())
}

struct Control {
    path: String,
    inode: (u64, u64),
    listener: UnixListener,
}

#[derive(serde::Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase")]
enum Command {
    Status,
    Peers,
    Kick { cid_tag: String },
    Rotate,
    Metrics,
}

impl Control {
    fn bind(path: &str) -> io::Result<Self> {
        if let Some(dir) = Path::new(path).parent() {
            fs::create_dir_all(dir)?;
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_socket()
                || meta.uid() != rustix::process::geteuid().as_raw()
                || !matches!(std::os::unix::net::UnixStream::connect(path), Err(e) if e.kind() == io::ErrorKind::ConnectionRefused)
            {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            if !Self::same_socket(path, (meta.dev(), meta.ino())) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            fs::remove_file(path)?;
        }
        let socket = tokio::net::UnixSocket::new_stream()?;
        // Linux copies the socket's mode to the filesystem at bind, subject to umask.
        #[cfg(target_os = "linux")]
        rustix::fs::fchmod(&socket, rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR)?;
        socket.bind(path)?;
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() || meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let control = Self { path: path.into(), inode: (meta.dev(), meta.ino()), listener: socket.listen(1024)? };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(control)
    }
    fn same_socket(path: &str, inode: (u64, u64)) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket() && inode == (m.dev(), m.ino()))
    }
    async fn serve(&self, server: Arc<Server>) {
        let slots = Arc::new(tokio::sync::Semaphore::new(16));
        loop {
            let Ok((stream, _)) = self.listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if stream.peer_cred().is_ok_and(|c| c.uid() == rustix::process::geteuid().as_raw() && c.gid() == rustix::process::getegid().as_raw())
                && let Ok(permit) = slots.clone().try_acquire_owned()
            {
                let s = server.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = timeout(DEADLINE, s.request(stream)).await;
                });
            }
        }
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        if Self::same_socket(&self.path, self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Server {
    async fn reload(&self) -> bool {
        let _serial = self.reload_lock.lock().await;
        let path = self.config.clone();
        let result = tokio::task::spawn_blocking(move || credentials(&load_server(&path).ok()?)).await;
        let ok = result.ok().flatten().is_some_and(|(keys, cfg)| self.stealth.rotate(keys, cfg).is_ok());
        log(if ok { "rotated" } else { "rotation_failed" }, None);
        ok
    }
    fn metrics(&self) -> String {
        let (s, t) = (&self.stealth, &self.data.totals);
        format!(
            concat!(
                "# TYPE kestrel_peers_active gauge\nkestrel_peers_active {}\n",
                "# TYPE kestrel_handshakes_total counter\nkestrel_handshakes_total{{result=\"success\"}} {}\nkestrel_handshakes_total{{result=\"failure\"}} {}\n",
                "# TYPE kestrel_decoy_relays_total counter\nkestrel_decoy_relays_total {}\n",
                "# TYPE kestrel_bytes_tx_total counter\nkestrel_bytes_tx_total {}\n",
                "# TYPE kestrel_bytes_rx_total counter\nkestrel_bytes_rx_total {}\n",
                "# TYPE kestrel_fec_recovered_total counter\nkestrel_fec_recovered_total {}\n",
                "# TYPE kestrel_failovers_total counter\nkestrel_failovers_total {}\n"
            ),
            self.active.load(Relaxed),
            s.accepted.load(Relaxed),
            s.rejected.load(Relaxed),
            s.relays.load(Relaxed),
            t.tx.load(Relaxed),
            t.rx.load(Relaxed),
            t.fec.load(Relaxed),
            self.failovers.load(Relaxed)
        )
    }
    fn peers(&self) -> Option<Value> {
        // Copy counters under the guards. Formatting and socket I/O use only this snapshot.
        let links = self.links.lock().ok()?;
        let peers = self.data.peers.read().ok()?;
        let mut rows = Vec::with_capacity(links.len());
        for (&cid, p) in links.iter().filter(|(_, p)| p.udp.is_none()) {
            let peer = peers.get(&cid)?;
            let tcp = self.allowed.lookup_out(p.ip.into()).and_then(|id| links.get(&id)).is_some_and(|l| l.writer.is_some());
            let t = &peer.traffic;
            rows.push((p.tag.clone(), p.client, p.ip, tcp, t.tx.load(Relaxed), t.rx.load(Relaxed), t.fec.load(Relaxed), peer.last_seen.elapsed().as_secs()));
        }
        drop(peers);
        drop(links);
        Some(Value::Array(
            rows.into_iter()
                .map(|(tag, client, ip, tcp, tx, rx, fec, idle)| {
                    json!({
                        "cid_tag": tag, "client_id": hex::encode(client), "ipv4": ip, "ipv6": self.ipv6(ip), "transport": if tcp {"tcp"} else {"udp"},
                        "tx_bytes": tx, "rx_bytes": rx, "fec_recovered": fec, "idle_secs": idle
                    })
                })
                .collect(),
        ))
    }
    fn kick(&self, tag: &str) -> Option<()> {
        let cid = {
            let links = self.links.lock().ok()?;
            let mut ids = links.iter().filter_map(|(&id, p)| (p.udp.is_none() && p.tag == tag).then_some(id));
            let cid = ids.next()?;
            if ids.next().is_some() {
                return None;
            }
            cid
        };
        self.remove(cid, Duration::ZERO)?;
        log("kicked", Some(cid));
        Some(())
    }
    async fn request(&self, mut stream: UnixStream) -> io::Result<()> {
        let mut line = Vec::new();
        BufReader::new((&mut stream).take(4096)).read_until(b'\n', &mut line).await?;
        let result = match line.strip_suffix(b"\n").and_then(|data| serde_json::from_slice(data).ok()) {
            Some(Command::Status) => self.pool.lock().ok().map(|p| {
                json!({
                    "version": env!("CARGO_PKG_VERSION"), "uptime_secs": self.stealth.started.elapsed().as_secs(),
                    "peers_active": self.active.load(Relaxed), "pool_used": p.used.len(), "pool_available": p.capacity()-p.used.len()
                })
            }),
            Some(Command::Peers) => self.peers(),
            Some(Command::Kick { cid_tag }) => Some(json!({"ok": self.kick(&cid_tag).is_some()})),
            Some(Command::Rotate) => Some(json!({"ok": self.reload().await})),
            Some(Command::Metrics) => return stream.write_all(self.metrics().as_bytes()).await,
            None => None,
        };
        stream.write_all(format!("{}\n", result.unwrap_or_else(|| json!({"ok":false}))).as_bytes()).await
    }
    async fn udp(self: Arc<Self>, tun: Arc<OsTun>, ipv6: bool) {
        let mut buffers = [[0; UDP_BUFFER_LEN]; BATCH];
        let sock = self.data.socket();
        loop {
            let Ok(sources) = receive_batch(&sock, ipv6, &mut buffers).await else { continue };
            for (b, source) in buffers.iter().zip(sources) {
                let Some((n, from)) = source else { continue };
                let Ok((probe, packets)) = self.data.receive_datagram(&b[..n], from) else { continue };
                if let Some(h) = probe {
                    self.activate_udp(h.conn_id);
                    let _ = self.data.reply_probe(h, from).await;
                }
                for (socket, frame, addr) in self.data.take_controls() {
                    let _ = socket.send_to(&frame, addr).await;
                }
                for (cid, _, plain) in packets {
                    self.activate_udp(cid);
                    if self.allowed.allows_in(&plain, cid) && valid_packet_in(&plain, Some(self.net)) && tun.send_packet(&plain).await.is_ok() {
                        self.data.record_bytes(cid, plain.len(), false);
                    }
                }
            }
        }
    }
    async fn send_tcp(&self, w: &mut OwnedWriteHalf, cid: u64, packet: Option<&[u8]>) -> Option<()> {
        if let Some(frame) = self.data.poll_control(cid, true).ok()? {
            write_control(w, &frame).await.ok()?;
        }
        if let Some(p) = packet {
            let (seq, ct) = seal_tcp(self.data.session(cid)?.as_ref(), p).ok()?;
            write_tcp_frame(w, cid, seq, &ct).await.ok()?;
        }
        Some(())
    }
    async fn send(&self, cid: u64, packet: Option<&[u8]>) -> Option<()> {
        let t = &self.data;
        if let Some(w) = self.writer(cid) {
            let mut w = w.lock().await;
            if !matches!(timeout(DEADLINE, self.send_tcp(&mut w, cid, packet)).await, Ok(Some(()))) {
                self.disconnect(cid);
                let _ = w.shutdown().await;
                return None;
            }
        } else {
            if let Some(frame) = t.poll_control(cid, false).ok()? {
                t.socket().send_to(&frame, t.addr_of(cid)?).await.ok()?;
            }
            if let Some(p) = packet {
                let ((sock, dg, addr), fec) = t.prepare_send_with_fec(cid, p).ok()?;
                send_datagrams(&sock, addr, &dg, fec.as_ref().map(|(_, dg, _)| dg.as_ref())).await.ok()?;
            }
        }
        if let Some(p) = packet {
            t.record_bytes(cid, p.len(), true);
        }
        Some(())
    }
    async fn outbound(self: Arc<Self>, tun: Arc<OsTun>) {
        let mut b = BytesMut::zeroed(UDP_BUFFER_LEN);
        while let Ok(n) = tun.recv_packet(&mut b).await {
            let p = &b[..n];
            if valid_packet_in(p, Some(self.net))
                && let Some(cid) = self.allowed.route_out(p)
                && cid != 0
                && self.send(cid, Some(p)).await.is_none()
            {
                log("send_failed", Some(cid));
            }
        }
    }
    async fn maintenance(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut phase = 0;
        loop {
            tick.tick().await;
            let ids = self.data.peers.read().map(|p| p.keys().skip(phase).step_by(8).copied().collect::<Vec<_>>()).unwrap_or_default();
            for cid in ids {
                self.send(cid, None).await;
            }
            phase = (phase + 1) % 8;
        }
    }
    async fn reap(self: Arc<Self>) {
        let mut idle = tokio::time::interval(Duration::from_secs(30));
        loop {
            idle.tick().await;
            self.stealth.expire_grace();
            for cid in self.data.inactive_since(PEER_TTL) {
                self.remove(cid, PEER_TTL);
            }
        }
    }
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
    JSON.store(args.log_json, Relaxed);
    std::panic::set_hook(Box::new(|_| {
        log("panic", None);
        run_panic_undo();
    }));
    let mut hup = signal(SignalKind::hangup()).ok();
    let mut term = signal(SignalKind::terminate()).ok();
    let mut intr = signal(SignalKind::interrupt()).ok();
    let cfg = load_server(&args.config).unwrap_or_else(|e| die(e));
    let bind: SocketAddr = cfg.listen.parse().unwrap_or_else(|e| die(e));
    let server = Arc::new(Server::new(args.config, &cfg).unwrap_or_else(|| die("server configuration or UDP bind failed")));
    let base_ip6 = cfg.tun_ip6.parse::<Ipv6Addr>().unwrap_or_else(|e| die(e));
    let _hop_nft = match cfg.udp_port_range {
        Some(r) => NftGuard::hop(bind.port(), r).await.inspect_err(|_| log("port_hop_failed", None)).ok(),
        None => None,
    };
    let tun = Arc::new(OsTun::create_with_net(&cfg.tun_name, server.net).await.unwrap_or_else(|e| die(e)));
    tun.reconfigure_v6(base_ip6).await.unwrap_or_else(|e| die(e));
    tun.add_routes(&cfg.allowed_ips).await.unwrap_or_else(|e| die(e));
    let mut routes = RouteGuard::empty();
    if (cfg.auto_route || args.auto_route) && routes.apply_server().await.is_err() {
        log("auto_route_failed", None);
    }
    let listener = TcpListener::bind(bind).await.unwrap_or_else(|e| die(e));
    let hs_sem = Arc::new(tokio::sync::Semaphore::new(256));
    let control = cfg.control_socket.as_deref().map(Control::bind).transpose().unwrap_or_else(|e| die(e));
    drop(cfg);
    tokio::spawn(server.clone().udp(tun.clone(), bind.is_ipv6()));
    tokio::spawn(server.clone().outbound(tun.clone()));
    tokio::spawn(server.clone().maintenance());
    tokio::spawn(server.clone().reap());
    let management = async {
        if let Some(c) = &control {
            c.serve(server.clone()).await;
        }
        std::future::pending::<()>().await
    };
    tokio::pin!(management);
    log("listening", None);
    loop {
        let (stream, addr) = tokio::select! {
            accepted = listener.accept() => match accepted { Ok(v) => v, Err(_) => continue },
            _ = &mut management => break,
            _ = terminated(&mut hup) => { server.reload().await; continue; },
            _ = terminated(&mut term) => break,
            _ = terminated(&mut intr) => break,
        };

        let (s, io, sem) = (server.clone(), tun.clone(), hs_sem.clone());
        tokio::spawn(async move {
            let Ok(Ok(permit)) = timeout(Duration::from_secs(1), sem.acquire_owned()).await else { return };
            let Ok((Some(hs), mut stream)) = s.stealth.handle(stream).await else { return };
            let _ = stream.set_nodelay(true);
            let Ok(cid) = random_conn_id() else { return };
            let Some(frame) = s.register(cid, addr, hs.info.client_id, hs.accepted.session) else { return };
            if !matches!(timeout(DEADLINE, stream.write_all(&frame)).await, Ok(Ok(()))) {
                s.remove(cid, Duration::ZERO);
                return;
            }
            drop(permit);
            log("assigned", Some(cid));
            s.read_peer(cid, stream, |plain| {
                let io = &io;
                async move { io.send_packet(&plain).await.is_ok() }
            })
            .await;
        });
    }
    if args.verbose && !args.log_json {
        eprintln!("fec_recovered_total={}", kestrel_transport::fec_recovered_total());
    }
    log("stopped", None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_crypto::{KemKeypair, alloc, session_pair};
    use kestrel_transport::{ClientTransport, RecvEvent};

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e:?}"))
    }
    const LOCAL: &str = "127.0.0.1:0";
    fn fixture() -> (Arc<Server>, ServerConfig) {
        let (mut c, path): (ServerConfig, _) = (ok(toml::from_str(include_str!("../../../../server.toml.example"))), std::env::temp_dir().join(format!("kestrel-{}", ok(random_conn_id()))));
        (c.listen, c.fallback_addr, c.stealth_psk, c.server_seed_hex) = (LOCAL.into(), LOCAL.into(), "42".repeat(32), "01".repeat(64));
        (Arc::new(Server::new(path.display().to_string(), &c).expect("server")), c)
    }
    async fn command(s: &Arc<Server>, cmd: &str) -> Value {
        let path = format!("{}.sock", s.config);
        let control = ok(Control::bind(&path));
        assert_eq!(ok(fs::symlink_metadata(&path)).mode() & 0o777, 0o600);
        let client = async {
            let (mut stream, mut out) = (ok(UnixStream::connect(&path).await), String::new());
            ok(stream.write_all(format!("{}\n", json!({"cmd":cmd,"cid_tag":cid_tag(CID)})).as_bytes()).await);
            ok(stream.read_to_string(&mut out).await);
            serde_json::from_str(&out).unwrap_or(Value::String(out))
        };
        let reply = tokio::select! { v = client => v, _ = control.serve(s.clone()) => panic!("listener closed") };
        drop(control);
        assert!(!Path::new(&path).exists());
        reply
    }
    const CID: u64 = 0xabcde09876543211;
    #[tokio::test]
    async fn unix_status_peers_kick_and_cleanup() {
        let ((s, _), ip) = (fixture(), Ipv4Addr::new(10, 0, 0, 2));
        ok(fs::write(&s.config, b"keep"));
        assert!(Control::bind(&s.config).is_err() && ok(fs::read(&s.config)) == b"keep");
        ok(fs::remove_file(&s.config));
        drop(ok(UnixListener::bind(format!("{}.sock", s.config))));
        s.register(CID, ok(LOCAL.parse()), [1; 4], ok(session_pair()).1).expect("assigned");
        let (status, peers) = (command(&s, "status").await, command(&s, "peers").await);
        assert_eq!(s.registered.swap(MAX_REGISTERED_PEERS, Relaxed), 1);
        assert!(s.register(89, ok(LOCAL.parse()), [1; 4], ok(session_pair()).1).is_none() && s.pool.lock().is_ok_and(|p| p.used.len() == 1) && ok(s.data.peers.read()).len() == 1);
        s.registered.store(1, Relaxed);
        assert!(status["version"] == env!("CARGO_PKG_VERSION") && status["peers_active"] == 1 && status["pool_available"] == 252 && status["pool_used"] == 1);
        assert!(peers[0]["cid_tag"] == cid_tag(CID) && peers[0]["client_id"] == "01010101" && peers[0]["ipv4"] == "10.0.0.2" && peers[0]["ipv6"] == "fd00:6b65:7374::2");
        s.register(88, ok(LOCAL.parse()), [1; 4], ok(session_pair()).1).expect("temporary");
        assert_eq!(s.adopt(88, CID), Some(ip));
        assert_eq!(ok(s.pool.lock()).used.len(), 1);
        assert_eq!(command(&s, "kick").await["ok"], true);
        assert_eq!(s.registered.load(Relaxed), 0);
        assert!(command(&s, "status").await["pool_available"] == 253 && s.allowed.dynamic_hosts().is_empty() && ok(s.data.peers.read()).is_empty());
    }
    #[tokio::test]
    async fn cidr_pool_wraps_without_dual_stack_collisions() {
        let (_, mut c) = fixture();
        (c.tun_ip, c.tunnel_cidr) = ("10.0.1.7".into(), Some("10.0.0.0/22".into()));
        let (s, mut v6) = (Server::new(String::new(), &c).expect("server"), std::collections::HashSet::new());
        for cid in 0..1021 {
            let mut r = IpPool::reserve(&s.pool, cid).expect("pool");
            assert!(v6.insert(s.ipv6(r.ip)) && ![s.net.network(), s.net.broadcast(), s.net.addr()].contains(&r.ip));
            r.committed = true;
        }
        assert!(!v6.contains(&ok(c.tun_ip6.parse::<Ipv6Addr>())) && IpPool::reserve(&s.pool, 1021).is_none());
        let hole = Ipv4Addr::new(10, 0, 2, 0);
        ok(s.pool.lock()).used.remove(&hole);
        assert_eq!(IpPool::reserve(&s.pool, 1022).expect("wrap").ip, hole);
        let (mut client, server) = ok(session_pair());
        let frame = s.register(CID, ok(LOCAL.parse()), [0; 4], server).expect("assign");
        assert_eq!(ok(kestrel_transport::read_assignment_in(&mut frame.as_slice(), &mut client, DEADLINE, Some(s.net)).await), (CID, hole, s.ipv6(hole)));
        assert!(["10.0.0.0/15", "10.0.1.0/25", "10.1.0.0/16"].iter().all(|net| tunnel_net(Some(net), Some(&c.tun_ip)).is_err()));
    }
    async fn handshake(s: &Server, seed: u8, psk: u8, id: u8) -> Option<(kestrel_crypto::Session, kestrel_crypto::Session)> {
        let (mut client, (server, _)) = tcp_pair().await;
        let (ek, cfg) = (ok(KemKeypair::from_seed([seed; 64])).ek, kestrel_stealth::StealthConfig { stealth_psk: [psk; 32], client_id: [id; 4], ..Default::default() });
        let (a, b) = tokio::join!(kestrel_transport::client_handshake(&mut client, &ek, &cfg, DEADLINE), s.stealth.handle(server));
        Some((a.ok()?, b.ok()?.0?.accepted.session))
    }
    #[tokio::test]
    async fn live_rotation_preserves_session_and_expires_grace() {
        let (s, mut c) = fixture();
        let (client, server) = handshake(&s, 1, 0x42, 0).await.expect("initial");
        s.register(CID, ok(LOCAL.parse()), [0; 4], server).expect("register");
        let client = Mutex::new(client);
        (c.stealth_psk, c.server_seed_hex) = ("33".repeat(32), "02".repeat(64));
        c.rotation_keys.push(kestrel_cli::RotationKeyConfig { seed_hex: "03".repeat(64), valid_from: 0, valid_until: 4_000_000_000 });
        c.client_quotas.push(kestrel_cli::ClientQuota { client_id: [1; 4], handshakes: 16 });
        let valid = ok(toml::to_string(&c));
        for (config, want) in [("bad =".into(), false), (valid.clone(), true), (valid.replace("handshakes = 16", "handshakes = 0"), false)] {
            ok(fs::write(&s.config, config));
            ok(fs::set_permissions(&s.config, fs::Permissions::from_mode(0o600)));
            assert_eq!(command(&s, "rotate").await["ok"], want);
            let (seq, ct) = ok(seal_tcp(&client, b"live"));
            assert_eq!(ok(s.data.open_tcp(CID, seq, &ct)), b"live");
        }
        ok(fs::remove_file(&s.config));
        assert_eq!(command(&s, "rotate").await["ok"], false);
        for (seed, psk, id, want) in [(2, 0x33, 1, true), (3, 0x33, 1, true), (2, 0x42, 1, true), (2, 0x33, 0, false), (1, 0x33, 1, false)] {
            assert_eq!(handshake(&s, seed, psk, id).await.is_some(), want);
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
        assert!(handshake(&s, 2, 0x42, 1).await.is_none() && handshake(&s, 2, 0x33, 1).await.is_some());
    }
    #[tokio::test]
    async fn metrics_and_json_redact_secrets() {
        let ((s, c), sink) = (fixture(), ok(UdpSocket::bind(LOCAL).await));
        s.register(CID, ok(sink.local_addr()), [0; 4], handshake(&s, 1, 0x42, 0).await.expect("handshake").1).expect("register");
        s.send(CID, Some(b"sent")).await.expect("UDP");
        let (metrics, line) = (command(&s, "metrics").await, event(Args::parse_from(["kestreld", "--log-json"]).log_json, "assigned", Some(CID)));
        let out = metrics.as_str().expect("metrics");
        assert!(out.contains("kestrel_peers_active 1\n") && out.contains("kestrel_handshakes_total{result=\"success\"} 1\n") && out.contains("kestrel_bytes_tx_total 4\n"));
        assert_eq!(ok(serde_json::from_str::<Value>(&line))["cid_tag"], cid_tag(CID));
        assert!([&c.stealth_psk, &c.server_seed_hex, &CID.to_string(), &format!("{CID:x}")].into_iter().all(|v| !out.contains(v) && !line.contains(v)));
    }
    fn packet(ip: Ipv4Addr, v6: bool, reply: bool) -> Vec<u8> {
        let (assign_v6, (src, dst)) =
            (|ip: Ipv4Addr| Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, ip.octets()[3] as u16), if reply { (Ipv4Addr::new(10, 0, 0, 1), ip) } else { (ip, Ipv4Addr::new(10, 0, 0, 1)) });
        if v6 {
            [&[0x60, 0, 0, 0, 0, 0, 58, 64][..], &assign_v6(src).octets(), &assign_v6(dst).octets()].concat()
        } else {
            [&[0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0][..], &src.octets(), &dst.octets()].concat()
        }
    }
    async fn tcp_pair() -> (TcpStream, (TcpStream, SocketAddr)) {
        let listener = ok(TcpListener::bind(LOCAL).await);
        (ok(TcpStream::connect(ok(listener.local_addr())).await), ok(listener.accept().await))
    }
    async fn migration_case(legitimate: bool) {
        let (old, new, (s, _), ip, (a, a_server), (mut b, b_server), (mut stream, (peer, addr))) =
            (7, 77, fixture(), Ipv4Addr::new(10, 0, 0, 2), ok(session_pair()), ok(session_pair()), tcp_pair().await);
        let source = if legitimate { "127.0.0.2:1234".parse().expect("changed IP") } else { addr };
        s.register(old, source, [0; 4], a_server).expect("old");
        s.register(new, addr, [0; 4], b_server).expect("new");
        let ((tx, mut rx), t) = (tokio::sync::mpsc::channel(1), s.clone());
        let task = tokio::spawn(async move { t.read_peer(new, peer, |p| std::future::ready(tx.try_send(p).is_ok())).await });
        let seq = b.tx_seq();
        let proof = kestrel_transport::migration_proof(if legitimate { a.master_secret() } else { b.master_secret() }, old, new, seq);
        let mut body = alloc(24);
        body[kestrel_crypto::HEADROOM..].copy_from_slice(&[old.to_be_bytes().as_slice(), &proof].concat());
        ok(b.seal(&kestrel_transport::migrate_aad(old, new, seq), &mut body));
        ok(kestrel_transport::write_migration_frame(&mut stream, old, new, seq, &body[kestrel_crypto::HEADROOM..]).await);
        let packet = packet(ip, false, false);
        let (seq, body) = ok(seal_tcp(&Mutex::new(b), &packet));
        let _ = write_tcp_frame(&mut stream, new, seq, &body).await;
        let delivered = ok(timeout(Duration::from_secs(1), rx.recv()).await);
        assert_eq!(delivered.as_deref(), legitimate.then_some(packet.as_slice()));
        if legitimate {
            assert_eq!(ok(s.pool.lock()).used.get(&ip), Some(&new));
            let peers = command(&s, "peers").await;
            assert!(peers[0]["cid_tag"] == cid_tag(old) && peers[0]["transport"] == "tcp" && peers[0]["rx_bytes"] == packet.len());
        }
        drop(stream);
        ok(ok(tokio::time::timeout(Duration::from_secs(1), task).await));
        assert_eq!(ok(s.pool.lock()).used.get(&ip), Some(&old));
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
        let ((udp, tcp, other), [ip, ip_other]) = ((7, 77, 9), [2, 3].map(|i| Ipv4Addr::new(10, 0, 0, i)));
        let ((s, config), (client, server_session), listener) = (fixture(), ok(session_pair()), ok(TcpListener::bind(LOCAL).await));
        let (ek, cfg) = (ok(KemKeypair::from_seed([1; 64])).ek, credentials(&config).expect("keys").1);
        let (t, sock, allowed) = (&s.data, s.data.socket(), &s.allowed);
        let mut c = ok(ClientTransport::new(ok(LOCAL.parse()), ok(sock.local_addr()), ok(listener.local_addr()), udp, client, None));
        s.register(udp, ([127, 0, 0, 1], c.probe_source_port()).into(), [0; 4], server_session).expect("udp");
        s.register(other, ok(LOCAL.parse()), [0; 4], ok(session_pair()).1).expect("other");
        let ((delivered, mut received), peer) = (tokio::sync::mpsc::channel(4), s.clone());
        let server = tokio::spawn(async move {
            let (stream, addr) = ok(listener.accept().await);
            let (hs, mut stream) = ok(peer.stealth.handle(stream).await);
            ok(stream.write_all(&peer.register(tcp, addr, [0; 4], hs.expect("hs").accepted.session).expect("assign")).await);
            peer.read_peer(tcp, stream, |p| std::future::ready(delivered.try_send(p).is_ok())).await;
        });
        (0..10).for_each(|_| c.note_sent());
        tokio::time::sleep(Duration::from_millis(2010)).await;
        assert!(ok(c.maybe_failover(&ek, &cfg).await));
        for v6 in [false, true] {
            let p = packet(ip, v6, false);
            ok(c.send(&p).await);
            assert_eq!(ok(tokio::time::timeout(Duration::from_secs(1), received.recv()).await).expect("TCP data"), p);
            assert!(allowed.allows_in(&packet(ip, v6, false), udp));
        }
        assert_eq!(ok(s.pool.lock()).used.len(), 2); // Temporary TCP address was released.
        assert!(s.metrics().contains("kestrel_failovers_total 1\n") && s.metrics().contains("kestrel_bytes_rx_total 60\n"));
        c.rebind_primary_socket();
        ok(c.send_probes().await);
        let mut raw = BytesMut::new();
        let (_, from) = ok(t.recv_from(&mut raw).await);
        let h = t.check_probe_from(&raw, from).expect("authenticated probe");
        s.activate_udp(h.conn_id);
        let dg = t.build_probe_reply(h).expect("production Pong");
        ok(sock.send_to(&dg, from).await);
        assert!(matches!(ok(tokio::time::timeout(Duration::from_secs(1), c.recv_once()).await), Some(Ok(RecvEvent::Pong))));
        ok(ok(tokio::time::timeout(Duration::from_secs(1), server).await));
        assert!(c.failback_done());
        assert!(!c.on_tcp());
        assert_eq!(ok(s.pool.lock()).used.get(&ip), Some(&udp));
        assert!(ok(s.links.lock()).values().all(|p| p.writer.is_none()));
        for v6 in [false, true] {
            assert_eq!(allowed.route_out(&packet(ip, v6, true)), Some(udp));
            assert_eq!(allowed.route_out(&packet(ip_other, v6, true)), Some(other));
            assert!(!allowed.allows_in(&packet(ip_other, v6, false), udp));
            let p = packet(ip, v6, false);
            ok(c.send(&p).await);
            let (cid, _, plain) = loop {
                let (_, from) = ok(ok(timeout(Duration::from_secs(1), t.recv_from(&mut raw)).await));
                let (probe, packets) = ok(t.receive_datagram(&raw, from));
                probe.into_iter().for_each(|h| s.activate_udp(h.conn_id));
                if let Some(data) = packets.into_iter().next() {
                    break data;
                }
            };
            s.activate_udp(cid);
            assert_eq!(cid, udp);
            assert_eq!(plain, p);
            assert!(allowed.allows_in(&plain, cid));
            let p = packet(ip, v6, true);
            s.send(udp, Some(&p)).await.expect("UDP reply");
            assert_eq!(ok(c.recv().await), p);
            assert!(!ok(c.maybe_failover(&ek, &cfg).await));
        }
        assert_eq!(ok(s.pool.lock()).used.len(), 2);
        assert_eq!(t.peers.read().expect("peers").len(), 2);
        for id in [tcp, 777] {
            s.register(id, ok(LOCAL.parse()), [0; 4], ok(session_pair()).1).expect("temporary");
        }
        assert_eq!(s.adopt(tcp, udp), Some(ip));
        assert_eq!(s.adopt(777, udp), Some(ip));
        s.disconnect(tcp);
        assert_eq!(ok(s.pool.lock()).used.get(&ip), Some(&777));
        for v6 in [false, true] {
            assert_eq!(allowed.route_out(&packet(ip, v6, true)), Some(777));
            assert_eq!(allowed.route_out(&packet(ip_other, v6, true)), Some(other));
        }
        s.disconnect(777);
        assert_eq!(ok(s.pool.lock()).used.get(&ip), Some(&udp));
    }
}
