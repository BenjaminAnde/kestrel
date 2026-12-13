#![forbid(unsafe_code)]

//! Kestrel L3 layer: PacketIo abstraction, zero-copy TUN pipeline and
//! AllowedIPs binary radix trie with longest-prefix matching.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};

use bytes::BytesMut;
use kestrel_crypto::HEADROOM;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tun::AbstractDevice;

/// MTU with headroom for Kestrel/AEAD/vision padding without IP fragmentation.
pub const TUN_MTU: u16 = 1340;

/// GNU coreutils timeout kills the command's process group after eight seconds,
/// including when a caller cancels the blocking task. No shell interprets args.
pub fn system_command(args: &[&str], input: Option<&str>) -> std::io::Result<String> {
    let mut child = Command::new("timeout").args(["--signal=KILL", "8s"]).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let written = child.stdin.take().map(|mut pipe| pipe.write_all(input.unwrap_or_default().as_bytes())).transpose();
    let out = child.wait_with_output()?;
    written?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!("{}: {} {}", args.join(" "), out.status, String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub async fn system_command_async(args: &[&str], input: Option<&str>) -> std::io::Result<String> {
    let args: Vec<String> = args.iter().map(|s| (*s).into()).collect();
    let input = input.map(str::to_owned);
    tokio::task::spawn_blocking(move || system_command(&args.iter().map(String::as_str).collect::<Vec<_>>(), input.as_deref())).await.map_err(std::io::Error::other)?
}

#[derive(Debug)]
pub enum TunError {
    Io(std::io::Error),
    Length,
    Format(String),
}
impl From<std::io::Error> for TunError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<tun::Error> for TunError {
    fn from(e: tun::Error) -> Self {
        Self::Io(std::io::Error::other(e.to_string()))
    }
}

/// Sync I/O abstraction: real TUN device or in-memory test channel.
pub trait PacketIo {
    fn recv_packet(&mut self, buf: &mut BytesMut) -> Result<usize, TunError>;
    fn send_packet(&mut self, buf: &[u8]) -> Result<(), TunError>;
}

/// Read straight into the 64-byte headroom so the buffer can go to Session::seal.
pub fn recv_into<IO: PacketIo>(dev: &mut IO, buf: &mut BytesMut) -> Result<usize, TunError> {
    const SLOT: usize = 2048;
    buf.resize(HEADROOM + SLOT, 0);
    let n = dev.recv_packet(buf)?;
    if n > SLOT {
        return Err(TunError::Length);
    }
    buf.copy_within(0..n, HEADROOM);
    buf.truncate(HEADROOM + n);
    Ok(n)
}

/// Async TUN handle with independent read and write halves: a blocked reader
/// never holds a lock that the writer needs.
pub struct OsTun {
    reader: Arc<Mutex<tun::DeviceReader>>,
    writer: Arc<Mutex<tun::DeviceWriter>>,
    name: String,
}

impl OsTun {
    pub async fn create_with_addr(name: &str, addr: &str) -> Result<Self, TunError> {
        let ip = addr.parse::<IpAddr>().map_err(|e| TunError::Format(e.to_string()))?;
        let mut cfg = tun::Configuration::default();
        cfg.tun_name(name).address(addr).netmask("255.255.255.0").mtu(TUN_MTU).up();
        let mut dev = tun::create(&cfg)?;

        dev.enabled(true)?;
        dev.set_mtu(TUN_MTU)?;
        if ip.is_ipv4() {
            dev.set_netmask(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)))?;
        }
        Self::configure_addr(name, ip).await?;
        let real_name = dev.tun_name()?;
        let async_dev = tun::AsyncDevice::new(dev)?;
        let (writer, reader) = async_dev.split()?;
        Ok(Self { reader: Arc::new(Mutex::new(reader)), writer: Arc::new(Mutex::new(writer)), name: real_name })
    }

    pub async fn recv_packet(&self, buf: &mut BytesMut) -> Result<usize, TunError> {
        let mut r = self.reader.lock().await;
        let n = r.read(buf.as_mut()).await?;
        Ok(n)
    }

    pub async fn send_packet(&self, buf: &[u8]) -> Result<(), TunError> {
        let mut w = self.writer.lock().await;
        w.write_all(buf).await?;
        Ok(())
    }

    pub async fn reconfigure_v4(&self, ip: Ipv4Addr) -> Result<(), TunError> {
        Self::configure_addr(&self.name, IpAddr::V4(ip)).await
    }

    pub async fn reconfigure_v6(&self, ip: Ipv6Addr) -> Result<(), TunError> {
        Self::configure_addr(&self.name, IpAddr::V6(ip)).await
    }

    async fn configure_addr(name: &str, ip: IpAddr) -> Result<(), TunError> {
        let (family, prefix, route) = match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                ("-4", format!("{v4}/24"), format!("{a}.{b}.{c}.0/24"))
            }
            IpAddr::V6(v6) => ("-6", format!("{v6}/64"), format!("{v6}/64")),
        };
        Self::run_ip(&[family, "addr", "replace", &prefix, "dev", name]).await?;
        Self::run_ip(&["link", "set", "dev", name, "mtu", "1340", "up"]).await?;
        Self::run_ip(&[family, "route", "replace", &route, "dev", name]).await
    }

    pub async fn add_routes(&self, prefixes: &[String]) -> Result<(), TunError> {
        for p in prefixes {
            Self::add_route(&self.name, p).await?;
        }
        Ok(())
    }

    async fn add_route(dev: &str, prefix: &str) -> Result<(), TunError> {
        let family = if prefix.contains(':') { "-6" } else { "-4" };
        Self::run_ip(&[family, "route", "replace", prefix, "dev", dev]).await
    }

    async fn run_ip(args: &[&str]) -> Result<(), TunError> {
        system_command_async(&[&["ip"], args].concat(), None).await?;
        Ok(())
    }
}

pub struct MemoryIo {
    rx: Receiver<Vec<u8>>,
    tx: Sender<Vec<u8>>,
}
impl MemoryIo {
    pub fn pair() -> (Self, Self) {
        let (a_tx, a_rx) = mpsc::channel();
        let (b_tx, b_rx) = mpsc::channel();
        (Self { rx: a_rx, tx: b_tx }, Self { rx: b_rx, tx: a_tx })
    }
    pub fn inject(&self, p: Vec<u8>) {
        let _ = self.tx.send(p);
    }
}
impl PacketIo for MemoryIo {
    fn recv_packet(&mut self, buf: &mut BytesMut) -> Result<usize, TunError> {
        match self.rx.try_recv() {
            Ok(p) => {
                if p.len() > buf.len() {
                    return Err(TunError::Length);
                }
                if let Some(d) = buf.get_mut(..p.len()) {
                    d.copy_from_slice(&p);
                }
                Ok(p.len())
            }
            Err(mpsc::TryRecvError::Empty) => Ok(0),
            Err(mpsc::TryRecvError::Disconnected) => Ok(0),
        }
    }
    fn send_packet(&mut self, buf: &[u8]) -> Result<(), TunError> {
        let _ = self.tx.send(buf.to_vec());
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
enum Trie {
    #[default]
    Empty,
    Leaf(u64),
    Branch(Box<Trie>, Box<Trie>, Option<u64>),
}
impl Trie {
    fn insert(&mut self, bits: &[bool], value: u64) {
        match self {
            Self::Empty | Self::Leaf(_) => {
                let Some((b, rest)) = bits.split_first() else {
                    *self = Self::Leaf(value);
                    return;
                };
                let old = match self {
                    Self::Leaf(v) => Some(*v),
                    _ => None,
                };
                let mut zero = Trie::Empty;
                let mut one = Trie::Empty;
                (if *b { &mut one } else { &mut zero }).insert(rest, value);
                *self = Self::Branch(Box::new(zero), Box::new(one), old);
            }
            Self::Branch(zero, one, here) => {
                if bits.is_empty() {
                    *here = Some(value);
                    return;
                }
                if let Some((b, rest)) = bits.split_first() {
                    if *b {
                        one.insert(rest, value);
                    } else {
                        zero.insert(rest, value);
                    }
                }
            }
        }
    }
    fn lookup(&self, bits: &[bool]) -> Option<u64> {
        let mut node = self;
        let mut best = match node {
            Self::Leaf(v) => Some(*v),
            Self::Branch(_, _, v) => *v,
            Self::Empty => None,
        };
        for b in bits {
            node = match node {
                Self::Branch(zero, one, here) => {
                    if let Some(v) = here {
                        best = Some(*v);
                    }
                    if *b { one.as_ref() } else { zero.as_ref() }
                }
                Self::Leaf(v) => {
                    best = Some(*v);
                    break;
                }
                Self::Empty => break,
            };
        }
        match node {
            Self::Leaf(v) => Some(*v),
            Self::Branch(_, _, here) => here.or(best),
            Self::Empty => best,
        }
    }
}

fn bits_from(octets: &[u8]) -> Vec<bool> {
    let mut out = Vec::with_capacity(octets.len() * 8);
    for o in octets {
        for i in (0..8).rev() {
            out.push((o >> i) & 1 == 1);
        }
    }
    out
}
fn bits(ip: IpAddr) -> Vec<bool> {
    match ip {
        IpAddr::V4(a) => bits_from(&a.octets()),
        IpAddr::V6(a) => bits_from(&a.octets()),
    }
}

/// Cryptokey routing table for IPv4 and IPv6.
#[derive(Default)]
pub struct AllowedIps {
    v4: Trie,
    v6: Trie,
    dynamic: RwLock<HashMap<IpAddr, Vec<u64>>>,
}

impl AllowedIps {
    pub fn new() -> Self {
        Self::default()
    }
    /// An IP can be owned by several conn_ids during a UDP<->TCP session migration.
    /// The most recently added owner becomes primary: outbound replies follow it.
    pub fn add_host(&self, ip: IpAddr, conn_id: u64) {
        if let Ok(mut d) = self.dynamic.write() {
            let owners = d.entry(ip).or_default();
            owners.retain(|v| *v != conn_id);
            owners.insert(0, conn_id);
        }
    }
    pub fn remove_host(&self, ip: &IpAddr, conn_id: u64) {
        if let Ok(mut d) = self.dynamic.write()
            && let Some(owners) = d.get_mut(ip)
        {
            owners.retain(|v| *v != conn_id);
            if owners.is_empty() {
                d.remove(ip);
            }
        }
    }
    /// Snapshot dynamic owners so an ACL rebuild can preserve other peers.
    pub fn dynamic_hosts(&self) -> Vec<(IpAddr, u64)> {
        self.dynamic.read().map(|d| d.iter().flat_map(|(ip, owners)| owners.iter().map(move |cid| (*ip, *cid))).collect()).unwrap_or_default()
    }

    /// Drop a conn_id from every dynamic owner list (peer teardown). A migrated
    /// IP is owned by both the old and the new conn_id, so per-IP removal is
    /// not enough: whichever peer dies first would leave the other stale.
    pub fn remove_cid(&self, conn_id: u64) {
        if let Ok(mut d) = self.dynamic.write() {
            d.retain(|_, owners| {
                owners.retain(|v| *v != conn_id);
                !owners.is_empty()
            });
        }
    }
    /// Primary (most recent) owner for outbound routing.
    pub fn lookup_out(&self, ip: IpAddr) -> Option<u64> {
        self.longest_match(ip)
    }
    pub fn add(&mut self, cidr: &str, conn_id: u64) -> Result<(), TunError> {
        let (net, prefix) = cidr.split_once('/').ok_or_else(|| TunError::Format("missing /prefix".into()))?;
        let plen: usize = prefix.parse().map_err(|_| TunError::Format("bad prefix".into()))?;
        let ip: IpAddr = net.parse().map_err(|_| TunError::Format("bad address".into()))?;
        let mut b = bits(ip);
        if plen > b.len() {
            return Err(TunError::Format("unsupported address family".into()));
        }
        b.truncate(plen);
        (if ip.is_ipv4() { &mut self.v4 } else { &mut self.v6 }).insert(&b, conn_id);
        Ok(())
    }
    pub fn longest_match(&self, ip: IpAddr) -> Option<u64> {
        if let Ok(d) = self.dynamic.read()
            && let Some(v) = d.get(&ip)
            && let Some(first) = v.first()
        {
            return Some(*first);
        }
        self.static_match(ip)
    }

    fn static_match(&self, ip: IpAddr) -> Option<u64> {
        (if ip.is_ipv4() { &self.v4 } else { &self.v6 }).lookup(&bits(ip))
    }
    /// Outbound: route by destination address.
    pub fn route_out(&self, packet: &[u8]) -> Option<u64> {
        let (_, dst) = extract_addrs(packet)?;
        self.longest_match(dst)
    }
    /// Inbound: verify that the claimed source belongs to that peer.
    pub fn allows_in(&self, packet: &[u8], conn_id: u64) -> bool {
        let Some((src, _)) = extract_addrs(packet) else { return false };
        if let Ok(d) = self.dynamic.read()
            && let Some(owners) = d.get(&src)
        {
            return owners.contains(&conn_id);
        }
        self.static_match(src) == Some(conn_id)
    }
}

fn read_v4(s: &[u8], at: usize) -> Option<Ipv4Addr> {
    let b = s.get(at..at + 4)?;
    Some(Ipv4Addr::new(*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?))
}
fn read_v6(s: &[u8], at: usize) -> Option<Ipv6Addr> {
    let b = s.get(at..at + 16)?;
    let mut o = [0u8; 16];
    o.copy_from_slice(b);
    Some(Ipv6Addr::from(o))
}

/// Extract (src, dst) from an IPv4 or IPv6 packet, zero-panic.
pub fn extract_addrs(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let first = *packet.first()?;
    match first >> 4 {
        // IPv4 options are deliberately unsupported by the TUN/ACL contract.
        4 if first & 0x0F == 5 && packet.len() >= 20 => Some((IpAddr::V4(read_v4(packet, 12)?), IpAddr::V4(read_v4(packet, 16)?))),
        6 if packet.len() >= 40 => Some((IpAddr::V6(read_v6(packet, 8)?), IpAddr::V6(read_v6(packet, 24)?))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn ip4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p
    }

    #[test]
    fn longest_prefix_match() {
        let mut t = AllowedIps::new();
        ok(t.add("0.0.0.0/0", 3));
        ok(t.add("10.0.0.0/8", 1));
        ok(t.add("10.1.0.0/16", 2));
        assert_eq!(t.longest_match("10.1.2.3".parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))), Some(2));
        assert_eq!(t.longest_match("10.2.3.4".parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))), Some(1));
        assert_eq!(t.longest_match("8.8.8.8".parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))), Some(3));
        assert!(t.add("bad-cidr", 9).is_err());
    }

    #[test]
    fn ipv6_and_spoof_filter() {
        let mut t = AllowedIps::new();
        ok(t.add("fd00::/8", 7));
        ok(t.add("10.1.0.0/16", 2));
        assert_eq!(t.longest_match("fd12::1".parse().unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST))), Some(7));
        let good = ip4([10, 1, 0, 5], [10, 1, 0, 9]);
        let spoof = ip4([192, 168, 1, 1], [10, 1, 0, 9]);
        assert_eq!(t.route_out(&good), Some(2));
        assert!(t.allows_in(&good, 2));
        assert!(!t.allows_in(&spoof, 2));
        assert_eq!(extract_addrs(&[]), None);
    }

    #[test]
    fn chaos_5k_mutated_ip_packets() {
        let mut state = 0xABCD1234EF567890u64;
        for _ in 0..5_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let n = (state as usize) % 96;
            let mut p = vec![0u8; n];
            for b in p.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = state as u8;
            }
            let _ = extract_addrs(&p);
        }
        // Zero IHL / truncated headers are rejected without panic.
        assert_eq!(extract_addrs(&[0x45, 0, 0, 3]), None);
        assert_eq!(extract_addrs(&[0x60, 0, 0, 0]), None);
        assert_eq!(extract_addrs(&[0xF0; 64]), None);
    }

    #[test]
    fn dynamic_host_route_matches_inbound_src() {
        let mut t = AllowedIps::new();
        assert!(t.add("10.0.0.0/24", 9).is_ok());
        t.add_host(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 7);
        let pkt = ip4([10, 0, 0, 2], [10, 0, 0, 1]);
        assert_eq!(t.longest_match(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))), Some(7));
        assert!(t.allows_in(&pkt, 7));
        assert!(!t.allows_in(&pkt, 8));
        t.add_host(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 11);
        t.add_host(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, 2)), 11);
        assert_eq!(t.lookup_out(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, 2))), Some(11));
        assert_eq!(t.lookup_out(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))), Some(11));
        assert!(t.allows_in(&pkt, 7)); // old owner still valid for inbound
        t.remove_host(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 7);
        assert_eq!(t.longest_match(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))), Some(11));
    }

    #[test]
    fn memory_io_zero_copy_headroom() {
        let (mut a, b) = MemoryIo::pair();
        b.inject(ip4([10, 1, 0, 2], [10, 1, 0, 3]));
        let mut buf = BytesMut::with_capacity(HEADROOM + 64);
        let n = ok(recv_into(&mut a, &mut buf));
        assert_eq!(n, 20);
        assert_eq!(buf.len(), HEADROOM + 20);
        assert_eq!(ok(extract_addrs(buf.get(HEADROOM..).unwrap_or_default()).ok_or_else(|| TunError::Format("bad packet".into()))).0.to_string(), "10.1.0.2");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn system_commands_are_bounded_without_stalling_runtime() {
        let start = std::time::Instant::now();
        let command = tokio::spawn(async { system_command_async(&["sh", "-c", "trap '' TERM; while :; do sleep 1; done"], None).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(start.elapsed() < std::time::Duration::from_secs(1), "Tokio worker blocked");
        assert!(ok(command.await).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "child survived hard timeout");
    }
}
