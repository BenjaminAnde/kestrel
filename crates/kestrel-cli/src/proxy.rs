//! Raw IP on the Kestrel side. Only local listeners use host sockets.
use crate::{ClientConfig, build_allowed, forbidden};
use bytes::BytesMut;
use ipnet::Ipv4Net;
use kestrel_tun::{AllowedIps, TUN_MTU, extract_addrs};
use simple_dns::{CLASS, Name, Packet, PacketFlag, Question, RCODE, TYPE, rdata::RData};
use std::io::{Error, ErrorKind::InvalidData, Result};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::{collections::VecDeque, future::poll_fn, sync::Arc, time::Duration};
use tcpip::{Clock, Interface, Local, Port, Prefix, Received, Route, Stack};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

struct Peer {
    net: Ipv4Net,
    v6: Ipv6Addr,
    allowed: Arc<AllowedIps>,
    port: Port,
    clock: Clock,
    dns: SocketAddr,
}
pub struct Network {
    peer: Arc<Peer>,
    outgoing: VecDeque<BytesMut>,
    listeners: [Option<TcpListener>; 2],
    tasks: JoinSet<Result<()>>,
}
impl Network {
    pub fn new(net: Ipv4Net, v6: Ipv6Addr, prefixes: &[String]) -> Result<Self> {
        let allowed = Arc::new(build_allowed(prefixes, 0).map_err(|_| InvalidData)?);
        Ok(Self { peer: Peer::new(net, v6, allowed)?, outgoing: VecDeque::new(), listeners: [None, None], tasks: JoinSet::new() })
    }
    pub fn reset(&mut self, net: Ipv4Net, v6: Ipv6Addr) -> Result<()> {
        self.tasks.abort_all();
        self.outgoing.clear();
        self.peer = Peer::new(net, v6, self.peer.allowed.clone())?;
        Ok(())
    }
    pub async fn bind(&mut self, c: &ClientConfig) -> Result<()> {
        let external = std::env::var("KESTREL_PROXY_EXTERNAL").is_ok_and(|v| v == "1");
        for (slot, addr) in self.listeners.iter_mut().zip([c.socks5_listen, c.http_connect_listen]) {
            if let Some(addr) = addr {
                if !addr.ip().is_loopback() && !external {
                    return Err(Error::new(InvalidData, "non-loopback proxy requires KESTREL_PROXY_EXTERNAL=1"));
                }
                let listener = TcpListener::bind(addr).await?;
                eprintln!("proxy listening on {}", listener.local_addr()?);
                *slot = Some(listener);
            }
        }
        Ok(())
    }
    pub fn stack(&self) -> &Stack {
        self.peer.port.stack()
    }
    pub fn input(&self, packet: &[u8]) {
        let p = &self.peer;
        if extract_addrs(packet).is_some_and(|(src, dst)| p.permits(src) && p.local(dst)) {
            p.port.input(p.clock.now(), [Received::borrowed(packet)]);
        }
    }
    // The batch survives select! cancellation. No packet is consumed until ready.
    pub async fn recv(&mut self, buf: &mut BytesMut) -> Result<usize> {
        loop {
            if let Some(packet) = self.outgoing.pop_front() {
                *buf = packet;
                return Ok(buf.len());
            }
            let (p, stack) = (&self.peer, self.peer.port.stack());
            stack.advance(p.clock.now());
            let delay = stack.next_timer().map_or(Duration::from_secs(60), |t| t - p.clock.now());
            tokio::select! {
                _ = sleep(delay) => (),
                _ = self.tasks.join_next(), if !self.tasks.is_empty() => (),
                accepted = poll_fn(|cx| {
                    for (i, listener) in self.listeners.iter().enumerate() {
                        if let Some(s) = listener && let std::task::Poll::Ready(r) = s.poll_accept(cx) {
                            return std::task::Poll::Ready(r.map(|(stream, _)| (stream, i == 0)));
                        }
                    }
                    std::task::Poll::Pending
                }), if self.tasks.len() < 64 => {
                    let (stream, socks) = accepted?;
                    self.tasks.spawn(p.clone().serve(BufReader::new(stream), socks));
                }
                _ = poll_fn(|cx| p.port.poll_output(cx)) => if let Some(batch) = p.port.take(p.clock.now()) {
                    for packet in batch.packets() {
                        let mut frame = BytesMut::with_capacity(TUN_MTU.into());
                        frame.extend_from_slice(packet.head);
                        for part in packet.body { frame.extend_from_slice(part); }
                        self.outgoing.push_back(frame);
                    }
                }
            }
        }
    }
}
impl Peer {
    fn new(net: Ipv4Net, v6: Ipv6Addr, allowed: Arc<AllowedIps>) -> Result<Arc<Self>> {
        let (mut seed, clock) = ([0; 32], Clock::real());
        getrandom::fill(&mut seed).map_err(|_| Error::other("RNG failed"))?;
        let stack = Stack::builder(seed).clock(clock.clone()).shards(4).memory_limit(16 << 20).max_connections(256).max_closed_connections(512).build(clock.now());
        let dev = stack.add_interface(Interface::ip().mtu(TUN_MTU.into()))?;
        for ip in [IpAddr::V4(net.addr()), v6.into()] {
            dev.add_address(Prefix::host(ip))?;
            stack.add_route(Prefix::new(ip, 0).map_err(|_| InvalidData)?, Route::through(&dev))?;
        }
        let dns = std::env::var("KESTREL_DNS").unwrap_or_else(|_| "1.1.1.1".into()).parse().map_err(|_| InvalidData)?;
        Ok(Arc::new(Self { net, v6, allowed, port: dev.port(0), clock, dns: SocketAddr::new(dns, 53) }))
    }
    fn permits(&self, ip: IpAddr) -> bool {
        !forbidden(ip, Some(self.net)) && self.allowed.lookup_out(ip).is_some() && !self.local(ip)
    }
    fn local(&self, ip: IpAddr) -> bool {
        ip == self.net.addr() || ip == self.v6
    }
    async fn resolve(&self, host: &str, port: u16) -> Option<SocketAddr> {
        let addr = |ip| (port != 0 && self.permits(ip)).then_some(SocketAddr::new(ip, port));
        if let Ok(ip) = host.parse::<IpAddr>() {
            return addr(ip.to_canonical());
        }
        if !kestrel_stealth::valid_dns_name(host) || !self.permits(self.dns.ip()) {
            return None;
        }
        let sock = self.port.stack().udp_bind(Local::Port(0), Default::default()).ok()?;
        sock.connect(self.dns);
        for kind in [TYPE::A, TYPE::AAAA] {
            let mut query = Packet::new_query(getrandom::u32().ok()? as u16);
            query.set_flags(PacketFlag::RECURSION_DESIRED);
            query.questions.push(Question::new(Name::new(host).ok()?, kind.into(), CLASS::IN.into(), false));
            let bytes = query.build_bytes_vec().ok()?;
            for _ in 0..2 {
                sock.send_to(bytes.clone().into(), self.dns).await.ok()?;
                let Ok(Ok(d)) = timeout(Duration::from_secs(2), sock.recv()).await else { continue };
                let answer = Packet::parse(&d.payload).ok()?;
                let mut name = Name::new(host).ok()?;
                let matches = matches!(&answer.questions[..], [q] if q.qname == name && q.qtype == kind.into() && q.qclass == CLASS::IN.into());
                if !matches || d.src != self.dns || answer.id() != query.id() || !answer.has_flags(PacketFlag::RESPONSE) || answer.has_flags(PacketFlag::TRUNCATION) || answer.rcode() != RCODE::NoError
                {
                    continue;
                }
                for r in answer.answers {
                    if r.name != name || r.class != CLASS::IN {
                        continue;
                    }
                    match r.rdata {
                        RData::CNAME(v) => name = v.0,
                        RData::A(v) if kind == TYPE::A => {
                            if let Some(a) = addr(IpAddr::V4(v.into())) {
                                return Some(a);
                            }
                        }
                        RData::AAAA(v) if kind == TYPE::AAAA => {
                            if let Some(a) = addr(IpAddr::V6(v.into()).to_canonical()) {
                                return Some(a);
                            }
                        }
                        _ => (),
                    }
                }
                break;
            }
        }
        None
    }
    async fn serve(self: Arc<Self>, mut s: BufReader<TcpStream>, socks: bool) -> Result<()> {
        let (cmd, host, port) = timeout(Duration::from_secs(8), request(&mut s, socks)).await??;
        let stack = self.port.stack();
        if cmd == 3 {
            let socket = UdpSocket::bind(SocketAddr::new(s.get_ref().local_addr()?.ip(), 0)).await?;
            let tunnel = stack.udp_bind(Local::Port(0), Default::default())?;
            s.write_all(&header(5, 0, socket.local_addr()?)).await?;
            let (peer, mut source, mut buf) = (s.get_ref().peer_addr()?.ip(), None, vec![0; 65535]);
            loop {
                tokio::select! {
                    _ = s.read_u8() => return Ok(()),
                    r = socket.recv_from(&mut buf) => {
                        let (n, from) = r?;
                        if from.ip() != peer || (port != 0 && port != from.port()) || source.is_some_and(|a| a != from) { continue; }
                        let Some(mut data) = buf[..n].strip_prefix(&[0, 0, 0]) else { continue };
                        if let Ok((name, port)) = address(&mut data).await && let Some(dst) = self.resolve(&name, port).await {
                            source = Some(from);
                            let _ = tunnel.send_to(data.to_vec().into(), dst).await;
                        }
                    }
                    r = tunnel.recv(), if source.is_some() => if let (Some(dst), Ok(msg)) = (source, r) {
                        let mut reply = header(0, 0, msg.src);
                        reply.extend_from_slice(&msg.payload);
                        socket.send_to(&reply, dst).await?;
                    }
                }
            }
        }
        let connect = async {
            let dst = self.resolve(&host, port).await?;
            stack.tcp_connect(None, dst, Default::default()).await.ok()
        };
        let Ok(Some(mut remote)) = timeout(Duration::from_secs(15), connect).await else {
            return s.write_all(if socks { &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0] } else { b"HTTP/1.1 502 Bad Gateway\r\n\r\n" }).await;
        };
        let reply = if socks { header(5, 0, remote.local_addr()?) } else { b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec() };
        s.write_all(&reply).await?;
        if copy_bidirectional(&mut s, &mut remote).await.is_err() {
            remote.abort();
        }
        Ok(())
    }
}
fn header(version: u8, code: u8, addr: SocketAddr) -> Vec<u8> {
    let mut out = vec![version, code, 0, if addr.is_ipv4() { 1 } else { 4 }];
    match addr.ip() {
        IpAddr::V4(ip) => out.extend(ip.octets()),
        IpAddr::V6(ip) => out.extend(ip.octets()),
    }
    out.extend(addr.port().to_be_bytes());
    out
}
async fn address(s: &mut (impl AsyncReadExt + Unpin)) -> Result<(String, u16)> {
    let name = match s.read_u8().await? {
        1 => std::net::Ipv4Addr::from(s.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(s.read_u128().await?).to_string(),
        3 => {
            let mut v = vec![0; usize::from(s.read_u8().await?)];
            s.read_exact(&mut v).await?;
            String::from_utf8(v).map_err(|_| InvalidData)?
        }
        _ => return Err(InvalidData.into()),
    };
    Ok((name, s.read_u16().await?))
}
async fn request(s: &mut BufReader<TcpStream>, socks: bool) -> Result<(u8, String, u16)> {
    if socks {
        if s.read_u8().await? != 5 {
            return Err(InvalidData.into());
        }
        let mut methods = vec![0; usize::from(s.read_u8().await?)];
        s.read_exact(&mut methods).await?;
        if !methods.contains(&0) {
            s.write_all(&[5, 255]).await?;
            return Err(InvalidData.into());
        }
        s.write_all(&[5, 0]).await?;
        let mut h = [0; 3];
        s.read_exact(&mut h).await?;
        if let [5, cmd @ (1 | 3), 0] = h
            && let Ok((host, port)) = address(s).await
        {
            return Ok((cmd, host, port));
        }
        s.write_all(&[5, if matches!(h[1], 1 | 3) { 8 } else { 7 }, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    } else {
        let (mut reader, mut bytes) = (s.take(8192), Vec::new());
        while reader.read_until(b'\n', &mut bytes).await? != 0 && !bytes.ends_with(b"\r\n\r\n") {}
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        let complete = req.parse(&bytes) == Ok(httparse::Status::Complete(bytes.len())) && bytes.ends_with(b"\r\n\r\n");
        if let (true, Some("CONNECT"), Some(1), Some(target)) = (complete, req.method, req.version, req.path) {
            if let Ok(a) = target.parse::<SocketAddr>() {
                return Ok((1, a.ip().to_string(), a.port()));
            }
            if let Some((host, port)) = target.rsplit_once(':').filter(|(h, _)| kestrel_stealth::valid_dns_name(h))
                && let Ok(port) = port.parse()
            {
                return Ok((1, host.into(), port));
            }
        }
        s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await?;
    }
    Err(InvalidData.into())
}
