#![forbid(unsafe_code)]
use kestrel_cli::{ConnectionUri, genkey, make_assign_frame, proxy::Network, seed_from_hex};
use kestrel_crypto::{KemKeySet, KemKeypair};
use kestrel_stealth::{StealthConfig, StealthServer};
use kestrel_transport::ServerTransport;
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn rootless_proxy_over_wire_v4() {
    tokio::time::timeout(Duration::from_secs(15), exercise()).await.expect("proxy stalled");
}
async fn exercise() {
    let server = ServerTransport::new("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.socket().local_addr().unwrap();
    let (listener, k) = (TcpListener::bind(addr).await.unwrap(), genkey("127.0.0.1", addr.port(), "example.org").unwrap());
    let keys = KemKeySet::new(KemKeypair::from_seed(seed_from_hex(&k.seed_hex).unwrap()).unwrap());
    let stealth = StealthServer::new(keys, StealthConfig { stealth_psk: kestrel_cli::decode_psk(&k.psk_hex).unwrap(), ..Default::default() });
    let mut c = ConnectionUri::parse(&k.uri).unwrap().into_client_config("127.0.0.1:1");
    (c.tun_name, c.tun_ip, c.udp_port_range, c.socks5_listen) = (String::new(), String::new(), None, Some("127.0.0.1:0".parse().unwrap()));
    let path = std::env::temp_dir().join(format!("kestrel-{}.toml", getrandom::u64().unwrap()));
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap().write_all(toml::to_string(&c).unwrap().as_bytes()).unwrap();
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_kestrel"));
    let mut child = cmd.arg("--config").arg(&path).args(["--http-connect-listen", "127.0.0.1:0"]).stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
    let (stream, from) = listener.accept().await.unwrap();
    fs::remove_file(path).unwrap();
    let (hs, mut stream) = stealth.handle(stream).await.unwrap();
    let mut session = hs.unwrap().accepted.session;
    stream.write_all(&make_assign_frame(&mut session, 7, [10, 0, 0, 2].into(), "fd00:6b65:7374::2".parse().unwrap()).unwrap()).await.unwrap();
    server.register(7, from, session).unwrap();
    let mut net = Network::new("10.0.0.1/24".parse().unwrap(), "fd00:6b65:7374::1".parse().unwrap(), &c.allowed_ips).unwrap();
    let echo = net.stack().tcp_listen(tcpip::Local::Port(80), Default::default()).unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let checks = async {
        for req in [&b"\x05\x01\0\x05\x01\0\x01\x0a\0\0\x01\0\x50"[..], b"CONNECT [fd00:6b65:7374::1]:80 HTTP/1.1\r\n\r\n"] {
            let line = lines.next_line().await.unwrap().unwrap();
            let mut app = TcpStream::connect(line.strip_prefix("proxy listening on ").unwrap()).await.unwrap();
            app.write_all(&[req, b"ping"].concat()).await.unwrap();
            app.shutdown().await.unwrap();
            let mut target = echo.accept().await.unwrap().accept().await.unwrap();
            let (mut data, mut reply) = (Vec::new(), Vec::new());
            target.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"ping");
            target.write_all(b"pong").await.unwrap();
            target.shutdown().await.unwrap();
            app.read_to_end(&mut reply).await.unwrap();
            assert!(if req[0] == 5 { reply.starts_with(&[5, 0, 5, 0, 0, 1, 10, 0, 0, 2]) && &reply[12..] == b"pong" } else { reply == b"HTTP/1.1 200 Connection Established\r\n\r\npong" });
        }
    };
    tokio::pin!(checks);
    let (mut raw, mut ip) = (bytes::BytesMut::new(), bytes::BytesMut::new());
    loop {
        tokio::select! {
            _ = &mut checks => break,
            r = server.recv_from(&mut raw) => for (_, _, p) in server.receive_datagram(&raw, r.unwrap().1).unwrap().1 { net.input(&p); },
            n = net.recv(&mut ip) => server.send(7, &ip[..n.unwrap()]).await.unwrap(),
        }
    }
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(child.id().unwrap() as i32), nix::sys::signal::Signal::SIGTERM).unwrap();
    assert!(child.wait().await.unwrap().success());
}
