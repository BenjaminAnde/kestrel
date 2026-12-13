#![forbid(unsafe_code)]

use ipnet::Ipv4Net;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::BytesMut;
use clap::Parser;
use kestrel_cli::{
    ClientConfig, ConnectionUri, RouteGuard, build_allowed, cid_tag, decode_ek, decode_psk, genkey, load_client, load_server, proxy::Network, resync_in, rotate_key, run_panic_undo, stealth_config,
    terminated, tunnel_net, valid_packet_in, validate_auto_route, validate_client,
};
use kestrel_transport::{ClientTransport, RecvEvent, TransportError, UDP_BUFFER_LEN, client_handshake};
use kestrel_tun::OsTun;
use tokio::net::TcpStream;
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(version)]
struct Args {
    #[arg(long)]
    config: Option<String>,
    #[arg(long)]
    uri: Option<String>,
    /// Use a local SOCKS5 listener instead of TUN.
    #[arg(long)]
    socks5_listen: Option<SocketAddr>,
    /// Use a local HTTP CONNECT listener instead of TUN.
    #[arg(long)]
    http_connect_listen: Option<SocketAddr>,
    #[arg(long)]
    genkey: bool,
    /// Generate a new KEM key and print a rotation_keys TOML block.
    #[arg(long)]
    rotate: bool,
    #[arg(long, default_value_t = 30)]
    rotate_days: u64,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 58321)]
    port: u16,
    #[arg(long, default_value = "cloudflare.com")]
    sni: String,
    #[arg(long)]
    auto_route: bool,
    #[arg(long, conflicts_with = "auto_route")]
    no_auto_route: bool,
    /// External watchdog hook: roll back routes left by SIGKILL/OOM.
    #[arg(long)]
    cleanup_tun: Option<String>,
    #[arg(long)]
    verbose: bool,
}

fn die<E: std::fmt::Debug>(e: E) -> ! {
    eprintln!("kestrel: {e:?}");
    run_panic_undo(); // process::exit skips Drop: roll back routes/nft explicitly
    std::process::exit(1)
}

enum Device {
    Tun(OsTun),
    Proxy(Box<Network>),
}

async fn establish(server: SocketAddr, ek: &[u8], scfg: &kestrel_stealth::StealthConfig, cfg: &ClientConfig, verbose: bool) -> Result<(ClientTransport, Ipv4Net, Ipv6Addr), String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(server)).await.map_err(|_| "TCP connect timeout".to_string())?.map_err(|e| e.to_string())?;
    let mut session = client_handshake(&mut stream, ek, scfg, Duration::from_secs(5)).await.map_err(|e| format!("{e:?}"))?;
    let net = cfg.tunnel_cidr.as_deref().map(|s| tunnel_net(Some(s), None)).transpose().map_err(|e| format!("{e:?}"))?;
    let (cid, ip4, ip6) = kestrel_transport::read_assignment_in(&mut stream, &mut session, Duration::from_secs(5), net).await.map_err(|e| format!("{e:?}"))?;
    let tunnel_ip = Ipv4Net::new(ip4, net.map_or(24, |v| v.prefix_len())).map_err(|e| e.to_string())?;
    drop(stream);
    let hop_secret = blake3::derive_key("Kestrel-v4/hop", session.master_secret());
    let mut transport = ClientTransport::new(([0, 0, 0, 0], 0).into(), server, server, cid, session, cfg.brutal_mbps).map_err(|e| format!("{e:?}"))?;
    if let Some(range) = cfg.udp_port_range {
        transport.set_hop_schedule(range, hop_secret);
    }
    transport.set_verbose(verbose);
    transport.tunnel_cidr = net;
    if let Err(e) = transport.send_junk().await {
        eprintln!("junk: {e:?}");
    }
    // Confirm the UDP endpoint before the first (possibly one-shot) DNS query.
    if cfg.socks5_listen.is_some() || cfg.http_connect_listen.is_some() {
        let _ = transport.send_probes().await;
    }
    Ok((transport, tunnel_ip, ip6))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    kestrel_cli::install_panic_hook("kestrel");
    let args = Args::parse();
    if let Some(tun) = args.cleanup_tun.as_deref() {
        kestrel_cli::cleanup_kill_switch(tun).await;
        return;
    }
    if args.rotate {
        let path = args.config.as_ref().unwrap_or_else(|| die("--rotate needs --config server.toml"));
        let cfg = load_server(path).unwrap_or_else(|e| die(e));
        let k = rotate_key(&cfg, &args.host, args.rotate_days).unwrap_or_else(|e| die(e));
        println!("# Append to {path}:\n[[rotation_keys]]\nseed_hex = \"{}\"\nvalid_from = {}\nvalid_until = {}", k.seed_hex, k.valid_from, k.valid_until);
        println!("# Distribute this URI to clients:\n{}\n# key_id = {}", k.uri, hex::encode(kestrel_crypto::KemKeySet::id_of(&decode_ek(&k.ek_b64).unwrap_or_default())));
        return;
    }
    if args.genkey {
        let k = genkey(&args.host, args.port, &args.sni).unwrap_or_else(|e| die(e));
        println!("server_seed_hex = {}\nserver_ek_b64 = {}\nserver_stealth_psk_hex = {}\nuri = {}", k.seed_hex, k.ek_b64, k.psk_hex, k.uri);
        return;
    }

    let mut cfg = if let Some(p) = args.config.as_ref() {
        load_client(p).unwrap_or_else(|e| die(e))
    } else if let Some(u) = args.uri.as_ref() {
        let uri = ConnectionUri::parse(u).unwrap_or_else(|e| die(e));
        uri.into_client_config("1.1.1.1:443")
    } else {
        eprintln!("specify --config, --uri or --genkey");
        std::process::exit(2);
    };
    cfg.socks5_listen = args.socks5_listen.or(cfg.socks5_listen);
    cfg.http_connect_listen = args.http_connect_listen.or(cfg.http_connect_listen);
    let proxy = cfg.socks5_listen.is_some() || cfg.http_connect_listen.is_some();
    if proxy && args.auto_route || !proxy && (cfg.tun_name.is_empty() || cfg.tun_ip.is_empty()) {
        die("use either proxy listeners or a TUN configuration with tun_name and tun_ip");
    }
    if !proxy && args.no_auto_route {
        cfg.auto_route = false;
        eprintln!("WARNING: kill-switch disabled — traffic may leak on tunnel failure");
    }
    validate_auto_route(&cfg, proxy || args.no_auto_route).unwrap_or_else(|e| die(e));
    validate_client(&cfg).unwrap_or_else(|e| die(e));
    let server: SocketAddr = cfg.server.parse().unwrap_or_else(|e| die(e));
    let ek = decode_ek(&cfg.server_ek_b64).unwrap_or_else(|| die("bad server_ek"));
    let mut scfg = stealth_config(&cfg.sni, &cfg.fallback_addr);
    scfg.stealth_psk = decode_psk(&cfg.stealth_psk).unwrap_or_else(|| die("bad stealth_psk"));
    scfg.client_id = cfg.client_id;

    let (mut transport, tunnel_ip, tunnel_ip6) = establish(server, &ek, &scfg, &cfg, args.verbose).await.unwrap_or_else(|e| die(e));
    let mut guard = RouteGuard::empty();
    let mut device = if proxy {
        let mut net = Network::new(tunnel_ip, tunnel_ip6, &cfg.allowed_ips).unwrap_or_else(|e| die(e));
        net.bind(&cfg).await.unwrap_or_else(|e| die(e));
        Device::Proxy(Box::new(net))
    } else {
        let tun = OsTun::create_with_net(&cfg.tun_name, tunnel_ip).await.unwrap_or_else(|e| die(e));
        tun.reconfigure_v6(tunnel_ip6).await.unwrap_or_else(|e| die(e));
        if args.verbose {
            eprintln!("tun {} up -> {}", cfg.tun_name, tunnel_ip);
        }
        // Pin the real gateway before adding allowed_ips, then reassert the addresses.
        if cfg.auto_route {
            guard.apply_client(&server.ip().to_string(), &cfg.tun_name).await.unwrap_or_else(|e| die(e));
        }
        tun.add_routes(&cfg.allowed_ips).await.unwrap_or_else(|e| die(e));
        tun.reconfigure_net(tunnel_ip).await.unwrap_or_else(|e| die(e));
        tun.reconfigure_v6(tunnel_ip6).await.unwrap_or_else(|e| die(e));
        Device::Tun(tun)
    };
    let [mut tick, mut keepalive, mut probes] = [250, 60_000, 5_000].map(|ms| {
        let mut interval = tokio::time::interval(Duration::from_millis(ms));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval
    });
    let mut rebind = true;
    let mut tun_buf = BytesMut::zeroed(UDP_BUFFER_LEN);
    let mut udp_buf = [0; UDP_BUFFER_LEN];
    let verbose = args.verbose;
    let mut cid = transport.conn_id;
    let mut allowed = build_allowed(&[tunnel_ip.trunc().to_string(), "fd00:6b65:7374::/64".into()], cid).unwrap_or_else(|e| die(e));
    eprintln!("kestrel connected to {server} (peer {})", cid_tag(cid));
    let mut term = signal(SignalKind::terminate()).ok();
    let mut usr1 = signal(SignalKind::user_defined1()).ok();
    let mut crypto_errs = 0u32;
    // Keep one retry future across select iterations. The old data path remains usable until assignment.
    let reconnect = || async {
        let mut backoff = Duration::from_secs(1);
        loop {
            tokio::time::sleep(backoff).await;
            match establish(server, &ek, &scfg, &cfg, verbose).await {
                Ok(link) => return link,
                Err(e) => eprintln!("reconnect: {e}"),
            }
            backoff = kestrel_cli::reconnect_backoff(backoff);
        }
    };
    let mut retry = std::pin::pin!(reconnect());
    let mut reconnecting = false;
    loop {
        resync_in(&mut cid, &mut allowed, transport.conn_id, transport.tunnel_cidr).unwrap_or_else(|e| die(e));
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = terminated(&mut term) => break,
            _ = terminated(&mut usr1) => reconnecting = true,
            (next, ip4, ip6) = &mut retry, if reconnecting => {
                match &mut device {
                    Device::Tun(tun) => {
                        tun.reconfigure_net(ip4).await.unwrap_or_else(|e| die(e));
                        tun.reconfigure_v6(ip6).await.unwrap_or_else(|e| die(e));
                    }
                    Device::Proxy(net) => net.reset(ip4, ip6).unwrap_or_else(|e| die(e)),
                }
                transport = next;
                retry.set(reconnect());
                reconnecting = false;
                crypto_errs = 0;
                eprintln!("kestrel reconnected");
            }
            n = async { match &mut device {
                Device::Tun(tun) => tun.recv_packet(&mut tun_buf).await.unwrap_or_else(|e| die(e)),
                Device::Proxy(net) => net.recv(&mut tun_buf).await.unwrap_or_else(|e| die(e)),
            }} => {
                let p = &tun_buf[..n];
                if !valid_packet_in(p, transport.tunnel_cidr) { continue; }
                let result = tokio::time::timeout(Duration::from_secs(15), transport.send(p)).await.unwrap_or(Err(TransportError::Timeout));
                if let Err(e) = result {
                    eprintln!("send: {e:?}");
                    if transport.on_tcp() { transport.leave_tcp_fallback(); }
                    else if !reconnecting && transport.udp_blocked() {
                        attempt_failover(&mut transport, &ek, &scfg).await;
                    }
                }
            }
            input = transport.wait_input(&mut udp_buf) => {
                let out = match input { Ok(input) => transport.handle_input(input).await, Err(e) => Err(e) };
                match out {
                    Ok(None | Some(RecvEvent::TcpDisconnected)) => {}
                    Ok(Some(RecvEvent::Pong)) => crypto_errs = 0,
                    Ok(Some(RecvEvent::Data(p))) => {
                        crypto_errs = 0;
                        if !valid_packet_in(&p, transport.tunnel_cidr) { continue; }
                        match &device {
                            Device::Proxy(net) => net.input(&p),
                            Device::Tun(_) if !allowed.allows_in(&p, cid) => eprintln!("drop spoofed downlink packet"),
                            Device::Tun(tun) => if let Err(e) = tun.send_packet(&p).await { eprintln!("tun write: {e:?}"); },
                        }
                    }
                    Err(e) => {
                        eprintln!("recv: {e:?}");
                        if matches!(e, TransportError::Crypto(kestrel_crypto::CryptoError::Aead)) {
                            crypto_errs += 1;
                        } else { crypto_errs = 0; }
                        if matches!(e, TransportError::Timeout) || crypto_errs >= 3 {
                            reconnecting = true;
                            crypto_errs = 0;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                transport.maybe_hop(Duration::from_millis(50));
                if let Err(e) = transport.maybe_rekey_send().await {
                    eprintln!("rekey: {e:?}");
                    reconnecting |= matches!(e, TransportError::Timeout);
                }
                if !reconnecting { attempt_failover(&mut transport, &ek, &scfg).await; }
            }
            _ = probes.tick() => {
                if transport.on_tcp() {
                    if rebind { transport.rebind_primary_socket(); }
                    let result = transport.send_probes().await;
                    rebind = result.is_err();
                    if let Err(e) = result { eprintln!("udp probes: {e:?}"); }
                } else { rebind = true; }
            }
            _ = keepalive.tick() => {
                if let Err(e) = transport.maybe_keepalive().await {
                    eprintln!("keepalive: {e:?}");
                }
            }
        }
    }
    if verbose {
        eprintln!("fec_recovered_total={}", kestrel_transport::fec_recovered_total());
    }
    println!("kestrel stopped");
}

async fn attempt_failover(transport: &mut ClientTransport, ek: &[u8], cfg: &kestrel_stealth::StealthConfig) {
    if let Err(e) = tokio::time::timeout(Duration::from_secs(8), transport.maybe_failover(ek, cfg)).await.unwrap_or(Err(TransportError::Timeout)) {
        eprintln!("failover: {e:?}");
    }
}
