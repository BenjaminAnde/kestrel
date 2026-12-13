#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::time::Duration;

use bytes::BytesMut;
use clap::Parser;
use kestrel_cli::{
    ClientConfig, ConnectionUri, RouteGuard, blocked_packet, build_allowed, cid_tag, decode_ek, decode_psk, genkey, load_client, load_server, read_assign_frame, resync_allowed, rotate_key,
    run_panic_undo, stealth_config, terminated, validate_auto_route, validate_client,
};
use kestrel_transport::{ClientTransport, RecvEvent, TransportError, UDP_BUFFER_LEN, client_handshake};
use kestrel_tun::{AllowedIps, OsTun};
use tokio::net::TcpStream;
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    config: Option<String>,
    #[arg(long)]
    uri: Option<String>,
    #[arg(long)]
    genkey: bool,
    /// Wire v2: generate a new KEM key and print a rotation_keys TOML block.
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

async fn establish(
    server: std::net::SocketAddr,
    ek: &[u8],
    scfg: &kestrel_stealth::StealthConfig,
    cfg: &ClientConfig,
    verbose: bool,
) -> Result<(ClientTransport, Ipv4Addr, std::net::Ipv6Addr), String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(server)).await.map_err(|_| "TCP connect timeout".to_string())?.map_err(|e| e.to_string())?;
    let mut session = client_handshake(&mut stream, ek, scfg, Duration::from_secs(5)).await.map_err(|e| format!("{e:?}"))?;
    let (cid, ip4, ip6) = read_assign_frame(&mut stream, &mut session).await?;
    let tunnel_ip = if cfg.assign_ip_from_server { ip4 } else { cfg.tun_ip.parse::<Ipv4Addr>().map_err(|e| e.to_string())? };
    let tunnel_ip6 = if cfg.assign_ip_from_server { ip6 } else { cfg.tun_ip6.parse::<std::net::Ipv6Addr>().map_err(|e| e.to_string())? };
    drop(stream);
    let hop_secret = blake3::derive_key("Kestrel-v4/hop", session.master_secret());
    let mut transport = ClientTransport::new(([0, 0, 0, 0], 0).into(), server, server, cid, session, cfg.brutal_mbps).map_err(|e| format!("{e:?}"))?;
    if let Some(range) = cfg.udp_port_range {
        transport.set_hop_schedule(range, hop_secret);
    }
    transport.set_verbose(verbose);
    Ok((transport, tunnel_ip, tunnel_ip6))
}

async fn reconnect(transport: &mut ClientTransport, server: std::net::SocketAddr, ek: &[u8], scfg: &kestrel_stealth::StealthConfig, cfg: &ClientConfig, device: &OsTun, verbose: bool) {
    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::time::sleep(backoff).await;
        match establish(server, ek, scfg, cfg, verbose).await {
            Ok((t, ip4, ip6)) => {
                *transport = t;
                let _ = device.reconfigure_v4(ip4).await;
                let _ = device.reconfigure_v6(ip6).await;
                eprintln!("kestrel reconnected");
                return;
            }
            Err(e) => {
                eprintln!("reconnect: {e}");
                backoff = kestrel_cli::reconnect_backoff(backoff);
            }
        }
    }
}

/// Keep the downlink ACL in sync with the transport's current conn_id.
/// Must run at the top of every loop iteration: `reconnect()` and TCP failover
/// both replace the session with a server-assigned, different conn_id.
fn resync(t: &ClientTransport, cid: &mut u64, allowed: &mut AllowedIps) {
    if let Err(e) = resync_allowed(cid, allowed, t.conn_id) {
        die(e);
    }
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
        match rotate_key(&cfg, &args.host, args.rotate_days) {
            Ok(k) => {
                println!("# Append to {path}:");
                println!("[[rotation_keys]]");
                println!("seed_hex = \"{}\"", k.seed_hex);
                println!("valid_from = {}", k.valid_from);
                println!("valid_until = {}", k.valid_until);
                println!("# Distribute this URI to clients:");
                println!("{}", k.uri);
                println!("# key_id = {}", hex::encode(kestrel_crypto::KemKeySet::id_of(&decode_ek(&k.ek_b64).unwrap_or_default())));
            }
            Err(e) => die(e),
        }
        return;
    }
    if args.genkey {
        match genkey(&args.host, args.port, &args.sni) {
            Ok(k) => {
                println!("server_seed_hex = {}", k.seed_hex);
                println!("server_ek_b64 = {}", k.ek_b64);
                println!("server_stealth_psk_hex = {}", k.psk_hex);
                println!("uri = {}", k.uri);
            }
            Err(e) => die(e),
        }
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
    if args.no_auto_route {
        cfg.auto_route = false;
        eprintln!("WARNING: kill-switch disabled — traffic may leak on tunnel failure");
    }
    if let Err(e) = validate_auto_route(&cfg, args.no_auto_route) {
        die(e);
    }
    let mut check = cfg.clone();
    check.auto_route = true;
    if let Err(e) = validate_client(&check) {
        die(e);
    }
    let server: std::net::SocketAddr = cfg.server.parse().unwrap_or_else(|e| die(e));
    let ek = decode_ek(&cfg.server_ek_b64).unwrap_or_else(|| die("bad server_ek"));
    let mut scfg = stealth_config(&cfg.sni, &cfg.fallback_addr);
    scfg.stealth_psk = decode_psk(&cfg.stealth_psk).unwrap_or_else(|| die("bad stealth_psk"));
    scfg.client_id = cfg.client_id;

    let (mut transport, tunnel_ip, tunnel_ip6) = establish(server, &ek, &scfg, &cfg, args.verbose).await.unwrap_or_else(|e| die(e));
    let tun = OsTun::create_with_addr(&cfg.tun_name, &tunnel_ip.to_string()).await.unwrap_or_else(|e| die(e));
    // Reassert the address/route granted in the assign frame before the main
    // loop, even if the interface was created with a different IP.
    if let Err(e) = tun.reconfigure_v4(tunnel_ip).await {
        die(e);
    }
    if let Err(e) = tun.reconfigure_v6(tunnel_ip6).await {
        die(e);
    }
    if args.verbose {
        eprintln!("tun {} up -> {}/24", cfg.tun_name, tunnel_ip);
    }
    let _route_guard = if cfg.auto_route {
        let mut g = RouteGuard::empty();
        if let Err(e) = g.apply_client(&server.ip().to_string(), &cfg.tun_name).await {
            die(e);
        }
        Some(g)
    } else {
        None
    };
    // Install allowed_ips routes only after the guard captured the real default
    // gateway: `0.0.0.0/0 dev tun` would otherwise hide it from apply_client.
    if let Err(e) = tun.add_routes(&cfg.allowed_ips).await {
        die(e);
    }
    // Final reassert after adding the default route: keep /24 and UP intact
    // when the routing table changes.
    if let Err(e) = tun.reconfigure_v4(tunnel_ip).await {
        die(e);
    }
    if let Err(e) = tun.reconfigure_v6(tunnel_ip6).await {
        die(e);
    }
    if let Err(e) = transport.send_junk().await {
        eprintln!("junk: {e:?}");
    }
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut keepalive = tokio::time::interval(Duration::from_secs(60));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut probes = tokio::time::interval(Duration::from_secs(5));
    probes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rebind = true;
    let mut tun_buf = BytesMut::zeroed(UDP_BUFFER_LEN);
    let mut udp_buf = [0; UDP_BUFFER_LEN];
    let verbose = args.verbose;
    let mut cid = transport.conn_id;
    let mut allowed = build_allowed(&["10.0.0.0/24".into(), "fd00:6b65:7374::/64".into()], cid).unwrap_or_else(|e| die(e));
    eprintln!("kestrel connected to {server} (peer {})", cid_tag(cid));
    let mut term = signal(SignalKind::terminate()).ok();
    let mut usr1 = signal(SignalKind::user_defined1()).ok();
    let mut crypto_errs = 0u32;
    loop {
        resync(&transport, &mut cid, &mut allowed);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = terminated(&mut term) => break,
            _ = terminated(&mut usr1) => reconnect(&mut transport, server, &ek, &scfg, &cfg, &tun, verbose).await,
            read = tun.recv_packet(&mut tun_buf) => {
                let Ok(n) = read else { die("TUN read failed") };
                let p = &tun_buf[..n];
                if blocked_packet(p) { continue; }
                let result = tokio::time::timeout(Duration::from_secs(15), transport.send(p)).await.unwrap_or(Err(TransportError::Timeout));
                if let Err(e) = result {
                    eprintln!("send: {e:?}");
                    if transport.on_tcp() { transport.leave_tcp_fallback(); }
                    else if transport.udp_blocked() {
                        attempt_failover(&mut transport, &ek, &scfg).await;
                    }
                }
            }
            input = transport.wait_input(&mut udp_buf) => {
                let out = match input { Ok(input) => transport.handle_input(input).await, Err(e) => Err(e) };
                match out {
                    Ok(None | Some(RecvEvent::Pong | RecvEvent::TcpDisconnected)) => {}
                    Ok(Some(RecvEvent::Data(p))) => {
                        if p.is_empty() { continue; }
                        if !allowed.allows_in(&p, cid) || blocked_packet(&p) { eprintln!("drop spoofed downlink packet"); }
                        else if let Err(e) = tun.send_packet(&p).await { eprintln!("tun write: {e:?}"); }
                    }
                    Err(e) => {
                        eprintln!("recv: {e:?}");
                        if matches!(e, TransportError::Crypto(kestrel_crypto::CryptoError::Aead | kestrel_crypto::CryptoError::Replay)) {
                            crypto_errs += 1;
                        } else { crypto_errs = 0; }
                        if matches!(e, TransportError::Timeout) || crypto_errs >= 3 {
                            reconnect(&mut transport, server, &ek, &scfg, &cfg, &tun, verbose).await;
                            crypto_errs = 0;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                transport.maybe_hop(Duration::from_millis(50));
                if let Err(e) = transport.maybe_rekey_send().await {
                    eprintln!("rekey: {e:?}");
                    if matches!(e, TransportError::Timeout) {
                        reconnect(&mut transport, server, &ek, &scfg, &cfg, &tun, verbose).await;
                    }
                }
                attempt_failover(&mut transport, &ek, &scfg).await;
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
