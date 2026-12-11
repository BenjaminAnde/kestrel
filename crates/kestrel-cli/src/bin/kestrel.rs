#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use clap::Parser;
use kestrel_cli::{
    ClientConfig, ConnectionUri, RouteGuard, blocked_packet, build_allowed, cid_tag, decode_ek, decode_psk, genkey, load_client, load_server, read_assign_frame, read_tls_record, resync_allowed,
    rotate_key, run_panic_undo, stealth_config, terminated, validate_auto_route, validate_client,
};
use kestrel_crypto::client_finish;
use kestrel_stealth::{build_client_hello, parse_client_hello, parse_server_hello, stealth_key, verify_confirm};
use kestrel_transport::{ClientTransport, RecvEvent};
use kestrel_tun::{AllowedIps, OsTun};
use tokio::io::AsyncWriteExt;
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
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let (ch, offer) = build_client_hello(ek, scfg, now).map_err(|e| format!("{e:?}"))?;
    stream.write_all(&ch).await.map_err(|e| e.to_string())?;
    let sh = read_tls_record(&mut stream).await?;
    let shi = parse_server_hello(&sh).ok_or("bad ServerHello")?;
    let ch_info = parse_client_hello(&ch).ok_or("bad ClientHello")?;
    if !verify_confirm(&stealth_key(&scfg.stealth_psk), &ch_info.session_id, &shi.x_pk, &shi.confirm) || shi.kem_ct != offer.kem_ct {
        return Err("ServerHello mismatch".into());
    }
    let mut session = client_finish(offer, &shi.x_pk, &ch, &sh).map_err(|e| format!("{e:?}"))?;
    let (cid, ip4, ip6) = read_assign_frame(&mut stream, &mut session).await?;
    let tunnel_ip = if cfg.assign_ip_from_server { ip4 } else { cfg.tun_ip.parse::<Ipv4Addr>().map_err(|e| e.to_string())? };
    let tunnel_ip6 = if cfg.assign_ip_from_server { ip6 } else { cfg.tun_ip6.parse::<std::net::Ipv6Addr>().map_err(|e| e.to_string())? };
    drop(stream);
    let hop_secret = blake3::derive_key("Kestrel-v1.1/hop", session.master_secret());
    let mut transport = ClientTransport::new("0.0.0.0:0".parse().unwrap_or_else(|_| unreachable!()), server, server, cid, session, cfg.brutal_mbps).map_err(|e| format!("{e:?}"))?;
    if let Some(range) = cfg.udp_port_range {
        transport.set_hop_schedule(range, hop_secret);
    }
    transport.set_verbose(verbose);
    Ok((transport, tunnel_ip, tunnel_ip6))
}

async fn reconnect(
    transport: &Arc<tokio::sync::Mutex<ClientTransport>>,
    server: std::net::SocketAddr,
    ek: &[u8],
    scfg: &kestrel_stealth::StealthConfig,
    cfg: &ClientConfig,
    device: &OsTun,
    verbose: bool,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        tokio::time::sleep(backoff).await;
        match establish(server, ek, scfg, cfg, verbose).await {
            Ok((t, ip4, ip6)) => {
                *transport.lock().await = t;
                let _ = device.reconfigure_v4(ip4);
                let _ = device.reconfigure_v6(ip6);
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
        kestrel_cli::cleanup_kill_switch(tun);
        return;
    }
    if args.rotate {
        let path = match args.config.as_ref() {
            Some(p) => p,
            None => die("--rotate needs --config server.toml"),
        };
        let cfg = match load_server(path) {
            Ok(v) => v,
            Err(e) => die(e),
        };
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
        match load_client(p) {
            Ok(v) => v,
            Err(e) => die(e),
        }
    } else if let Some(u) = args.uri.as_ref() {
        let uri = match ConnectionUri::parse(u) {
            Ok(v) => v,
            Err(e) => die(e),
        };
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
    let server: std::net::SocketAddr = match cfg.server.parse() {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let ek = match decode_ek(&cfg.server_ek_b64) {
        Some(v) => v,
        None => die("bad server_ek"),
    };
    let mut scfg = stealth_config(&cfg.sni, &cfg.fallback_addr);
    scfg.stealth_psk = match decode_psk(&cfg.stealth_psk) {
        Some(v) => v,
        None => die("bad stealth_psk"),
    };

    let (transport, tunnel_ip, tunnel_ip6) = match establish(server, &ek, &scfg, &cfg, args.verbose).await {
        Ok(v) => v,
        Err(e) => die(e),
    };
    let transport = Arc::new(tokio::sync::Mutex::new(transport));
    let device = match OsTun::create_with_addr(&cfg.tun_name, &tunnel_ip.to_string()) {
        Ok(v) => v,
        Err(e) => die(e),
    };
    // Reassert the address/route granted in the assign frame before the main
    // loop, even if the interface was created with a different IP.
    if let Err(e) = device.reconfigure_v4(tunnel_ip) {
        die(e);
    }
    if let Err(e) = device.reconfigure_v6(tunnel_ip6) {
        die(e);
    }
    if args.verbose {
        eprintln!("tun {} up -> {}/24", cfg.tun_name, tunnel_ip);
    }
    let tun = Arc::new(device);
    // Client-side AllowedIps enforcement is intentionally absent: the server
    // assigns the tunnel address and the kernel routes by destination (SPEC §11).

    // Non-blocking TUN reader: a dedicated task never holds the shared
    // transport lock and does not block writing network replies back to the interface.
    let io_in = tun.clone();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    tokio::spawn(async move {
        let mut b = BytesMut::with_capacity(2048);
        b.resize(2048, 0);
        loop {
            match io_in.recv_packet(&mut b).await {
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

    let _route_guard = if cfg.auto_route {
        let mut g = RouteGuard::empty();
        if let Err(e) = g.apply_client(&server.ip().to_string(), &cfg.tun_name) {
            die(e);
        }
        Some(g)
    } else {
        None
    };
    // Install allowed_ips routes only after the guard captured the real default
    // gateway: `0.0.0.0/0 dev tun` would otherwise hide it from apply_client.
    if let Err(e) = tun.add_routes(&cfg.allowed_ips) {
        die(e);
    }
    // Final reassert after adding the default route: keep /24 and UP intact
    // when the routing table changes.
    if let Err(e) = tun.reconfigure_v4(tunnel_ip) {
        die(e);
    }
    if let Err(e) = tun.reconfigure_v6(tunnel_ip6) {
        die(e);
    }
    {
        let mut t = transport.lock().await;
        if let Err(e) = t.send_junk().await {
            eprintln!("junk: {e:?}");
        }
    }
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut keepalive = tokio::time::interval(Duration::from_secs(60));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Dedicated reader: the select loop never holds the transport mutex while
    // waiting for a datagram, so send/tick/probe stay responsive in blackholes.
    let (net_tx, mut net_rx) = tokio::sync::mpsc::channel(64);
    let reader = transport.clone();
    tokio::spawn(async move {
        loop {
            let next = {
                let mut t = reader.lock().await;
                t.recv_once().await
            };
            let keep = match next {
                Some(v) => net_tx.send(v).await.is_ok(),
                None => true,
            };
            if !keep {
                break;
            }
        }
    });
    let verbose = args.verbose;
    // Dedicated prober: every 5 s in TCP_FALLBACK, rebind and probe. Send errors
    // are only logged; only a valid Pong switches us back to UDP_ACTIVE.
    let prober = transport.clone();
    tokio::spawn(async move {
        // Rebind only while sends fail. Once a probe succeeds, keep that exact
        // socket: the server's Pong is addressed to its source port and
        // recv_once() must still be listening there.
        let mut retry_with_new_socket = true;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut t = prober.lock().await;
            if !t.on_tcp() {
                continue;
            }
            if retry_with_new_socket {
                t.rebind_primary_socket();
            }
            match t.send_probes().await {
                Ok(()) => retry_with_new_socket = false,
                Err(e) => {
                    eprintln!("udp probes: {e:?}");
                    retry_with_new_socket = true;
                }
            }
        }
    });
    let mut cid = transport.lock().await.conn_id;
    let mut allowed = match build_allowed(&["10.0.0.0/24".into(), "fd00:6b65:7374::/64".into()], cid) {
        Ok(v) => v,
        Err(e) => die(e),
    };
    eprintln!("kestrel connected to {server} (peer {})", cid_tag(cid));
    let mut term = signal(SignalKind::terminate()).ok();
    let mut usr1 = signal(SignalKind::user_defined1()).ok();
    let mut severe_since: Option<Instant> = None;
    let mut crypto_errs = 0u32;
    loop {
        // Short lock only: reconnect/failover replace the transport and assign a
        // fresh conn_id, so rebuild AllowedIps before accepting more downlink.
        {
            let t = transport.lock().await;
            resync(&t, &mut cid, &mut allowed);
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = terminated(&mut term) => break,
            _ = terminated(&mut usr1) => reconnect(&transport, server, &ek, &scfg, &cfg, &tun, verbose).await,
            Some(p) = rx.recv() => {
                let mut t = transport.lock().await;
                // EPERM backoff may sleep up to ~6 s; a 2 s timeout cut it off
                // and produced endless `send: timed out` without recovery.
                match tokio::time::timeout(Duration::from_secs(15), t.send(&p)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        eprintln!("send: {e:?}");
                        if t.on_tcp() { t.leave_tcp_fallback(); }
                        else if t.udp_blocked() {
                            match tokio::time::timeout(Duration::from_secs(8), t.maybe_failover(&ek, &scfg)).await {
                                Ok(Ok(_)) => {}
                                Ok(Err(e)) => eprintln!("failover: {e:?}"),
                                Err(_) => eprintln!("failover: timed out"),
                            }
                        }
                    }
                    Err(_) => {
                        eprintln!("send: timed out");
                        if t.on_tcp() { t.leave_tcp_fallback(); }
                    }
                }
            }
            Some(out) = net_rx.recv() => {
                match out {
                    Ok(RecvEvent::Pong) => {
                        let t = transport.lock().await;
                        if verbose { eprintln!("[CLI] main loop: Pong applied, failback_done={}", t.failback_done()); }
                    }
                    Ok(RecvEvent::TcpDisconnected) => {
                        // A dead TCP fallback is not a dead session: re-open it
                        // with 0x4D migration so conn_id/IP/ACL stay unchanged.
                        let result = transport.lock().await.maybe_failover(&ek, &scfg).await;
                        if let Err(e) = result {
                            eprintln!("tcp refailover: {e:?}");
                            reconnect(&transport, server, &ek, &scfg, &cfg, &tun, verbose).await;
                        }
                    }
                    Ok(RecvEvent::Data(p)) => {
                        if !allowed.allows_in(&p, cid) || blocked_packet(&p) { eprintln!("drop spoofed downlink packet"); }
                        else if let Err(e) = tun.send_packet(&p).await { eprintln!("tun write: {e:?}"); }
                    }
                    Err(e) => {
                        eprintln!("recv: {e:?}");
                        if matches!(e, kestrel_transport::TransportError::Crypto(kestrel_crypto::CryptoError::Aead | kestrel_crypto::CryptoError::Replay)) {
                            crypto_errs += 1;
                            if crypto_errs >= 3 { reconnect(&transport, server, &ek, &scfg, &cfg, &tun, verbose).await; crypto_errs = 0; }
                        } else { crypto_errs = 0; }
                    }
                }
            }
            _ = tick.tick() => {
                let mut t = transport.lock().await;
                t.maybe_hop(Duration::from_millis(50));
                if t.loss_ratio() > 0.90 {
                    let since = *severe_since.get_or_insert_with(Instant::now);
                    if since.elapsed() > Duration::from_secs(30) {
                        drop(t);
                        reconnect(&transport, server, &ek, &scfg, &cfg, &tun, verbose).await;
                        severe_since = None;
                        continue;
                    }
                } else { severe_since = None; }
                if (t.loss_ratio() > 0.20 || t.udp_blocked()) && !t.on_tcp() {
                    match tokio::time::timeout(Duration::from_secs(8), t.maybe_failover(&ek, &scfg)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => eprintln!("failover: {e:?}"),
                        Err(_) => eprintln!("failover: timed out"),
                    }
                }
            }
            _ = keepalive.tick() => {
                let mut t = transport.lock().await;
                if let Err(e) = t.maybe_keepalive().await {
                    eprintln!("keepalive: {e:?}");
                }
            }
        }
    }
    println!("kestrel stopped");
}
