#![forbid(unsafe_code)]

//! Kestrel CLI shared library: TOML config, keygen, kestrel:// URI, engine helpers.

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use kestrel_crypto::KemKeySet;
use kestrel_stealth::{StealthConfig, unwrap_app_data, valid_dns_name, wrap_app_data};
use kestrel_tun::{AllowedIps, TunError};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

pub fn cid_tag(cid: u64) -> String {
    let h = blake3::hash(&cid.to_be_bytes());
    hex::encode(h.as_bytes().get(..4).unwrap_or_default())
}

pub fn valid_tunnel_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 && o[1] == 0 && o[2] == 0 && (2..=254).contains(&o[3])
}

pub fn valid_tunnel_ip6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[..4] == [0xfd00, 0x6b65, 0x7374, 0] && s[4..7].iter().all(|x| *x == 0) && s[7] != 0
}

/// Block loopback/link-local/LAN, except the Kestrel TUN `10.0.0.0/24`.
pub fn is_forbidden_dst(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            let tunnel = a == 10 && b == 0 && c == 0;
            !tunnel
                && (a == 0
                    || a == 10
                    || (a == 100 && (b & 0xC0) == 0x40)
                    || a == 127
                    || (a == 169 && b == 254)
                    || (a == 172 && (16..=31).contains(&b))
                    || (a == 192 && (b == 0 || b == 168 || (b == 52 && c == 193)))
                    || (a == 198 && (b == 18 || b == 19))
                    || a >= 224)
        }
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => is_forbidden_dst(IpAddr::V4(v4)),
            None => {
                let tun = v.segments()[..4] == [0xfd00, 0x6b65, 0x7374, 0];
                !tun && (v.is_loopback() || v.is_unspecified() || v.is_multicast() || v.is_unicast_link_local() || v.is_unique_local())
            }
        },
    }
}

pub fn blocked_packet(p: &[u8]) -> bool {
    kestrel_tun::extract_addrs(p).is_some_and(|(_, dst)| is_forbidden_dst(dst))
}

type UsedIps = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<Ipv4Addr, u64>>>;
pub struct IpReservation {
    pub committed: bool,
    pub ip: Ipv4Addr,
    pub ip6: Ipv6Addr,
    pub cid: u64,
    pub used: UsedIps,
    pub allowed: std::sync::Arc<AllowedIps>,
}
impl Drop for IpReservation {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(mut m) = self.used.lock() {
                m.remove(&self.ip);
            }
            self.allowed.remove_host(&IpAddr::V4(self.ip), self.cid);
            self.allowed.remove_host(&IpAddr::V6(self.ip6), self.cid);
        }
    }
}

pub async fn terminated(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Format(String),
    Length,
    Crypto(kestrel_crypto::CryptoError),
    Tun(TunError),
}
impl From<kestrel_crypto::CryptoError> for ConfigError {
    fn from(e: kestrel_crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<TunError> for ConfigError {
    fn from(e: TunError) -> Self {
        Self::Tun(e)
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub listen: String,
    pub fallback_addr: String,
    pub sni: String,
    pub stealth_psk: String,
    pub server_seed_hex: String,
    pub tun_name: String,
    pub tun_ip: String,
    #[serde(default = "default_tun_ip6")]
    pub tun_ip6: String,
    pub allowed_ips: Vec<String>,
    pub brutal_mbps: Option<f64>,
    #[serde(default)]
    pub udp_port_range: Option<[u16; 2]>,
    #[serde(default)]
    pub auto_route: bool,
    /// Wire-v2 KEM key rotations (2–3 overlapping keys are supported).
    #[serde(default)]
    pub rotation_keys: Vec<RotationKeyConfig>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct RotationKeyConfig {
    pub seed_hex: String,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl std::fmt::Debug for RotationKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotationKeyConfig").field("seed_hex", &"<redacted>").field("valid_from", &self.valid_from).field("valid_until", &self.valid_until).finish()
    }
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("listen", &self.listen)
            .field("fallback_addr", &self.fallback_addr)
            .field("sni", &self.sni)
            .field("stealth_psk", &"<redacted>")
            .field("server_seed_hex", &"<redacted>")
            .field("tun_name", &self.tun_name)
            .field("tun_ip", &self.tun_ip)
            .field("tun_ip6", &self.tun_ip6)
            .field("allowed_ips", &self.allowed_ips)
            .field("rotation_keys", &self.rotation_keys.len())
            .field("auto_route", &self.auto_route)
            .finish_non_exhaustive()
    }
}

/// Build the server's active KEM key set from the primary seed plus rotations.
pub fn build_key_set(cfg: &ServerConfig) -> Result<KemKeySet, ConfigError> {
    let mut keys = KemKeySet::new(kestrel_crypto::KemKeypair::from_seed(seed_from_hex(&cfg.server_seed_hex)?)?);
    for r in &cfg.rotation_keys {
        let seed = seed_from_hex(&r.seed_hex)?;
        if r.valid_from >= r.valid_until {
            return Err(ConfigError::Format("rotation validity window is empty".into()));
        }
        keys.add(seed, r.valid_from, r.valid_until)?;
    }
    Ok(keys)
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ClientConfig {
    pub server: String,
    pub server_ek_b64: String,
    pub stealth_psk: String,
    pub sni: String,
    pub tun_name: String,
    pub tun_ip: String,
    #[serde(default = "default_tun_ip6")]
    pub tun_ip6: String,
    pub allowed_ips: Vec<String>,
    pub brutal_mbps: Option<f64>,
    pub fallback_addr: String,
    #[serde(default)]
    pub assign_ip_from_server: bool,
    #[serde(default)]
    pub udp_port_range: Option<[u16; 2]>,
    #[serde(default = "default_true")]
    pub auto_route: bool,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server", &self.server)
            .field("server_ek_b64_len", &self.server_ek_b64.len())
            .field("stealth_psk", &"<redacted>")
            .field("sni", &self.sni)
            .field("tun_name", &self.tun_name)
            .field("tun_ip", &self.tun_ip)
            .field("tun_ip6", &self.tun_ip6)
            .field("allowed_ips", &self.allowed_ips)
            .field("auto_route", &self.auto_route)
            .finish_non_exhaustive()
    }
}

fn default_tun_ip6() -> String {
    "fd00:6b65:7374::1".into()
}

pub fn decode_ek(s: &str) -> Option<Vec<u8>> {
    if let Ok(v) = URL_SAFE_NO_PAD.decode(s) {
        return Some(v);
    }
    STANDARD.decode(s).ok()
}

pub fn decode_psk(s: &str) -> Option<[u8; 32]> {
    let raw = hex::decode(s).ok()?;
    if raw.len() != 32 || raw.iter().all(|b| *b == 0) {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Some(out)
}

pub fn seed_from_hex(s: &str) -> Result<[u8; 64], ConfigError> {
    let raw = hex::decode(s).map_err(|e| ConfigError::Format(e.to_string()))?;
    if raw.len() != 64 {
        return Err(ConfigError::Length);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn validate_common(tun_ip: &str, psk: &str, allowed: &[String]) -> Result<(), ConfigError> {
    if decode_psk(psk).is_none() {
        return Err(ConfigError::Length);
    }
    let _ = tun_ip.parse::<std::net::IpAddr>().map_err(|e| ConfigError::Format(e.to_string()))?;
    if allowed.is_empty() {
        return Err(ConfigError::Format("allowed_ips is empty".into()));
    }
    Ok(())
}

pub fn validate_server(c: &ServerConfig) -> Result<(), ConfigError> {
    c.listen.parse::<SocketAddr>().map_err(|e| ConfigError::Format(e.to_string()))?;
    if c.fallback_addr != "auto" && c.fallback_addr.parse::<SocketAddr>().is_err() && !c.fallback_addr.contains(':') {
        return Err(ConfigError::Format("fallback_addr must be auto, host:port or ip:port".into()));
    }
    let _ = seed_from_hex(&c.server_seed_hex)?;
    validate_common(&c.tun_ip, &c.stealth_psk, &c.allowed_ips)
}

/// The kill-switch may only be disabled by an explicit CLI opt-out. Config
/// loading validates fields before `main()` sees flags, so this check lives
/// separately (HIGH-03).
pub fn validate_auto_route(c: &ClientConfig, explicit_opt_out: bool) -> Result<(), ConfigError> {
    if !c.auto_route && !explicit_opt_out {
        return Err(ConfigError::Format("auto_route=false disables the kill-switch; use --no-auto-route".into()));
    }
    Ok(())
}

pub fn validate_client(c: &ClientConfig) -> Result<(), ConfigError> {
    if !c.assign_ip_from_server {
        return Err(ConfigError::Format("assign_ip_from_server=false is unsupported".into()));
    }
    c.server.parse::<SocketAddr>().map_err(|e| ConfigError::Format(e.to_string()))?;
    if decode_ek(&c.server_ek_b64).map(|v| v.len()) != Some(1184) {
        return Err(ConfigError::Length);
    }
    validate_common(&c.tun_ip, &c.stealth_psk, &c.allowed_ips)
}

fn default_true() -> bool {
    true
}

fn check_config_mode(path: &str) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(|e| ConfigError::Format(e.to_string()))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(ConfigError::Format("config must be 0600 (no group/world access)".into()));
        }
    }
    Ok(())
}

fn load<T: serde::de::DeserializeOwned>(path: &str, validate: fn(&T) -> Result<(), ConfigError>) -> Result<T, ConfigError> {
    check_config_mode(path)?;
    let s = std::fs::read_to_string(path).map_err(|e| ConfigError::Format(e.to_string()))?;
    let c: T = toml::from_str(&s).map_err(|e| ConfigError::Format(e.to_string()))?;
    validate(&c)?;
    Ok(c)
}

pub fn load_server(path: &str) -> Result<ServerConfig, ConfigError> {
    load(path, validate_server)
}
pub fn load_client(path: &str) -> Result<ClientConfig, ConfigError> {
    load(path, validate_client)
}

pub struct KeyMaterial {
    pub seed_hex: String,
    pub ek_b64: String,
    pub psk_hex: String,
    pub uri: String,
}

pub fn genkey(host: &str, port: u16, sni: &str) -> Result<KeyMaterial, ConfigError> {
    let mut seed = [0u8; 64];
    let mut psk = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| ConfigError::Format("RNG failed".into()))?;
    getrandom::fill(&mut psk).map_err(|_| ConfigError::Format("RNG failed".into()))?;
    let kp = kestrel_crypto::KemKeypair::from_seed(seed)?;
    let ek = URL_SAFE_NO_PAD.encode(&kp.ek);
    let psk_hex = hex::encode(psk);
    let uri = format!("kestrel://{}:{}@{}:{}?sni={}#kestrel", ek, psk_hex, host, port, sni);
    Ok(KeyMaterial { seed_hex: hex::encode(seed), ek_b64: ek, psk_hex, uri })
}

pub struct RotationMaterial {
    pub seed_hex: String,
    pub ek_b64: String,
    pub valid_from: u64,
    pub valid_until: u64,
    pub uri: String,
}

/// Generate the next KEM key for a running v2 server. The returned TOML block
/// must be appended to server.toml and the URI distributed to clients.
pub fn rotate_key(cfg: &ServerConfig, host: &str, days: u64) -> Result<RotationMaterial, ConfigError> {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).map_err(|_| ConfigError::Format("RNG failed".into()))?;
    let kp = kestrel_crypto::KemKeypair::from_seed(seed)?;
    let ek_b64 = URL_SAFE_NO_PAD.encode(&kp.ek);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let valid_until = now.checked_add(days.checked_mul(86_400).ok_or(ConfigError::Length)?).ok_or(ConfigError::Length)?;
    let port = cfg.listen.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(58_321);
    let uri = format!("kestrel://{}:{}@{}:{}?sni={}#kestrel", ek_b64, cfg.stealth_psk, host, port, cfg.sni);
    Ok(RotationMaterial { seed_hex: hex::encode(seed), ek_b64, valid_from: now, valid_until, uri })
}

pub struct ConnectionUri {
    pub ek_b64: String,
    pub psk_hex: String,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub mbps: Option<f64>,
    pub name: String,
}

impl ConnectionUri {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        let rest = s.strip_prefix("kestrel://").ok_or_else(|| ConfigError::Format("missing kestrel://".into()))?;
        let (ek, after) = rest.split_once('@').ok_or_else(|| ConfigError::Format("missing @".into()))?;
        let (ek, psk_hex) = ek.split_once(':').ok_or_else(|| ConfigError::Format("missing stealth PSK".into()))?;
        if decode_psk(psk_hex).is_none() {
            return Err(ConfigError::Length);
        }
        let (hp, name) = match after.split_once('#') {
            Some((a, n)) => (a, n.to_string()),
            None => (after, "kestrel".to_string()),
        };
        let (addr, query) = match hp.split_once('?') {
            Some((a, q)) => (a, q),
            None => (hp, ""),
        };
        let (host, port) = addr.rsplit_once(':').ok_or_else(|| ConfigError::Format("missing port".into()))?;
        let port = port.parse::<u16>().map_err(|e| ConfigError::Format(e.to_string()))?;
        if decode_ek(ek).map(|v| v.len()) != Some(1184) {
            return Err(ConfigError::Length);
        }
        let mut sni = "cloudflare.com".to_string();
        let mut mbps = None;
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "sni" {
                    if !valid_dns_name(v) {
                        return Err(ConfigError::Format("URI sni must be a valid DNS name".into()));
                    }
                    sni = v.to_string();
                }
                if k == "mbps" {
                    let m = v.parse::<f64>().map_err(|e| ConfigError::Format(e.to_string()))?;
                    if !m.is_finite() || !(1.0..=100_000.0).contains(&m) {
                        return Err(ConfigError::Format("URI mbps must be in 1..100000".into()));
                    }
                    mbps = Some(m);
                }
            }
        }
        Ok(Self { ek_b64: ek.to_string(), psk_hex: psk_hex.to_string(), host: host.to_string(), port, sni, mbps, name })
    }

    pub fn into_client_config(self, listen: &str) -> ClientConfig {
        let server = format!("{}:{}", self.host, self.port);
        ClientConfig {
            server,
            server_ek_b64: self.ek_b64,
            stealth_psk: self.psk_hex,
            sni: self.sni,
            tun_name: "kestrel0".into(),
            tun_ip: "10.0.0.2".into(),
            tun_ip6: default_tun_ip6(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            brutal_mbps: self.mbps,
            fallback_addr: listen.to_string(),
            assign_ip_from_server: true,
            udp_port_range: Some([58300, 58399]),
            auto_route: true,
        }
    }
}

pub fn stealth_config(sni: &str, fallback: &str) -> StealthConfig {
    let mut cfg = StealthConfig { sni: sni.to_string(), ..StealthConfig::default() };
    if fallback == "auto" {
        cfg.fallback_sni = true;
    } else if let Ok(addr) = fallback.parse::<SocketAddr>() {
        cfg.fallback_addr = addr;
    } else {
        cfg.fallback_host = Some(fallback.to_string());
    }
    cfg
}

pub fn build_allowed(prefixes: &[String], conn_id: u64) -> Result<AllowedIps, ConfigError> {
    let mut t = AllowedIps::new();
    for p in prefixes {
        t.add(p, conn_id)?;
    }
    Ok(t)
}

/// Rebind the client's `(conn_id, AllowedIps)` pair after a transport
/// replacement (reconnect / failover). Stale ownership silently drops every
/// valid downlink packet while the kill-switch stays active (CRIT-02).
pub fn resync_allowed(cid: &mut u64, allowed: &mut AllowedIps, new_cid: u64) -> Result<(), ConfigError> {
    if *cid == new_cid {
        return Ok(());
    }
    // Rebuilding the prefix trie must not drop other peers' dynamic owners
    // (multi-client / shared CGNAT).
    let hosts = allowed.dynamic_hosts();
    let old_cid = *cid;
    *cid = new_cid;
    *allowed = build_allowed(&["10.0.0.0/24".into(), "fd00:6b65:7374::/64".into()], new_cid)?;
    for (ip, owner) in hosts {
        if owner != old_cid {
            allowed.add_host(ip, owner);
        }
    }
    Ok(())
}

pub const ASSIGN_MAGIC: u8 = 0x1A;

/// AEAD-protected first control frame: MAGIC | conn_id(8) | len(2) | ciphertext.
pub fn make_assign_frame(session: &mut kestrel_crypto::Session, conn_id: u64, ip: Ipv4Addr, ip6: Ipv6Addr) -> Result<Vec<u8>, ConfigError> {
    let mut b = kestrel_crypto::alloc(20);
    if let Some(p) = b.get_mut(kestrel_crypto::HEADROOM..) {
        if let Some(v) = p.get_mut(..4) {
            v.copy_from_slice(&ip.octets());
        }
        if let Some(v) = p.get_mut(4..20) {
            v.copy_from_slice(&ip6.octets());
        }
    }
    let _ = session.seal(&conn_id.to_be_bytes(), &mut b)?;
    let ct = b.get(kestrel_crypto::HEADROOM..).ok_or(ConfigError::Length)?;
    let len = u16::try_from(ct.len()).map_err(|_| ConfigError::Length)?;
    let mut out = Vec::with_capacity(11 + ct.len());
    out.push(ASSIGN_MAGIC);
    out.extend_from_slice(&conn_id.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(ct);
    Ok(wrap_app_data(&out))
}

pub fn parse_assign_frame(ct: &[u8], conn_id: u64, session: &mut kestrel_crypto::Session) -> Result<(Ipv4Addr, Ipv6Addr), ConfigError> {
    let mut full = bytes::BytesMut::with_capacity(kestrel_crypto::HEADROOM + ct.len());
    full.resize(kestrel_crypto::HEADROOM, 0);
    full.extend_from_slice(ct);
    session.open(0, &conn_id.to_be_bytes(), &mut full)?;
    let body = full.get(kestrel_crypto::HEADROOM..).ok_or(ConfigError::Length)?;
    let v4: [u8; 4] = body.get(..4).and_then(|v| v.try_into().ok()).ok_or(ConfigError::Length)?;
    let v6: [u8; 16] = body.get(4..20).and_then(|v| v.try_into().ok()).ok_or(ConfigError::Length)?;
    let (ip4, ip6) = (Ipv4Addr::from(v4), Ipv6Addr::from(v6));
    if !valid_tunnel_ip(ip4) || !valid_tunnel_ip6(ip6) {
        return Err(ConfigError::Format("assigned address outside tunnel prefix".into()));
    }
    Ok((ip4, ip6))
}

async fn read_exact_timeout<R: AsyncReadExt + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>, String> {
    let fut = async {
        let mut out = vec![0u8; n];
        let mut off = 0usize;
        while off < n {
            let got = r.read(out.get_mut(off..).ok_or("bad buffer slice")?).await.map_err(|e| e.to_string())?;
            if got == 0 {
                return Err("connection closed".to_string());
            }
            off += got;
        }
        Ok(out)
    };
    tokio::time::timeout(Duration::from_secs(5), fut).await.map_err(|_| "handshake timeout".to_string())?
}

/// Read exactly one TLS handshake record. Crucially, this never over-reads
/// the following assign frame into a discarded 8 KB scratch buffer.
pub async fn read_tls_record<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>, String> {
    let head = read_exact_timeout(r, 5).await?;
    if head.first().copied() != Some(0x16) {
        return Err("not a TLS handshake record".into());
    }
    let len = head.get(3..5).and_then(|s| Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]) as usize)).ok_or("bad TLS record length")?;
    if len > 16_384 {
        return Err("TLS record too large".into());
    }
    let body = read_exact_timeout(r, len).await?;
    let mut out = Vec::with_capacity(5 + len);
    out.extend_from_slice(&head);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Read the AEAD-protected 0x1A assignment frame that follows ServerHello.
pub async fn read_assign_frame<R: AsyncReadExt + Unpin>(r: &mut R, session: &mut kestrel_crypto::Session) -> Result<(u64, Ipv4Addr, Ipv6Addr), String> {
    let head = read_exact_timeout(r, 5).await?;
    let rec_len = head.get(3..5).and_then(|s| Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]) as usize)).ok_or("bad TLS application record")?;
    let body = read_exact_timeout(r, rec_len).await?;
    let mut record = head;
    record.extend_from_slice(&body);
    let frame = unwrap_app_data(&record).ok_or("bad application_data frame")?;
    if frame.first().copied() != Some(ASSIGN_MAGIC) {
        return Err("bad assign frame magic".into());
    }
    let cid = frame.get(1..9).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes).ok_or("bad assign conn_id")?;
    let len = frame.get(9..11).and_then(|s| Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]) as usize)).ok_or("bad assign length")?;
    let ct = frame.get(11..11 + len).ok_or("bad assign ciphertext")?;
    let (ip, ip6) = parse_assign_frame(ct, cid, session).map_err(|e| format!("{e:?}"))?;
    Ok((cid, ip, ip6))
}

/// Panic-safe undo registry: `panic = "abort"` skips `Drop`, so the hook runs
/// these commands before the process dies.
static PANIC_UNDO: std::sync::OnceLock<Mutex<Vec<Vec<String>>>> = std::sync::OnceLock::new();

pub fn register_panic_undo(cmd: &[String]) {
    if let Ok(mut g) = PANIC_UNDO.get_or_init(|| Mutex::new(Vec::new())).lock() {
        g.push(cmd.to_vec());
    }
}

pub fn run_panic_undo() {
    if let Some(cell) = PANIC_UNDO.get()
        && let Ok(g) = cell.lock()
    {
        for cmd in g.iter().rev() {
            let _ = Command::new(&cmd[0]).args(&cmd[1..]).status();
        }
    }
}

pub fn install_panic_hook(bin: &'static str) {
    std::panic::set_hook(Box::new(move |info| {
        eprintln!("{bin} panic: {info}");
        run_panic_undo();
    }));
}

/// Route/sysctl/nft changes with automatic rollback on drop (kill-switch).
pub struct RouteGuard {
    undo: Vec<Vec<String>>,
    sysctl: Vec<(String, String)>,
    nft: bool,
    nft_kill: bool,
    stamp: Option<String>,
}

fn sysctl_set(k: &str, v: &str) -> Vec<String> {
    vec!["sysctl".into(), "-qw".into(), format!("{k}={v}")]
}
fn nft_del(t: &str) -> Vec<String> {
    vec!["nft".into(), "delete".into(), "table".into(), "inet".into(), t.into()]
}

pub fn nft_apply(cfg: &str) -> Result<(), String> {
    let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err("nft -f failed".into());
    }
    Ok(())
}

fn undo_args(args: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    if let Some(i) = out.iter().position(|s| s == "replace") {
        out[i] = "del".into();
    }
    out
}

impl RouteGuard {
    pub fn empty() -> Self {
        Self { undo: Vec::new(), sysctl: Vec::new(), nft: false, nft_kill: false, stamp: None }
    }

    fn parse_sysctl(out: Option<String>, default: &str) -> String {
        out.and_then(|v| v.rsplit_once('=').map(|(_, x)| x.trim().to_string())).unwrap_or_else(|| default.into())
    }
    fn sysctl_value(key: &str, default: &str) -> String {
        Self::parse_sysctl(Self::run(&["sysctl", "-q", key]).ok(), default)
    }

    fn run(args: &[&str]) -> Result<String, String> {
        let out = Command::new(args[0]).args(&args[1..]).output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("{} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn add(&mut self, args: &[&str]) -> Result<(), String> {
        Self::run(args)?;
        let undo = undo_args(args);
        register_panic_undo(&undo);
        self.undo.push(undo);
        Ok(())
    }

    fn default_dev() -> Option<String> {
        let out = Self::run(&["ip", "route", "show", "default"]).ok()?;
        let fields: Vec<&str> = out.split_whitespace().collect();
        fields.iter().position(|v| *v == "dev").and_then(|i| fields.get(i + 1)).map(|s| s.to_string())
    }

    /// Pin the resolver to the tunnel as well: the nft kill-switch already
    /// blocks interface-bound resolvers, `resolvectl` makes the intent explicit
    /// and survives NetworkManager rewriting `/etc/resolv.conf`.
    pub fn apply_client(&mut self, server_ip: &str, tun: &str) -> Result<(), String> {
        let dns = std::env::var("KESTREL_DNS").unwrap_or_else(|_| "1.1.1.1".into());
        let out = Self::run(&["ip", "route", "show", "default"])?;
        let f: Vec<&str> = out.split_whitespace().collect();
        let gw = f.iter().position(|v| *v == "via").and_then(|i| f.get(i + 1)).ok_or("no default gateway")?;
        let dev = f.iter().position(|v| *v == "dev").and_then(|i| f.get(i + 1)).ok_or("no default device")?;
        self.add(&["ip", "route", "replace", &format!("{server_ip}/32"), "via", gw, "dev", dev])?;
        self.add(&["ip", "route", "replace", "0.0.0.0/1", "dev", tun])?;
        self.add(&["ip", "route", "replace", "128.0.0.0/1", "dev", tun])?;
        self.add(&["ip", "-6", "route", "replace", "::/1", "dev", tun])?;
        self.add(&["ip", "-6", "route", "replace", "8000::/1", "dev", tun])?;
        // Freeze IPv6 autoconfiguration so a more-specific RA route cannot
        // bypass the tunnel. Restored by Drop / panic undo.
        let key = format!("net.ipv6.conf.{dev}.accept_ra");
        let old = Self::sysctl_value(&key, "1");
        Self::run(&["sysctl", "-qw", &format!("{key}=0")])?;
        register_panic_undo(&sysctl_set(&key, &old));
        // SIGKILL/OOM cannot run Drop or a panic hook: an external watchdog
        // reads this snapshot back with `kestrel --cleanup-tun`.
        let _ = std::fs::create_dir_all("/run/kestrel");
        let stamp = format!("/run/kestrel/{tun}.accept_ra");
        let _ = std::fs::write(&stamp, format!("{key}={old}\n"));
        let _ = std::fs::write(format!("/run/kestrel/{tun}.state"), format!("server={server_ip}\n"));
        self.stamp = Some(stamp);
        self.sysctl.push((key, old));
        // Kill-switch: only loopback, the tunnel and the server may leave.
        let cfg = format!(
            "table inet kestrel_kill {{\n  chain output {{\n    type filter hook output priority -10 ; policy drop ;\n    oifname \"lo\" accept\n    oifname \"{tun}\" accept\n    ip daddr {server_ip} accept\n  }}\n}}\n"
        );
        nft_apply(&cfg).map_err(|_| "nft kestrel_kill failed".to_string())?;
        register_panic_undo(&nft_del("kestrel_kill"));
        self.nft_kill = true;
        if Self::run(&["resolvectl", "--version"]).is_ok() {
            Self::run(&["resolvectl", "dns", tun, &dns])?;
            Self::run(&["resolvectl", "domain", tun, "~."])?;
            let undo = vec!["resolvectl".into(), "revert".into(), tun.into()];
            register_panic_undo(&undo);
            self.undo.push(undo);
        }
        Ok(())
    }

    pub fn apply_server(&mut self) -> Result<(), String> {
        let mut snap = String::new();
        for key in ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"] {
            let old = Self::sysctl_value(key, "0");
            Self::run(&["sysctl", "-qw", &format!("{key}=1")])?;
            register_panic_undo(&sysctl_set(key, &old));
            snap.push_str(&format!("{key}={old}\n"));
            self.sysctl.push((key.to_string(), old));
        }
        let _ = std::fs::write("/run/kestrel/server.forwarding", snap);
        let dev = Self::default_dev().ok_or("no default device")?;
        let cfg = format!("table inet kestrel_nat {{\n  chain postrouting {{\n    type nat hook postrouting priority 100 ;\n    oifname \"{}\" masquerade\n  }}\n}}\n", dev);
        nft_apply(&cfg).map_err(|_| "nft kestrel_nat failed".to_string())?;
        if !Command::new("nft").args(["list", "table", "inet", "kestrel_nat"]).status().map(|s| s.success()).unwrap_or(false) {
            return Err("nft table not created".into());
        }
        register_panic_undo(&nft_del("kestrel_nat"));
        self.nft = true;
        Ok(())
    }
}

/// Idempotent kill-switch rollback for paths where Rust destructors cannot
/// run (`SIGKILL`, OOM-killer). Called by an external watchdog / `ExecStopPost`.
/// Exponential reconnect delay after a TCP fallback dies or a session is lost.
pub fn reconnect_backoff(current: Duration) -> Duration {
    (current * 2).min(Duration::from_secs(60))
}

pub fn cleanup_kill_switch(tun: &str) {
    let routes: [&[&str]; 4] = [
        &["ip", "route", "del", "0.0.0.0/1", "dev", tun],
        &["ip", "route", "del", "128.0.0.0/1", "dev", tun],
        &["ip", "-6", "route", "del", "::/1", "dev", tun],
        &["ip", "-6", "route", "del", "8000::/1", "dev", tun],
    ];
    for args in routes {
        let _ = Command::new(args[0]).args(&args[1..]).status();
    }
    let _ = Command::new("nft").args(["delete", "table", "inet", "kestrel_kill"]).status();
    let stamp = format!("/run/kestrel/{tun}.accept_ra");
    if let Ok(state) = std::fs::read_to_string(format!("/run/kestrel/{tun}.state")) {
        if let Some(ip) = state.trim().strip_prefix("server=") {
            let _ = Command::new("ip").args(["route", "del", &format!("{ip}/32")]).status();
        }
        let _ = Command::new("resolvectl").args(["revert", tun]).status();
        let _ = std::fs::remove_file(format!("/run/kestrel/{tun}.state"));
    }
    if let Ok(kv) = std::fs::read_to_string(&stamp) {
        let _ = Command::new("sysctl").args(["-qw", kv.trim()]).status();
        let _ = std::fs::remove_file(&stamp);
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        for cmd in self.undo.iter().rev() {
            let _ = Command::new(&cmd[0]).args(&cmd[1..]).status();
        }
        for (key, old) in &self.sysctl {
            let _ = Command::new("sysctl").args(["-qw", &format!("{key}={old}")]).status();
        }
        if let Some(stamp) = self.stamp.take() {
            let _ = std::fs::remove_file(stamp);
        }
        if self.nft {
            let _ = Command::new("nft").args(["delete", "table", "inet", "kestrel_nat"]).status();
        }
        if self.nft_kill {
            let _ = Command::new("nft").args(["delete", "table", "inet", "kestrel_kill"]).status();
        }
    }
}

#[cfg(test)]
mod tests {
    const TEST_PSK: [u8; 32] = [3u8; 32];

    fn err<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => panic!("kestrel engine error: {e:?}"),
        }
    }

    async fn read_tls_frame<R: tokio::io::AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>, String> {
        let h = read_exact_timeout(r, 5).await?;
        let n = h.get(3..5).and_then(|v| Some(u16::from_be_bytes([*v.first()?, *v.get(1)?]) as usize)).ok_or("bad record length")?;
        let b = read_exact_timeout(r, n).await?;
        let mut rec = h;
        rec.extend_from_slice(&b);
        unwrap_app_data(&rec).ok_or_else(|| "bad application data".to_string())
    }

    use super::*;
    use bytes::BytesMut;
    use kestrel_crypto::{HEADROOM, HandshakeInput, KemKeySet, Session, client_finish, server_accept, server_offer};
    use kestrel_stealth::{ClientHelloInfo, build_client_hello, build_server_hello, parse_client_hello, parse_server_hello, server_confirm, stealth_key};
    use kestrel_transport::{ClientTransport, write_tcp_frame};
    use kestrel_tun::{MemoryIo, PacketIo, extract_addrs, recv_into};
    use tokio::io::{AsyncWriteExt, duplex};

    fn ip4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p
    }

    #[test]
    fn acl_blocks_loopback_metadata_and_lan_but_not_tun() {
        for (ip, want) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), true),
            (IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), true),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), true),
            (IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)), true),
            (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), true),
            (IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 254)), true),
            (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), true),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)), false),
            (IpAddr::V6(Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, 1)), false),
        ] {
            assert_eq!(is_forbidden_dst(ip), want, "{ip}");
        }
    }

    #[test]
    fn sysctl_value_parses_assignment() {
        assert_eq!(RouteGuard::parse_sysctl(Some("net.ipv6.conf.wlan0.accept_ra = 1".into()), "0"), "1");
        assert_eq!(RouteGuard::parse_sysctl(None, "1"), "1");
    }

    #[test]
    fn auto_route_default_and_opt_out() {
        assert!(default_true());
        let mut c = err(ConnectionUri::parse(&err(genkey("1.2.3.4", 58_321, "cloudflare.com")).uri)).into_client_config("1.1.1.1:443");
        err(validate_client(&c));
        c.auto_route = false;
        assert!(validate_auto_route(&c, false).is_err());
        assert!(validate_auto_route(&c, true).is_ok());
    }

    #[test]
    fn uri_validates_sni_and_mbps() {
        let k = err(genkey("1.2.3.4", 58_321, "cloudflare.com"));
        assert!(ConnectionUri::parse(&k.uri).is_ok());
        let bad_sni = k.uri.replace("sni=cloudflare.com", "sni=bad_host");
        assert!(ConnectionUri::parse(&bad_sni).is_err());
        let ok_mbps = k.uri.replace("#kestrel", "&mbps=50000#kestrel");
        assert_eq!(err(ConnectionUri::parse(&ok_mbps)).mbps, Some(50_000.0));
        for v in ["0", "100001", "abc", "NaN"] {
            let bad = k.uri.replace("#kestrel", &format!("&mbps={v}#kestrel"));
            assert!(ConnectionUri::parse(&bad).is_err(), "mbps={v} accepted");
        }
    }

    #[test]
    fn ip_reservation_releases_uncommitted_ip() {
        let used = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::from([(Ipv4Addr::LOCALHOST, 7u64)])));
        let a = std::sync::Arc::new(AllowedIps::new());
        let r = IpReservation { committed: false, ip: Ipv4Addr::LOCALHOST, ip6: Ipv6Addr::LOCALHOST, cid: 7, used: used.clone(), allowed: a };
        drop(r);
        assert_eq!(used.lock().map(|m| m.len()).unwrap_or(99), 0);
    }
    #[test]
    fn route_guard_undo_uses_route_del() {
        for (args, want) in [
            (vec!["ip", "route", "replace", "0.0.0.0/1", "dev", "tun0"], vec!["ip", "route", "del", "0.0.0.0/1", "dev", "tun0"]),
            (vec!["ip", "-6", "route", "replace", "::/1", "dev", "tun0"], vec!["ip", "-6", "route", "del", "::/1", "dev", "tun0"]),
        ] {
            assert_eq!(undo_args(&args), want);
        }
    }

    fn setup_handshake() -> (Vec<u8>, kestrel_crypto::Offer, ClientHelloInfo, Vec<u8>, Session) {
        let kp = kestrel_crypto::KemKeypair::generate();
        let ek = kp.ek.clone();
        let cfg = StealthConfig { stealth_psk: TEST_PSK, ..stealth_config("cloudflare.com", "1.1.1.1:443") };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let (ch, offer) = err(build_client_hello(&ek, &cfg, now));
        let info = parse_client_hello(&ch).expect("CH parse");
        let srv = server_offer();
        let conf = server_confirm(&stealth_key(&TEST_PSK), &info.session_id, &srv.x_pk);
        let sh = build_server_hello(&srv.x_pk, &conf, &info.session_id, &info.kem_ct);
        let acc = err(server_accept(srv, &KemKeySet::new(kp), HandshakeInput { ek_id: info.ek_id, client_x_pk: &info.x_pk, kem_ct: &info.kem_ct, client_hello: &ch, server_hello: &sh, now }));
        (ch, offer, info, sh, acc.session)
    }

    #[tokio::test]
    async fn assign_frame_survives_coalesced_tcp_write() {
        let (ch, offer, info, sh, mut srv_session) = setup_handshake();
        let cid = 0x5A5A123456789ABCu64;
        let assigned = Ipv4Addr::new(10, 0, 0, 2);
        let frame = err(make_assign_frame(&mut srv_session, cid, assigned, Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, 9)));

        let (mut tx, mut rx) = duplex(8192);
        let writer = tokio::spawn(async move {
            // Single write: this exact case used to break the old client.
            let mut both = sh;
            both.extend_from_slice(&frame);
            let _ = tx.write_all(&both).await;
            let _ = tx.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let record = err(read_tls_record(&mut rx).await);
        let shi = parse_server_hello(&record).expect("SH parse");
        assert!(kestrel_stealth::verify_confirm(&stealth_key(&TEST_PSK), &info.session_id, &shi.x_pk, &shi.confirm));
        let mut client = err(client_finish(offer, &shi.x_pk, &ch, &record));
        let (got_cid, got_ip, _got_ip6) = err(read_assign_frame(&mut rx, &mut client).await);
        assert_eq!(got_cid, cid);
        assert_eq!(got_ip, assigned);
        let _ = writer.await;
    }

    #[tokio::test]
    async fn tcp_failover_data_roundtrip() {
        let kp = kestrel_crypto::KemKeypair::generate();
        let ek = kp.ek.clone();
        let keys = KemKeySet::new(kp);
        let cfg = stealth_config("cloudflare.com", "1.1.1.1:443");
        let cfg = StealthConfig { stealth_psk: TEST_PSK, ..cfg };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let (ch, offer) = err(build_client_hello(&ek, &cfg, now));
        let info = parse_client_hello(&ch).expect("CH parse");
        let acc = err(server_accept(server_offer(), &keys, HandshakeInput { ek_id: info.ek_id, client_x_pk: &info.x_pk, kem_ct: &info.kem_ct, client_hello: &[], server_hello: &[], now }));
        let client_session = err(client_finish(offer, &acc.x_pk, &[], &[]));

        let listener = err(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let tcp_addr = err(listener.local_addr());
        let new_cid = 0xF00DBAAD12345678u64;
        let new_ip = Ipv4Addr::new(10, 0, 0, 9);
        let mock = tokio::spawn(async move {
            let (mut s, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let mut hello = [0u8; 8192];
            let n = match s.read(&mut hello).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let ch = hello.get(..n).unwrap_or_default();
            let hi = match parse_client_hello(ch) {
                Some(v) => v,
                None => return,
            };
            let srv = server_offer();
            let conf = server_confirm(&stealth_key(&TEST_PSK), &hi.session_id, &srv.x_pk);
            let sh = build_server_hello(&srv.x_pk, &conf, &hi.session_id, &hi.kem_ct);
            let a = match server_accept(srv, &keys, HandshakeInput { ek_id: hi.ek_id, client_x_pk: &hi.x_pk, kem_ct: &hi.kem_ct, client_hello: ch, server_hello: &sh, now: 0 }) {
                Ok(v) => v,
                Err(_) => return,
            };
            if s.write_all(&sh).await.is_err() {
                return;
            }
            let mut server_session = a.session;
            let assign = match make_assign_frame(&mut server_session, new_cid, new_ip, Ipv6Addr::new(0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0, 9)) {
                Ok(v) => v,
                Err(_) => return,
            };
            if s.write_all(&assign).await.is_err() {
                return;
            }
            let mh = match read_tls_frame(&mut s).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let _ = mh;
            let fh = match read_tls_frame(&mut s).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let fseq = u64::from_be_bytes(fh.get(11..19).unwrap_or(&[0; 8]).try_into().unwrap_or([0; 8]));
            let fl = match fh.get(9..11) {
                Some(v) => u16::from_be_bytes([v[0], v[1]]) as usize,
                None => return,
            };
            let fct = match fh.get(19..19 + fl) {
                Some(v) => v.to_vec(),
                None => return,
            };
            let mut full = bytes::BytesMut::with_capacity(kestrel_crypto::HEADROOM + fct.len());
            full.resize(kestrel_crypto::HEADROOM, 0);
            full.extend_from_slice(&fct);
            if server_session.open(fseq, &fseq.to_be_bytes(), &mut full).is_err() {
                return;
            }
            let plain = full.get(kestrel_crypto::HEADROOM..).unwrap_or_default().to_vec();
            if extract_addrs(&plain).map(|(src, dst)| (src.to_string(), dst.to_string())) != Some(("10.0.0.9".into(), "10.0.0.1".into())) {
                return;
            }
            let mut out = kestrel_crypto::alloc(4);
            if let Some(p) = out.get_mut(kestrel_crypto::HEADROOM..) {
                p.copy_from_slice(b"PONG");
            }
            let out_seq = server_session.tx_seq();
            if server_session.seal(&out_seq.to_be_bytes(), &mut out).is_err() {
                return;
            }
            let ct = out.get(kestrel_crypto::HEADROOM..).unwrap_or_default();
            let _ = write_tcp_frame(&mut s, new_cid, out_seq, ct).await;
        });

        let blackhole: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap_or_else(|_| unreachable!());
        let mut transport = err(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), blackhole, tcp_addr, 0xABCDEF0123456789u64, client_session, None));
        for _ in 0..10 {
            transport.note_sent();
        }
        assert!(err(transport.maybe_failover(&ek, &cfg).await));
        assert!(transport.on_tcp());
        err(transport.send(&ip4([10, 0, 0, 9], [10, 0, 0, 1])).await);
        let got = err(transport.recv().await);
        assert_eq!(got, b"PONG");
        let _ = mock.await;
    }

    #[test]
    fn genkey_uri_roundtrip() {
        let k = err(genkey("127.0.0.1", 58321, "cloudflare.com"));
        assert_eq!(hex::decode(&k.seed_hex).map(|v| v.len()).ok(), Some(64));
        assert_eq!(decode_ek(&k.ek_b64).map(|v| v.len()), Some(1184));
        assert!(decode_psk(&k.psk_hex).is_some());
        let u = err(ConnectionUri::parse(&k.uri));
        assert_eq!(u.port, 58321);
        assert_eq!(u.sni, "cloudflare.com");
        assert_eq!(u.psk_hex, k.psk_hex);
        let c = u.into_client_config("1.1.1.1:443");
        assert!(c.auto_route);
        assert!(c.allowed_ips.iter().any(|p| p == "::/0"));
        err(validate_client(&c));
    }

    #[test]
    fn e2e_memory_full_stack() {
        let (mut client_io, mut server_io) = MemoryIo::pair();
        let (ch, offer, info, sh, mut server) = setup_handshake();
        let shi = parse_server_hello(&sh).expect("SH parse");
        assert!(kestrel_stealth::verify_confirm(&stealth_key(&TEST_PSK), &info.session_id, &shi.x_pk, &shi.confirm));
        let mut client: Session = err(client_finish(offer, &shi.x_pk, &ch, &sh));
        let allowed = err(build_allowed(&["10.0.0.0/8".into()], 7));

        // client -> server
        server_io.inject(ip4([10, 0, 0, 2], [10, 0, 0, 3]));
        let mut buf = BytesMut::with_capacity(HEADROOM + 64);
        let n = err(recv_into(&mut client_io, &mut buf));
        let pkt = buf.get(HEADROOM..HEADROOM + n).unwrap_or_default();
        let cid = match allowed.route_out(pkt) {
            Some(v) => v,
            None => panic!("no route"),
        };
        let seq = client.tx_seq();
        let aad = [0u8; kestrel_transport::HEADER_LEN];
        err(client.seal(&aad, &mut buf));
        err(server.open(seq, &aad, &mut buf));
        let plain = buf.get(HEADROOM..).unwrap_or_default();
        assert!(allowed.allows_in(plain, cid));
        err(server_io.send_packet(plain));

        // server -> client
        client_io.inject(ip4([10, 0, 0, 3], [10, 0, 0, 2]));
        let mut rbuf = BytesMut::with_capacity(HEADROOM + 64);
        let n = err(recv_into(&mut server_io, &mut rbuf));
        let _rpkt = rbuf.get(HEADROOM..HEADROOM + n).unwrap_or_default();
        let seq2 = server.tx_seq();
        err(server.seal(&aad, &mut rbuf));
        err(client.open(seq2, &aad, &mut rbuf));
        let back = rbuf.get(HEADROOM..).unwrap_or_default();
        assert!(allowed.allows_in(back, 7));
        assert_eq!(extract_addrs(back).map(|v| v.1.to_string()), Some("10.0.0.2".to_string()));

        for i in 0..1_000u32 {
            let mut b = kestrel_crypto::alloc(4);
            if let Some(p) = b.get_mut(kestrel_crypto::HEADROOM..) {
                p.copy_from_slice(&i.to_be_bytes());
            }
            let seq = err(client.seal(&aad, &mut b));
            err(server.open(seq, &aad, &mut b));
        }
    }
}
