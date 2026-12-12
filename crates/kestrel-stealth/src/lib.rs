#![forbid(unsafe_code)]

//! Kestrel stealth layer: TLS 1.3-shaped X25519MLKEM768 handshake,
//! session_id authentication tag, replay cache, transparent fallback relay,
//! TLS Application Data framing with vision padding.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blake3::Hasher;
use kestrel_crypto::{Accepted, CryptoError, HandshakeInput, KemKeySet, Offer, client_offer, server_accept, server_offer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

pub const KEY_SHARE_GROUP: u16 = 0x11EC; // X25519MLKEM768
/// v2 extension carrying BLAKE3(EK)[0..4] so the server can pick the active KEM key.
pub const KEY_ID_EXT: u16 = 0x4B45;
/// v3 extension carrying the 16-byte server possession proof.
pub const CONFIRM_EXT: u16 = 0x4B46;
/// Wire v3: TLS application_data record type used for all post-handshake frames.
pub const APP_DATA_TYPE: u8 = 0x17;
const WINDOW: u64 = 60;
/// Two 16,384-bit Bloom generations, each covering CACHE_TTL/2 = 45 s.
/// An entry is remembered for at least 45 s and at most 90 s, with O(1)
/// insertion, no per-entry allocation and no FIFO eviction aliasing.
const BLOOM_WORDS: usize = 16_384 / 64;
const BLOOM_HASHES: usize = 4;
const CACHE_TTL: Duration = Duration::from_secs(90);
const GEN_DURATION: Duration = Duration::from_secs(45);
/// Maximum insertions into one 45 s generation. Beyond this the false-positive
/// rate grows past 2% and would relay every authentic client (CRIT-03).
const BLOOM_MAX_INSERTS: usize = 2048;
/// Global, process-wide count of insertions rejected by the budget.
pub static BLOOM_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);
#[derive(Debug)]
pub enum StealthError {
    Io(std::io::Error),
    Crypto(CryptoError),
    Length,
    Format,
    Random,
    Timeout,
}

impl From<std::io::Error> for StealthError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<CryptoError> for StealthError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

#[derive(Clone)]
pub struct StealthConfig {
    pub sni: String,
    /// Pre-shared 32-byte secret from the connection URI/config (not the public EK).
    pub stealth_psk: [u8; 32],
    pub alpn: Vec<String>,
    pub fallback_addr: SocketAddr,
    /// `auto`: use the SNI from the unauthenticated ClientHello as `<sni>:443`.
    pub fallback_sni: bool,
    /// Explicit `host:port` target (DNS resolved at connect time).
    pub fallback_host: Option<String>,
    pub target_ch_len: usize,
    pub read_timeout: Duration,
    pub connect_timeout: Duration,
    pub relay_timeout: Duration,
}

impl std::fmt::Debug for StealthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StealthConfig")
            .field("sni", &self.sni)
            .field("stealth_psk", &"<redacted>")
            .field("alpn", &self.alpn)
            .field("fallback_addr", &self.fallback_addr)
            .field("fallback_sni", &self.fallback_sni)
            .field("fallback_host", &self.fallback_host)
            .field("target_ch_len", &self.target_ch_len)
            .field("read_timeout", &self.read_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("relay_timeout", &self.relay_timeout)
            .finish()
    }
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            sni: "cloudflare.com".into(),
            stealth_psk: [0u8; 32],
            alpn: vec!["h2".into(), "http/1.1".into()],
            fallback_addr: "1.1.1.1:443".parse().unwrap_or_else(|_| SocketAddr::from(([1, 1, 1, 1], 443))),
            fallback_sni: false,
            fallback_host: None,
            target_ch_len: 1450,
            read_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            relay_timeout: Duration::from_secs(300),
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Cursor over untrusted bytes: every read goes through get(), never indexing.
struct Cur<'a> {
    b: &'a [u8],
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    fn rest(&self) -> &'a [u8] {
        self.b
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let head = self.b.get(..n)?;
        let tail = self.b.get(n..)?;
        self.b = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        let h = self.take(2)?;
        Some(u16::from_be_bytes([h.first().copied()?, h.get(1).copied()?]))
    }
    fn u24(&mut self) -> Option<usize> {
        let h = self.take(3)?;
        Some((h.first().copied()? as usize) << 16 | (h.get(1).copied()? as usize) << 8 | (h.get(2).copied()? as usize))
    }
}

fn be_u16(s: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([s.first().copied()?, s.get(1).copied()?]))
}

fn push_ext(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    if data.len() > u16::MAX as usize {
        return;
    }
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn record(typ: u8, ver: u16, hs_type: u8, body: &[u8]) -> Vec<u8> {
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(hs_type);
    hs.push((body.len() >> 16) as u8);
    hs.push((body.len() >> 8) as u8);
    hs.push(body.len() as u8);
    hs.extend_from_slice(body);
    let mut out = Vec::with_capacity(5 + hs.len());
    out.push(typ);
    out.extend_from_slice(&ver.to_be_bytes());
    out.extend_from_slice(&u16::try_from(hs.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&hs);
    out
}

/// Keyed BLAKE3 secret for stealth tags, derived from the pre-shared stealth PSK.
/// The public encapsulation key is deliberately NOT an input: knowing the EK
/// must not let an active prober mint valid session ids.
pub fn stealth_key(psk: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("Kestrel-stealth/v1.1", psk)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_multicast()
                || o[0] == 0
                || o[0] >= 224
                || (o[0] == 100 && (o[1] & 0xC0) == 0x40))
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_unicast_link_local()
                || v.is_unique_local()
                || (s[0] == 0x2001 && (s[1] == 0x0db8 || (s[1] == 0x0002 && s[2] == 0)))
                || s[0] == 0x2002
                || (s[0] == 0 && s[1..6].iter().all(|x| *x == 0))
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0)))
        }
    }
}

pub fn valid_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-') && !l.ends_with('-'))
}

/// `auto` fallback may only reach a public DNS name; IP literals, reserved
/// ranges and DNS names resolving into them are redirected to the fixed decoy.
async fn safe_fallback_target(host: &str, decoy: &str) -> String {
    if host.parse::<IpAddr>().is_ok() || !valid_dns_name(host) {
        return decoy.to_string();
    }
    let resolved = match tokio::net::lookup_host((host, 443)).await {
        Ok(v) => v.collect::<Vec<_>>(),
        Err(_) => return decoy.to_string(),
    };
    // Pin the checked address: connecting by name would re-resolve and allow
    // a DNS-rebinding race between validation and connect.
    match resolved.first() {
        Some(a) if resolved.iter().all(|x| is_public_ip(x.ip())) => a.to_string(),
        _ => decoy.to_string(),
    }
}

pub struct ClientHelloInfo {
    pub x_pk: [u8; 32],
    pub kem_ct: Vec<u8>,
    pub session_id: [u8; 32],
    pub sni: String,
    pub ek_id: Option<[u8; 4]>,
}

/// Build a binary-valid TLS 1.3 ClientHello with key_share 0x11EC.
/// key_share carries client X25519 pk || ML-KEM ciphertext (1120 bytes total);
/// a TLS padding extension brings the whole record into 1.3-1.6 KB.
/// RFC 8701 GREASE: both bytes equal `0x?A`, e.g. 0x0A0A … 0xFAFA.
fn grease() -> Result<u16, StealthError> {
    let mut b = [0u8; 1];
    getrandom::fill(&mut b).map_err(|_| StealthError::Random)?;
    let v = ((b[0] & 0x0F) << 4) | 0x0A;
    Ok(u16::from_be_bytes([v, v]))
}

/// Chrome-shaped TLS 1.3 ClientHello with post-quantum X25519MLKEM768 key share.
/// Byte layout, extension order and GREASE values follow a modern Chrome ClientHello.
pub fn build_client_hello(server_ek: &[u8], cfg: &StealthConfig, now: u64) -> Result<(Vec<u8>, Offer), StealthError> {
    let offer = client_offer(server_ek)?;
    let mut key_share = Vec::with_capacity(32 + offer.kem_ct.len());
    key_share.extend_from_slice(&offer.x_pk);
    key_share.extend_from_slice(&offer.kem_ct);
    let sid = make_session_id(&stealth_key(&cfg.stealth_psk), now, &key_share)?;
    let [g1, g2, g3, g4, g5] = [grease()?, grease()?, grease()?, grease()?, grease()?];

    let mut exts = Vec::new();
    push_ext(&mut exts, g1, &[]); // leading GREASE extension
    // v2: short identifier of the KEM key this client encapsulated to.
    push_ext(&mut exts, KEY_ID_EXT, &KemKeySet::id_of(server_ek));

    // 0x0000 server_name
    let host = cfg.sni.as_bytes();
    let mut name = Vec::with_capacity(3 + host.len());
    name.push(0);
    name.extend_from_slice(&(host.len() as u16).to_be_bytes());
    name.extend_from_slice(host);
    let mut sni = Vec::with_capacity(2 + name.len());
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(&name);
    push_ext(&mut exts, 0x0000, &sni);
    push_ext(&mut exts, 0x0017, &[]); // extended_master_secret
    push_ext(&mut exts, 0xff01, &[0]); // renegotiation_info

    // 0x000a supported_groups: GREASE, X25519MLKEM768, X25519
    let groups = [g2.to_be_bytes(), KEY_SHARE_GROUP.to_be_bytes(), 0x001Du16.to_be_bytes()].concat();
    push_ext(&mut exts, 0x000a, &groups);
    push_ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats
    push_ext(&mut exts, 0x0023, &[]); // session_ticket

    // 0x0010 ALPN
    let mut alpn = Vec::new();
    for p in &cfg.alpn {
        if p.len() <= u8::MAX as usize {
            alpn.push(p.len() as u8);
            alpn.extend_from_slice(p.as_bytes());
        }
    }
    let mut alpn_list = Vec::with_capacity(2 + alpn.len());
    alpn_list.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    alpn_list.extend_from_slice(&alpn);
    push_ext(&mut exts, 0x0010, &alpn_list);

    push_ext(&mut exts, 0x0005, &[1, 0, 0]); // status_request (type=ocsp, empty context)
    // 0x000d signature_algorithms (Chrome order)
    let sigs = [0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601, 0x0203, 0x0201, g3];
    let sig_bytes = sigs.iter().flat_map(|s| s.to_be_bytes()).collect::<Vec<_>>();
    let mut sig_list = Vec::with_capacity(2 + sig_bytes.len());
    sig_list.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
    sig_list.extend_from_slice(&sig_bytes);
    push_ext(&mut exts, 0x000d, &sig_list);
    push_ext(&mut exts, 0x0012, &[]); // signed_certificate_timestamp

    // 0x0033 key_share: GREASE (1-byte) + X25519MLKEM768
    let mut ks = Vec::new();
    ks.extend_from_slice(&g4.to_be_bytes());
    ks.extend_from_slice(&1u16.to_be_bytes());
    ks.push(0);
    ks.extend_from_slice(&KEY_SHARE_GROUP.to_be_bytes());
    ks.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
    ks.extend_from_slice(&key_share);
    push_ext(&mut exts, 0x0033, &ks);

    push_ext(&mut exts, 0x002d, &[1, 0]); // psk_key_exchange_modes
    // 0x002b supported_versions: GREASE + TLS 1.3
    push_ext(&mut exts, 0x002b, &[4, g5.to_be_bytes()[0], g5.to_be_bytes()[1], 0x03, 0x04]);
    push_ext(&mut exts, 0x001b, &[2, 0x02, 0x01]); // brotli + zlib
    push_ext(&mut exts, 0x4469, &[]); // application_settings

    let overhead = 82usize;
    if cfg.target_ch_len > overhead + exts.len() + 4 {
        let pad = cfg.target_ch_len - overhead - exts.len() - 4;
        push_ext(&mut exts, 0x0015, &vec![0u8; pad.min(4096)]);
    }
    push_ext(&mut exts, grease()?, &[]); // trailing GREASE

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| StealthError::Random)?;
    body.extend_from_slice(&random);
    body.extend_from_slice(&sid);
    let mut suites = Vec::new();
    suites.extend_from_slice(&g1.to_be_bytes()); // GREASE in cipher_suites
    suites.extend_from_slice(&0x1302u16.to_be_bytes());
    suites.extend_from_slice(&0x1303u16.to_be_bytes());
    suites.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&suites);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    Ok((record(0x16, 0x0301, 0x01, &body), offer))
}

/// Zero-panic TLS ClientHello parser. Any malformed/truncated input -> None.
pub fn parse_client_hello(bytes: &[u8]) -> Option<ClientHelloInfo> {
    if bytes.len() > 16_384 {
        return None;
    }
    let mut c = Cur::new(bytes);
    if c.u8()? != 0x16 {
        return None;
    }
    let ver = c.u16()?;
    if ver != 0x0301 && ver != 0x0303 {
        return None;
    }
    let rec = c.u16()? as usize;
    let mut r = Cur::new(c.take(rec)?);
    if r.u8()? != 0x01 {
        return None;
    }
    let hl = r.u24()?;
    let body = r.take(hl)?;
    let mut b = Cur::new(body);
    if b.u16()? != 0x0303 {
        return None;
    }
    let _random = b.take(32)?;
    let sid = b.take(32)?;
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(sid);
    let cs = b.u16()? as usize;
    let _ = b.take(cs)?;
    let comp = b.u8()? as usize;
    let _ = b.take(comp)?;
    let ext_total = b.u16()? as usize;
    let mut e = Cur::new(b.take(ext_total)?);

    let mut x_pk = None;
    let mut kem_ct = None;
    let mut sni = String::new();
    let mut ek_id = None;
    while !e.rest().is_empty() {
        let typ = e.u16()?;
        let len = e.u16()? as usize;
        let d = e.take(len)?;
        if typ == 0x0033 {
            let mut k = Cur::new(d);
            while !k.rest().is_empty() {
                let group = k.u16()?;
                let kl = k.u16()? as usize;
                let kd = k.take(kl)?;
                if group != KEY_SHARE_GROUP {
                    continue;
                } // GREASE key share
                if kd.len() < 48 {
                    return None;
                }
                let mut xp = [0u8; 32];
                xp.copy_from_slice(kd.get(..32)?);
                x_pk = Some(xp);
                kem_ct = Some(kd.get(32..)?.to_vec());
                break;
            }
        } else if typ == KEY_ID_EXT {
            ek_id = d.try_into().ok();
        } else if typ == 0x0000 {
            let mut s = Cur::new(d);
            let _ = s.u16()?;
            if s.u8()? == 0 {
                let nl = s.u16()? as usize;
                sni = String::from_utf8_lossy(s.take(nl)?).into_owned();
            }
        }
    }
    Some(ClientHelloInfo { x_pk: x_pk?, kem_ct: kem_ct?, session_id, sni, ek_id })
}

/// session_id = timestamp(8) || nonce(8) || BLAKE3-keyed tag(16).
pub fn make_session_id(secret: &[u8; 32], now: u64, key_share: &[u8]) -> Result<[u8; 32], StealthError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| StealthError::Random)?;
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&now.to_be_bytes());
    out[8..16].copy_from_slice(&b);
    let mut h = Hasher::new_keyed(secret);
    h.update(&out[..16]);
    h.update(key_share);
    let tag = h.finalize();
    let t = tag.as_bytes();
    out[16..].copy_from_slice(t.get(..16).ok_or(StealthError::Length)?);
    Ok(out)
}

pub fn verify_session_id(secret: &[u8; 32], sid: &[u8; 32], key_share: &[u8], now: u64) -> bool {
    let Some(ts_bytes) = sid.get(..8) else {
        return false;
    };
    let ts = be_u64(ts_bytes);
    if ts.abs_diff(now) > WINDOW {
        return false;
    }
    let mut h = Hasher::new_keyed(secret);
    let Some(prefix) = sid.get(..16) else {
        return false;
    };
    h.update(prefix);
    h.update(key_share);
    let tag = h.finalize();
    let Some(expected) = tag.as_bytes().get(..16) else {
        return false;
    };
    let Some(got) = sid.get(16..) else {
        return false;
    };
    kestrel_crypto::ct_eq(expected, got)
}

fn be_u64(s: &[u8]) -> u64 {
    let mut out = [0u8; 8];
    for (i, v) in out.iter_mut().enumerate() {
        *v = s.get(i).copied().unwrap_or(0);
    }
    u64::from_be_bytes(out)
}

/// Two-generation Bloom filter over `BLAKE3(session_id)`.
///
/// Unlike the old HashMap+VecDeque ring this has no per-entry allocation, no
/// duplicate keys after TTL expiry, and cannot be exhausted by 16k authentic
/// handshakes. A stale generation is cleared atomically at each 45 s tick.
pub struct ReplayFilter {
    words: Box<[AtomicU64; BLOOM_WORDS * 2]>,
    current: AtomicUsize,
    started: Mutex<Instant>,
    inserted: AtomicUsize,
}

/// Backwards-compatible name used by `StealthServer` and older call sites.
pub type ReplayCache = ReplayFilter;

impl Default for ReplayFilter {
    fn default() -> Self {
        let words = std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0));
        Self { words: Box::new(words), current: AtomicUsize::new(0), started: Mutex::new(Instant::now()), inserted: AtomicUsize::new(0) }
    }
}

impl ReplayFilter {
    /// Maximum retention window for a session-id tag.
    pub fn ttl() -> Duration {
        CACHE_TTL
    }

    fn positions(hash: &[u8; 32]) -> [usize; BLOOM_HASHES] {
        let mut out = [0usize; BLOOM_HASHES];
        for (i, p) in out.iter_mut().enumerate() {
            let off = i * 8;
            let word = u32::from_be_bytes(hash.get(off..off + 4).and_then(|v| v.try_into().ok()).unwrap_or([0; 4])) as usize % BLOOM_WORDS;
            *p = word * 64 + (hash.get(off + 4).copied().unwrap_or(0) as usize & 63);
        }
        out
    }

    fn seen_in(&self, generation: usize, pos: &[usize; BLOOM_HASHES]) -> bool {
        pos.iter().all(|p| self.words.get(generation * BLOOM_WORDS + p / 64).map(|w| w.load(Ordering::Acquire) & (1u64 << (p % 64)) != 0).unwrap_or(false))
    }

    fn insert_in(&self, generation: usize, pos: &[usize; BLOOM_HASHES]) {
        for p in pos {
            if let Some(w) = self.words.get(generation * BLOOM_WORDS + p / 64) {
                w.fetch_or(1u64 << (p % 64), Ordering::AcqRel);
            }
        }
    }

    fn clear(&self, generation: usize) {
        for i in generation * BLOOM_WORDS..(generation + 1) * BLOOM_WORDS {
            if let Some(w) = self.words.get(i) {
                w.store(0, Ordering::Release);
            }
        }
    }

    /// Read-only replay check; does not consume the slot.
    pub fn seen(&self, hash: [u8; 32]) -> bool {
        let cur = self.current.load(Ordering::Acquire);
        let pos = Self::positions(&hash);
        self.seen_in(cur, &pos) || self.seen_in(1 - cur, &pos)
    }

    /// true = first sighting; false = duplicate within the 90 s window.
    pub fn insert_if_new(&self, hash: [u8; 32]) -> bool {
        let mut started = match self.started.lock() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let now = Instant::now();
        if now.duration_since(*started) >= GEN_DURATION {
            let next = 1 - self.current.load(Ordering::Acquire);
            self.clear(next);
            self.current.store(next, Ordering::Release);
            self.inserted.store(0, Ordering::Release);
            *started = now;
        }
        let cur = self.current.load(Ordering::Acquire);
        let prev = 1 - cur;
        let pos = Self::positions(&hash);
        if self.seen_in(cur, &pos) || self.seen_in(prev, &pos) {
            return false;
        }
        if self.inserted.fetch_add(1, Ordering::AcqRel) >= BLOOM_MAX_INSERTS {
            BLOOM_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.insert_in(cur, &pos);
        true
    }

    /// True once the current generation has spent its insertion budget.
    /// The caller must fail closed (relay to the decoy) and penalise the source.
    pub fn budget_exhausted(&self) -> bool {
        self.inserted.load(Ordering::Acquire) >= BLOOM_MAX_INSERTS
    }
}

/// Process-wide rejected-insertion counter (monitoring hook, no lock).
pub fn bloom_rejected_total() -> u64 {
    BLOOM_REJECTED_TOTAL.load(Ordering::Relaxed)
}

pub enum Verdict {
    Authentic(ClientHelloInfo),
    Fallback,
}

/// Parse and authenticate the stealth tag. Does not consume the replay entry:
/// the server must only commit it after KEM decapsulation succeeds.
fn inspect_inner(bytes: &[u8], secret: &[u8; 32], now: u64) -> Verdict {
    let info = match parse_client_hello(bytes) {
        Some(v) => v,
        None => {
            return Verdict::Fallback;
        }
    };
    let mut key_share = Vec::with_capacity(32 + info.kem_ct.len());
    key_share.extend_from_slice(&info.x_pk);
    key_share.extend_from_slice(&info.kem_ct);
    if !verify_session_id(secret, &info.session_id, &key_share, now) {
        return Verdict::Fallback;
    }
    Verdict::Authentic(info)
}

/// Server path: authenticate the tag and defer replay commitment to the caller.
pub fn inspect_first_bytes_for_server(bytes: &[u8], secret: &[u8; 32], now: u64) -> Verdict {
    inspect_inner(bytes, secret, now)
}

/// Hash used by the two-generation replay filter.
pub fn session_id_hash(info: &ClientHelloInfo) -> [u8; 32] {
    *blake3::hash(&info.session_id).as_bytes()
}

/// Legacy/helper path used by tests: authenticate and immediately commit the
/// replay entry. Production uses `inspect_first_bytes_for_server` instead.
pub fn inspect_first_bytes(bytes: &[u8], secret: &[u8; 32], cache: &ReplayCache, now: u64) -> Verdict {
    match inspect_inner(bytes, secret, now) {
        Verdict::Authentic(info) => {
            if cache.insert_if_new(session_id_hash(&info)) {
                Verdict::Authentic(info)
            } else {
                Verdict::Fallback
            }
        }
        other => other,
    }
}

pub fn server_confirm(secret: &[u8; 32], session_id: &[u8; 32], server_x_pk: &[u8; 32]) -> [u8; 16] {
    let mut h = Hasher::new_keyed(secret);
    h.update(session_id);
    h.update(server_x_pk);
    let out = h.finalize();
    let mut tag = [0u8; 16];
    if let Some(v) = out.as_bytes().get(..16) {
        tag.copy_from_slice(v);
    }
    tag
}

/// Client-side verification of the server's possession proof. Constant-time.
pub fn verify_confirm(secret: &[u8; 32], session_id: &[u8; 32], server_x_pk: &[u8; 32], confirm: &[u8; 16]) -> bool {
    let expected = server_confirm(secret, session_id, server_x_pk);
    kestrel_crypto::ct_eq(&expected, confirm)
}

/// Wire v3 ServerHello: a structurally valid TLS 1.3 ServerHello with a fresh
/// 32-byte random, the client's session_id echoed, TLS_AES_128_GCM cipher, a
/// full 1120-byte X25519MLKEM768 key share and a v3 confirmation extension.
pub fn build_server_hello(server_x_pk: &[u8; 32], confirm: &[u8; 16], session_id: &[u8; 32], kem_ct: &[u8]) -> Vec<u8> {
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(confirm);
    seed.extend_from_slice(session_id);
    let random = blake3::hash(&seed);
    let random = random.as_bytes();

    let mut kd = Vec::with_capacity(32 + kem_ct.len());
    kd.extend_from_slice(server_x_pk);
    kd.extend_from_slice(kem_ct);
    let mut ks = Vec::with_capacity(4 + kd.len());
    ks.extend_from_slice(&KEY_SHARE_GROUP.to_be_bytes());
    ks.extend_from_slice(&(kd.len() as u16).to_be_bytes());
    ks.extend_from_slice(&kd);

    let mut exts = Vec::new();
    push_ext(&mut exts, 0x002B, &[0x03, 0x04]);
    push_ext(&mut exts, 0x0033, &ks);
    push_ext(&mut exts, CONFIRM_EXT, confirm);

    let mut body = Vec::with_capacity(74 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(random);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&0x1302u16.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    record(0x16, 0x0303, 0x02, &body)
}

/// Wrap a Kestrel control/data frame in a TLS 1.3 application_data record
/// with 900–1380 byte length jitter (vision padding, SPEC §6).
pub fn wrap_app_data(frame: &[u8]) -> Vec<u8> {
    let mut target = 900usize + (frame.len() % 481);
    target = target.max(frame.len() + 2);
    let mut out = Vec::with_capacity(5 + target);
    out.push(APP_DATA_TYPE);
    out.extend_from_slice(&0x0303u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(target).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&u16::try_from(frame.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(frame);
    out.resize(5 + target, 0);
    out
}

/// Reverse `wrap_app_data`. Returns the embedded frame, ignoring padding.
pub fn unwrap_app_data(record: &[u8]) -> Option<Vec<u8>> {
    if record.first().copied() != Some(APP_DATA_TYPE) {
        return None;
    }
    let len = be_u16(record.get(3..5)?)? as usize;
    let body = record.get(5..5 + len)?;
    let inner = be_u16(body.get(..2)?)? as usize;
    body.get(2..2 + inner).map(|v| v.to_vec())
}

pub struct ServerHelloInfo {
    pub x_pk: [u8; 32],
    pub confirm: [u8; 16],
    pub kem_ct: Vec<u8>,
}

pub fn parse_server_hello(bytes: &[u8]) -> Option<ServerHelloInfo> {
    let mut c = Cur::new(bytes);
    if c.u8()? != 0x16 {
        return None;
    }
    let _ = c.u16()?;
    let rec = c.u16()? as usize;
    let mut r = Cur::new(c.take(rec)?);
    if r.u8()? != 0x02 {
        return None;
    }
    let hl = r.u24()?;
    let body = r.take(hl)?;
    let mut b = Cur::new(body);
    if b.u16()? != 0x0303 {
        return None;
    }
    let _ = b.take(32)?;
    let _ = b.take(32)?;
    let _ = b.u16()?;
    let _ = b.u8()?;
    let ext_total = b.u16()? as usize;
    let mut e = Cur::new(b.take(ext_total)?);
    let (mut x_pk, mut kem_ct, mut confirm) = (None, None, None);
    while !e.rest().is_empty() {
        let typ = e.u16()?;
        let len = e.u16()? as usize;
        let d = e.take(len)?;
        if typ == 0x0033 {
            let mut k = Cur::new(d);
            if k.u16()? != KEY_SHARE_GROUP {
                return None;
            }
            let kl = k.u16()? as usize;
            let kd = k.take(kl)?;
            if kd.len() != 1120 {
                return None;
            }
            let mut xp = [0u8; 32];
            xp.copy_from_slice(kd.get(..32)?);
            kem_ct = Some(kd.get(32..)?.to_vec());
            x_pk = Some(xp);
        } else if typ == CONFIRM_EXT {
            if d.len() != 16 {
                return None;
            }
            let mut cf = [0u8; 16];
            cf.copy_from_slice(d);
            confirm = Some(cf);
        }
    }
    Some(ServerHelloInfo { x_pk: x_pk?, confirm: confirm?, kem_ct: kem_ct? })
}

pub struct AcceptedHandshake {
    pub info: ClientHelloInfo,
    pub accepted: Accepted,
}

pub struct StealthServer {
    keys: KemKeySet,
    secret: [u8; 32],
    cache: ReplayCache,
    cfg: StealthConfig,
    relay_permits: Arc<Semaphore>,
    clients: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    handshakes: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    /// Sources seen while the Bloom budget was exhausted: 1 handshake / 60 s.
    penalized: Mutex<HashMap<IpAddr, Instant>>,
}

impl StealthServer {
    pub fn new(keys: KemKeySet, cfg: StealthConfig) -> Self {
        let secret = stealth_key(&cfg.stealth_psk);
        Self {
            keys,
            secret,
            cache: ReplayCache::default(),
            cfg,
            relay_permits: Arc::new(Semaphore::new(64)),
            clients: Mutex::new(HashMap::new()),
            handshakes: Mutex::new(HashMap::new()),
            penalized: Mutex::new(HashMap::new()),
        }
    }

    fn allow_peer(&self, ip: Option<IpAddr>) -> bool {
        let ip = match ip {
            Some(v) => v,
            None => return false,
        };
        let mut g = match self.clients.lock() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let now = Instant::now();
        g.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(60));
        let e = g.entry(ip).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(10) {
            *e = (now, 0);
        }
        if e.1 >= 8 {
            return false;
        }
        e.1 += 1;
        true
    }

    /// Separate budget for the expensive authentic path (16 / 10 s per IP).
    /// Sources that hit an exhausted Bloom budget are reduced to 1 / 60 s.
    fn allow_handshake(&self, ip: Option<IpAddr>) -> bool {
        let ip = match ip {
            Some(v) => v,
            None => return false,
        };
        let now = Instant::now();
        let penalized = match self.penalized.lock() {
            Ok(mut g) => {
                g.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
                g.contains_key(&ip)
            }
            Err(_) => false,
        };
        let (window, limit) = if penalized { (Duration::from_secs(60), 1) } else { (Duration::from_secs(10), 16) };
        let mut g = match self.handshakes.lock() {
            Ok(v) => v,
            Err(_) => return false,
        };
        g.retain(|_, (t, _)| now.duration_since(*t) < window);
        let e = g.entry(ip).or_insert((now, 0));
        if e.1 >= limit {
            return false;
        }
        e.1 += 1;
        true
    }

    /// Equal 40–80 ms phase jitter on both the authentic and decoy paths so
    /// an active prober cannot classify the handshake by RTT alone.
    async fn phase_jitter() {
        let mut b = [0u8; 2];
        if getrandom::fill(&mut b).is_err() {
            return;
        }
        let ms = 40 + (u16::from_be_bytes(b) as u64 % 41);
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    /// One permit and one hard deadline for the entire handshake/relay session.
    pub async fn handle(&self, stream: tokio::net::TcpStream) -> Result<(Option<AcceptedHandshake>, tokio::net::TcpStream), StealthError> {
        tokio::time::timeout(Duration::from_secs(300), self.handle_inner(stream)).await.map_err(|_| StealthError::Timeout)?
    }

    /// Reads the first fragment. Authentic -> ServerHello and session material;
    /// anything else -> transparent TCP relay to cfg.fallback_addr.
    async fn handle_inner(&self, mut stream: tokio::net::TcpStream) -> Result<(Option<AcceptedHandshake>, tokio::net::TcpStream), StealthError> {
        // Read incrementally and decide as soon as the record is complete (or is
        // clearly not TLS). An active prober that keeps the socket open must be
        // relayed immediately, not held until read_timeout.
        let mut first = Vec::with_capacity(8192);
        let mut chunk = [0u8; 2048];
        loop {
            let n = match tokio::time::timeout(self.cfg.read_timeout, stream.read(&mut chunk)).await {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => return Err(StealthError::Io(e)),
                Err(_) => return Err(StealthError::Timeout),
            };
            if n == 0 {
                if first.is_empty() {
                    return Err(StealthError::Length);
                }
                break;
            }
            let part = chunk.get(..n).ok_or(StealthError::Length)?;
            first.extend_from_slice(part);
            if first.len() > 16_384 {
                break;
            }
            match first.first().copied() {
                Some(0x16) => {
                    if let Some(len) = first.get(3..5).and_then(be_u16) {
                        if len as usize > 16_384 {
                            break;
                        } // malformed TLS length: relay at once
                        let need = 5usize.checked_add(len as usize).ok_or(StealthError::Length)?;
                        if first.len() >= need {
                            break;
                        }
                    }
                }
                Some(_) => break, // HTTP probe or junk: relay at once
                None => return Err(StealthError::Length),
            }
        }
        Self::phase_jitter().await;
        let now = now_secs();
        match inspect_first_bytes_for_server(&first, &self.secret, now) {
            Verdict::Authentic(info) => {
                // Cheap checks before the expensive X25519 + ML-KEM decap:
                // per-IP handshake budget and a read-only replay membership test.
                let hash = session_id_hash(&info);
                if !self.allow_handshake(stream.peer_addr().ok().map(|a| a.ip())) || self.cache.seen(hash) {
                    return self.fallback(stream, first).await;
                }
                // The ServerHello must exist before the transcript hash, so the
                // ephemeral share is generated first and reused for accept().
                let srv = server_offer();
                let confirm = server_confirm(&self.secret, &info.session_id, &srv.x_pk);
                let reply = build_server_hello(&srv.x_pk, &confirm, &info.session_id, &info.kem_ct);
                let accepted =
                    match server_accept(srv, &self.keys, HandshakeInput { ek_id: info.ek_id, client_x_pk: &info.x_pk, kem_ct: &info.kem_ct, client_hello: &first, server_hello: &reply, now }) {
                        Ok(v) => v,
                        Err(_) => return self.fallback(stream, first).await,
                    };
                // Only a fully accepted handshake consumes the replay slot:
                // a probe with a captured valid tag cannot burn it by forcing
                // a decapsulation failure.
                if !self.cache.insert_if_new(hash) {
                    if self.cache.budget_exhausted()
                        && let Some(ip) = stream.peer_addr().ok().map(|a| a.ip())
                        && let Ok(mut g) = self.penalized.lock()
                    {
                        g.insert(ip, Instant::now());
                    }
                    return self.fallback(stream, first).await;
                }
                stream.write_all(&reply).await?;
                Ok((Some(AcceptedHandshake { info, accepted }), stream))
            }
            Verdict::Fallback => self.fallback(stream, first).await,
        }
    }

    async fn fallback(&self, mut stream: tokio::net::TcpStream, first: Vec<u8>) -> Result<(Option<AcceptedHandshake>, tokio::net::TcpStream), StealthError> {
        // Only probes count against the per-IP rate limit and relay slot.
        let peer = stream.peer_addr().ok().map(|a| a.ip());
        if !self.allow_peer(peer) {
            return Err(StealthError::Format);
        }
        let _permit = tokio::time::timeout(Duration::from_secs(10), self.relay_permits.acquire()).await.map_err(|_| StealthError::Timeout)?.map_err(|_| StealthError::Timeout)?;
        let sni = parse_client_hello(&first).map(|i| i.sni).unwrap_or_default();
        let decoy = self.cfg.fallback_addr.to_string();
        let target = if self.cfg.fallback_sni {
            let host = if sni.is_empty() { self.cfg.sni.clone() } else { sni };
            safe_fallback_target(&host, &decoy).await
        } else if let Some(h) = self.cfg.fallback_host.as_ref() {
            h.clone()
        } else {
            decoy
        };

        let connect = tokio::time::timeout(self.cfg.connect_timeout, tokio::net::TcpStream::connect(target.as_str())).await;
        let mut up = match connect {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(StealthError::Io(e)),
            Err(_) => return Err(StealthError::Timeout),
        };
        let _ = up.set_nodelay(true);
        // Critical: bytes already read from the client socket must reach
        // the upstream BEFORE copy_bidirectional starts.
        // Otherwise the decoy never sees the probe's HTTP request.
        match tokio::time::timeout(self.cfg.connect_timeout, up.write_all(&first)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(StealthError::Io(e)),
            Err(_) => return Err(StealthError::Timeout),
        }
        let _ = tokio::time::timeout(self.cfg.connect_timeout, up.flush()).await;
        if tokio::time::timeout(self.cfg.relay_timeout, tokio::io::copy_bidirectional(&mut stream, &mut up)).await.is_err() {
            return Err(StealthError::Timeout);
        }
        Ok((None, stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_crypto::{HEADROOM, KemKeypair, alloc, client_finish};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }

    const TEST_PSK: [u8; 32] = [7u8; 32];

    fn cfg(fallback: SocketAddr) -> StealthConfig {
        StealthConfig { fallback_addr: fallback, stealth_psk: TEST_PSK, ..StealthConfig::default() }
    }

    #[test]
    fn replay_filter_has_no_eviction_aliasing() {
        let filter = ReplayFilter::default();
        let h = [0x5Au8; 32];
        assert!(filter.insert_if_new(h));
        assert!(!filter.insert_if_new(h));
        // One generation tick: the tag is still remembered in the previous one.
        *filter.started.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now() - GEN_DURATION - Duration::from_secs(1);
        assert!(!filter.insert_if_new(h));
        // Two ticks: the generation holding the tag was cleared, no stale key
        // can evict a fresh one (the old ring-cache aliasing bug).
        *filter.started.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now() - CACHE_TTL - Duration::from_secs(1);
        assert!(filter.insert_if_new(h));
        assert_eq!(ReplayFilter::ttl(), Duration::from_secs(90));
    }

    #[test]
    fn wire_v3_server_hello_and_app_data() {
        let sid = [7u8; 32];
        let ct = vec![0xAAu8; 1088];
        let sh = build_server_hello(&[1u8; 32], &[2u8; 16], &sid, &ct);
        let info = match parse_server_hello(&sh) {
            Some(v) => v,
            None => panic!("v3 ServerHello parse"),
        };
        assert_eq!(info.x_pk, [1u8; 32]);
        assert_eq!(info.kem_ct, ct);
        assert_eq!(info.confirm, [2u8; 16]);
        assert!(sh.windows(32).any(|w| w == sid));
        let frame = [0x18u8, 1, 2, 3];
        let rec = wrap_app_data(&frame);
        assert_eq!(rec.first().copied(), Some(APP_DATA_TYPE));
        assert_eq!(unwrap_app_data(&rec), Some(frame.to_vec()));
    }

    #[test]
    fn client_hello_has_chrome_grease_and_extensions() {
        let kp = KemKeypair::generate();
        let cfg = StealthConfig { sni: "cloudflare.com".into(), target_ch_len: 1450, ..StealthConfig::default() };
        let now = now_secs();
        let (hello, _) = ok(build_client_hello(&kp.ek, &cfg, now));
        assert!(hello.len() >= 1300 && hello.len() <= 1600, "len={}", hello.len());
        assert_eq!(hello.first().copied(), Some(0x16));
        let body = hello.get(5..).unwrap_or_default();
        assert!(body.windows(2).any(|w| w == [0x11, 0xEC]), "missing X25519MLKEM768");
        assert!(body.windows(2).any(|w| w == [0x00, 0x1b]), "missing compress_certificate");
        assert!(body.windows(2).any(|w| w == [0x44, 0x69]), "missing application_settings");
        let grease = body.as_chunks::<2>().0.iter().any(|w| {
            let v = u16::from_be_bytes([w[0], w[1]]);
            (v & 0x0F) == 0x0A && ((v >> 8) & 0x0F) == 0x0A && v != 0x0A0A
        });
        assert!(grease, "no GREASE value found");
        let info = match parse_client_hello(&hello) {
            Some(v) => v,
            None => panic!("parse failed"),
        };
        assert_eq!(info.sni, "cloudflare.com");
    }

    #[test]
    fn full_handshake_seals_data() {
        let kp = KemKeypair::generate();
        let c = cfg(SocketAddr::from(([127, 0, 0, 1], 1)));
        let now = now_secs();
        let (ch, offer) = ok(build_client_hello(&kp.ek, &c, now));
        assert_eq!(ch.first().copied(), Some(0x16));
        assert_eq!(ch.get(1..3), Some(&[0x03, 0x01][..]));
        assert!(ch.len() >= 1300 && ch.len() <= 1600, "CH len {}", ch.len());

        let info = match parse_client_hello(&ch) {
            Some(v) => v,
            None => panic!("parse_client_hello failed"),
        };
        assert_eq!(info.sni, "cloudflare.com");
        let secret = stealth_key(&TEST_PSK);
        let cache = ReplayCache::default();
        let accepted = match inspect_first_bytes(&ch, &secret, &cache, now) {
            Verdict::Authentic(v) => v,
            Verdict::Fallback => panic!("valid hello rejected"),
        };
        assert!(matches!(inspect_first_bytes(&ch, &secret, &cache, now), Verdict::Fallback));

        let srv_offer = server_offer();
        let conf = server_confirm(&secret, &accepted.session_id, &srv_offer.x_pk);
        let sh = build_server_hello(&srv_offer.x_pk, &conf, &accepted.session_id, &accepted.kem_ct);
        let srv = ok(server_accept(
            srv_offer,
            &KemKeySet::new(kp),
            HandshakeInput { ek_id: accepted.ek_id, client_x_pk: &accepted.x_pk, kem_ct: &accepted.kem_ct, client_hello: &ch, server_hello: &sh, now },
        ));
        let shi = match parse_server_hello(&sh) {
            Some(v) => v,
            None => panic!("SH parse failed"),
        };
        assert_eq!(shi.x_pk, srv.x_pk);
        assert_eq!(shi.confirm, conf);
        assert!(verify_confirm(&secret, &accepted.session_id, &shi.x_pk, &shi.confirm));
        let mut client_session = ok(client_finish(offer, &shi.x_pk, &ch, &sh));
        let mut server_session = srv.session;

        for _ in 0..14u32 {
            let mut b = alloc(24);
            if let Some(p) = b.get_mut(HEADROOM..) {
                p.copy_from_slice(b"0123456789abcdefghijkl12");
            }
            let seq = ok(client_session.seal(b"aad", &mut b));
            ok(server_session.open(seq, b"aad", &mut b));
            assert_eq!(&b.get(HEADROOM..).unwrap_or_default(), b"0123456789abcdefghijkl12");
        }
    }

    #[test]
    fn relay_rate_limit_blocks_burst_from_one_ip() {
        let server = StealthServer::new(KemKeySet::new(KemKeypair::generate()), cfg(SocketAddr::from(([127, 0, 0, 1], 1))));
        let ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        for _ in 0..8 {
            assert!(server.allow_peer(ip));
        }
        assert!(!server.allow_peer(ip));
    }

    #[test]
    fn fallback_allowlist_rejects_ip_literals_and_reserved_ranges() {
        assert!("169.254.169.254".parse::<IpAddr>().is_ok());
        assert!("127.0.0.1".parse::<IpAddr>().is_ok());
        assert!(!valid_dns_name("a_b.example.com"));
        assert!(valid_dns_name("cloudflare.com"));
        for s in ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "2001:db8::1", "2001:2::1", "2002::1"] {
            let ip: IpAddr = s.parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            assert!(!is_public_ip(ip), "{s} must not be a fallback target");
        }
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn server_inspection_defers_replay_commit() {
        let kp = KemKeypair::generate();
        let c = cfg(SocketAddr::from(([127, 0, 0, 1], 1)));
        let now = now_secs();
        let (ch, _) = ok(build_client_hello(&kp.ek, &c, now));
        let secret = stealth_key(&TEST_PSK);
        // Without a cache argument the server path is pure: two calls both pass.
        assert!(matches!(inspect_first_bytes_for_server(&ch, &secret, now), Verdict::Authentic(_)));
        assert!(matches!(inspect_first_bytes_for_server(&ch, &secret, now), Verdict::Authentic(_)));
        let info = match inspect_first_bytes_for_server(&ch, &secret, now) {
            Verdict::Authentic(v) => v,
            Verdict::Fallback => panic!("authentic"),
        };
        let cache = ReplayCache::default();
        assert!(cache.insert_if_new(session_id_hash(&info)));
        assert!(!cache.insert_if_new(session_id_hash(&info)));
    }

    #[test]
    fn stealth_tag_is_bound_to_psk_not_to_public_ek() {
        let kp = KemKeypair::generate();
        let c = cfg(SocketAddr::from(([127, 0, 0, 1], 1)));
        let now = now_secs();
        let (ch, _) = ok(build_client_hello(&kp.ek, &c, now));
        let cache = ReplayCache::default();
        let wrong = stealth_key(&[9u8; 32]);
        assert!(matches!(inspect_first_bytes(&ch, &wrong, &cache, now), Verdict::Fallback));
        let good = stealth_key(&TEST_PSK);
        assert!(matches!(inspect_first_bytes(&ch, &good, &cache, now), Verdict::Authentic(_)));
    }

    #[tokio::test]
    async fn slowloris_connection_times_out() {
        let kp = KemKeypair::generate();
        let cfg = StealthConfig { read_timeout: Duration::from_millis(120), connect_timeout: Duration::from_millis(120), relay_timeout: Duration::from_millis(200), ..StealthConfig::default() };
        let server = Arc::new(StealthServer::new(KemKeySet::new(kp), cfg));
        let listener = ok(TcpListener::bind("127.0.0.1:0").await);
        let addr = ok(listener.local_addr());
        let h = tokio::spawn(async move {
            let (s, _) = ok(listener.accept().await);
            server.handle(s).await.map(|_| ())
        });
        let mut client = ok(TcpStream::connect(addr).await);
        ok(client.write_all(b"\x16\x03\x01x").await);
        let res = tokio::time::timeout(Duration::from_secs(2), h).await;
        match res {
            Ok(Ok(Err(StealthError::Timeout))) => {}
            _ => panic!("slowloris did not time out"),
        }
    }

    #[test]
    fn property_10k_mutated_packets() {
        let secret = stealth_key(&TEST_PSK);
        let cache = ReplayCache::default();
        let mut state = 0x9E3779B97F4A7C15u64;
        for _ in 0..10_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let n = (state as usize) % 2048;
            let mut v = vec![0u8; n];
            for b in v.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = state as u8;
            }
            let _ = parse_client_hello(&v);
            let _ = inspect_first_bytes(&v, &secret, &cache, now_secs());
            let _ = parse_server_hello(&v);
        }
    }

    #[tokio::test]
    async fn fallback_relays_garbage_bad_tag_and_replay() {
        for case in 0..3 {
            let listener = ok(TcpListener::bind("127.0.0.1:0").await);
            let fallback = ok(listener.local_addr());
            let mock = tokio::spawn(async move {
                let (mut s, _) = ok(listener.accept().await);
                let mut b = [0u8; 8192];
                let n = ok(s.read(&mut b).await);
                ok(s.write_all(b"MOCK-TLS-RESPONSE").await);
                n
            });

            let kp = KemKeypair::generate();
            let c = cfg(fallback);
            let now = now_secs();
            let (valid, _) = ok(build_client_hello(&kp.ek, &c, now));
            let first = match case {
                0 => b"\x16\x03\x01garbage".to_vec(),
                1 => {
                    let mut v = valid.clone();
                    let idx = 60usize; // inside the 32-byte session_id tag
                    if let Some(x) = v.get_mut(idx) {
                        *x ^= 0xFF;
                    }
                    v
                }
                _ => valid.clone(),
            };
            let server = StealthServer::new(KemKeySet::new(kp), c);
            if case == 2 {
                let _ = inspect_first_bytes(&valid, &server.secret, &server.cache, now);
            }
            let sid = ok(TcpListener::bind("127.0.0.1:0").await);
            let addr = ok(sid.local_addr());
            let h = tokio::spawn(async move {
                let (s, _) = ok(sid.accept().await);
                server.handle(s).await.map(|(v, _)| v.is_some())
            });
            let mut client = ok(tokio::net::TcpStream::connect(addr).await);
            ok(client.write_all(&first).await);
            let mut rb = [0u8; 64];
            let n = ok(client.read(&mut rb).await);
            assert_eq!(&rb[..n], b"MOCK-TLS-RESPONSE");
            drop(client);
            let got = ok(ok(h.await));
            assert!(!got);
            if case == 2 {
                let _ = mock.await;
            } else {
                assert!(ok(mock.await) > 0);
            }
        }
    }

    #[tokio::test]
    async fn active_probe_http_replies_without_eof() {
        let decoy = ok(TcpListener::bind("127.0.0.1:0").await);
        let decoy_addr = ok(decoy.local_addr());
        let mock = tokio::spawn(async move {
            let accepted = match tokio::time::timeout(Duration::from_secs(2), decoy.accept()).await {
                Ok(Ok(v)) => v,
                _ => return 0usize,
            };
            let (mut s, _) = accepted;
            let mut b = [0u8; 512];
            let mut n = 0usize;
            if let Ok(v) = s.read(&mut b).await {
                n = v;
            }
            let _ = s.write_all(b"DECOY-CA-OK").await;
            // Keep the upstream half open until the prober closes; otherwise
            // copy_bidirectional waits for its EOF.
            let mut sink = [0u8; 16];
            while s.read(&mut sink).await.unwrap_or(0) > 0 {}
            n
        });

        let kp = KemKeypair::generate();
        let cfg = StealthConfig { fallback_addr: decoy_addr, ..StealthConfig::default() };
        let server = Arc::new(StealthServer::new(KemKeySet::new(kp), cfg));
        let listener = ok(TcpListener::bind("127.0.0.1:0").await);
        let addr = ok(listener.local_addr());
        let h = tokio::spawn(async move {
            let (s, _) = ok(listener.accept().await);
            server.handle(s).await.map(|(v, _)| v.is_some())
        });

        let probe = b"GET / HTTP/1.1\r\nHost: cloudflare.com\r\n\r\n";
        let mut client = ok(TcpStream::connect(addr).await);
        let started = Instant::now();
        ok(client.write_all(probe).await);
        // Write half stays open: a slowloris-style prober waiting for a reply.
        let mut rb = [0u8; 64];
        let n = match tokio::time::timeout(Duration::from_millis(200), client.read(&mut rb)).await {
            Ok(Ok(v)) => v,
            _ => panic!("probe response took more than 200ms"),
        };
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(&rb[..n], b"DECOY-CA-OK");
        drop(client);
        let got = ok(ok(h.await));
        assert!(!got);
        assert_eq!(ok(mock.await), probe.len()); // the decoy really received all probe bytes
    }
    #[test]
    fn bloom_uses_full_bit_space() {
        let seen: std::collections::HashSet<usize> = (0..16_384u32).flat_map(|i| ReplayFilter::positions(blake3::hash(&i.to_be_bytes()).as_bytes())).collect();
        assert!(seen.len() > 16_000, "only {} bits reachable", seen.len());
        let f = ReplayFilter::default();
        for i in 0..1_000u32 {
            assert!(f.insert_if_new(*blake3::hash(&i.to_be_bytes()).as_bytes()));
        }
        let fp = (1_000..2_000u32).filter(|i| f.seen(*blake3::hash(&i.to_be_bytes()).as_bytes())).count();
        assert!(fp < 10, "fp={fp}");
    }

    #[test]
    fn bloom_budget_prevents_saturation() {
        let before = bloom_rejected_total();
        let f = ReplayFilter::default();
        let mut accepted = 0u32;
        for i in 0..3_000u32 {
            if f.insert_if_new(*blake3::hash(&i.to_be_bytes()).as_bytes()) {
                accepted += 1;
            }
        }
        assert!(accepted <= 2_048, "budget not enforced: {accepted}");
        assert!(f.budget_exhausted());
        assert!(bloom_rejected_total() - before >= 100);
        // With at most 2048 inserts the filter stays far from saturation.
        let fp = (3_000..4_000u32).filter(|i| f.seen(*blake3::hash(&i.to_be_bytes()).as_bytes())).count();
        assert!(fp < 100, "fp={fp}");
    }
}
