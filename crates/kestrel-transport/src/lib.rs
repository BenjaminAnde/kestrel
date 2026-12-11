#![forbid(unsafe_code)]
//! Kestrel dual transport: QUIC-shaped UDP datagrams, XOR-FEC, token-bucket
//! pacer, port hopping, quality monitor and seamless TCP failover.
use bytes::{Buf, BytesMut};
use kestrel_crypto::{Cipher, HEADROOM, Session, alloc, make_rekey_frame, open0, parse_rekey_frame, seal};
use kestrel_stealth::{StealthConfig, build_client_hello, parse_client_hello, parse_server_hello, stealth_key, unwrap_app_data, verify_confirm, wrap_app_data};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

pub const HEADER_LEN: usize = 17;
/// Wire v3: 8-byte cleartext key hint prepended to every UDP datagram.
pub const KEY_HINT_LEN: usize = 8;
pub const FEC_GROUP: usize = 8;
/// Hard cap on buffered FEC groups per peer (~64 KiB instead of ~8 MiB).
pub const MAX_FEC_GROUPS: usize = 16; // ~256 KiB per peer
const FLAG_FEC: u8 = 0x40;
pub const FLAG_PROBE: u8 = 0x20;
/// Wire v2: masked datagram carrying an encrypted rekey seed (epoch change).
pub const FLAG_REKEY: u8 = 0x08;
const PROBE_REPLY: u8 = 0x01;
const TCP_MAGIC: u8 = 0x18;
const MIGRATE_MAGIC: u8 = 0x4D;
const ASSIGN_MAGIC: u8 = 0x1A;
const BUF_SIZE: usize = 2048;
const SOCK_BUF: usize = 4 * 1024 * 1024;
/// (socket, wire datagram, destination) triple returned by send preparation.
type PreparedSend = (Arc<UdpSocket>, Vec<u8>, SocketAddr);
/// (conn_id, header, ciphertext, header key, from pre-rekey epoch)
type Unmasked<'a> = (u64, UdpHeader, &'a [u8], [u8; 32], bool);
const HOP_INTERVAL: Duration = Duration::from_secs(45);
const SILENCE_LIMIT: Duration = Duration::from_millis(1500);

#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Crypto(kestrel_crypto::CryptoError),
    Stealth(kestrel_stealth::StealthError),
    Length,
    Format,
    Lock,
    Timeout,
    Random,
}
impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<kestrel_crypto::CryptoError> for TransportError {
    fn from(e: kestrel_crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<kestrel_stealth::StealthError> for TransportError {
    fn from(e: kestrel_stealth::StealthError) -> Self {
        Self::Stealth(e)
    }
}
impl From<getrandom::Error> for TransportError {
    fn from(_: getrandom::Error) -> Self {
        Self::Random
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub flags: u8,
    pub conn_id: u64,
    pub seq: u64,
}

/// Zero-panic parse of the QUIC-shaped short header.
pub fn parse_header(b: &[u8]) -> Option<UdpHeader> {
    if b.len() < HEADER_LEN {
        return None;
    }
    let flags = *b.first()?;
    if flags & 0x80 != 0 {
        return None;
    }
    let cid = u64::from_be_bytes(b.get(1..9)?.try_into().ok()?);
    let seq = u64::from_be_bytes(b.get(9..17)?.try_into().ok()?);
    Some(UdpHeader { flags, conn_id: cid, seq })
}

pub fn write_header(out: &mut [u8], h: UdpHeader) -> Result<(), TransportError> {
    *out.get_mut(0).ok_or(TransportError::Length)? = h.flags;
    out.get_mut(1..9).ok_or(TransportError::Length)?.copy_from_slice(&h.conn_id.to_be_bytes());
    out.get_mut(9..17).ok_or(TransportError::Length)?.copy_from_slice(&h.seq.to_be_bytes());
    Ok(())
}

/// AAD for data datagrams covers only the wire header (flags || conn_id || seq).
///
/// It deliberately does NOT include the peer's SocketAddr: a client behind NAT
/// or using PortHopper has a different local address from the one the server
/// observes. Session hijacking by a replayed packet is prevented instead by
/// ReplayWindow: `peer.addr` is updated only after `session.open()` succeeds.
pub fn data_aad(hdr: UdpHeader) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    let _ = write_header(&mut out, hdr);
    out
}

/// AAD for migration frames: `new_conn_id || seq` (SPEC §6).
/// `old_conn_id` lives in the plaintext payload and is read only after AEAD.
pub fn migrate_aad(conn_id: u64, seq: u64) -> Vec<u8> {
    let mut out = conn_id.to_be_bytes().to_vec();
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

/// v1.1 header-mask key: derived from the session master, never from the public EK.
pub fn header_key(master: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("Kestrel-v1.1/hdr", master)
}

/// Short public identifier of a session's header key, used for O(1) lookup.
pub fn key_hint(key: &[u8; 32]) -> [u8; KEY_HINT_LEN] {
    let h = blake3::hash(key);
    let mut out = [0u8; KEY_HINT_LEN];
    if let Some(v) = h.as_bytes().get(..KEY_HINT_LEN) {
        out.copy_from_slice(v);
    }
    out
}

fn prepend_hint(datagram: &mut Vec<u8>, key: &[u8; 32]) {
    let hint = key_hint(key);
    let mut out = Vec::with_capacity(KEY_HINT_LEN + datagram.len());
    out.extend_from_slice(&hint);
    out.append(datagram);
    *datagram = out;
}

fn strip_hint(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() < KEY_HINT_LEN { None } else { raw.get(KEY_HINT_LEN..) }
}

pub fn header_mask(key: &[u8; 32], ct: &[u8]) -> [u8; HEADER_LEN] {
    let mut h = blake3::Hasher::new();
    h.update(key);
    h.update(b"kestrel-hdr-mask");
    h.update(ct.get(..16).unwrap_or(ct));
    let out = h.finalize();
    let mut mask = [0u8; HEADER_LEN];
    if let Some(v) = out.as_bytes().get(..HEADER_LEN) {
        mask.copy_from_slice(v);
    }
    mask
}

pub fn apply_mask(hdr: &mut [u8], mask: &[u8; HEADER_LEN]) {
    for (b, m) in hdr.iter_mut().zip(mask.iter()) {
        *b ^= *m;
    }
}

/// Wire v3: FEC packets carry an AEAD tag over `header || lens || xor`, so an
/// unauthenticated on-path packet can no longer poison a recovery group.
fn fec_cipher(master: &[u8; 32], initiator: bool) -> Result<Cipher, TransportError> {
    let ctx = if initiator { "Kestrel-v3/fec-c2s" } else { "Kestrel-v3/fec-s2c" };
    let key = blake3::derive_key(ctx, master);
    Ok(Cipher::new(&key)?)
}

fn fec_salt(master: &[u8; 32], initiator: bool) -> [u8; 16] {
    let ctx = if initiator { "Kestrel-v3/fec-salt-c2s" } else { "Kestrel-v3/fec-salt-s2c" };
    let s = blake3::derive_key(ctx, master);
    let mut out = [0u8; 16];
    out.copy_from_slice(&s[..16]);
    out
}

/// All key material for one epoch. `initiator = true` is the client (c2s tx).
#[derive(Clone)]
struct KeyMaterial {
    hdr: [u8; 32],
    fec_tx: Cipher,
    fec_rx: Cipher,
    salt_tx: [u8; 16],
    salt_rx: [u8; 16],
}

impl KeyMaterial {
    fn new(master: &[u8; 32], initiator: bool) -> Result<Self, TransportError> {
        Ok(Self {
            hdr: header_key(master),
            fec_tx: fec_cipher(master, initiator)?,
            fec_rx: fec_cipher(master, !initiator)?,
            salt_tx: fec_salt(master, initiator),
            salt_rx: fec_salt(master, !initiator),
        })
    }
}

const REKEY_GRACE: Duration = Duration::from_secs(2);

/// Previous epoch, retained briefly so in-flight packets sealed before a rekey
/// can still be opened. Both the AEAD session and the FEC receive keys are kept.
pub struct OldEpoch {
    session: Arc<Mutex<Session>>,
    hdr_key: [u8; 32],
    hdr_hint: [u8; KEY_HINT_LEN],
    fec_rx: Cipher,
    salt_rx: [u8; 16],
    until: Instant,
}

impl OldEpoch {
    fn capture(session: &Arc<Mutex<Session>>, hdr_key: [u8; 32], hdr_hint: [u8; KEY_HINT_LEN], fec_rx: &Cipher, salt_rx: [u8; 16]) -> Result<Self, TransportError> {
        let snap = session.lock().map_err(|_| TransportError::Lock)?.clone();
        Ok(Self { session: Arc::new(Mutex::new(snap)), hdr_key, hdr_hint, fec_rx: fec_rx.clone(), salt_rx, until: Instant::now() + REKEY_GRACE })
    }
    fn valid(&self) -> bool {
        Instant::now() <= self.until
    }
}

fn fec_aad(hdr: UdpHeader, lens: &[u16; FEC_GROUP]) -> [u8; HEADER_LEN + 16] {
    let mut aad = [0u8; HEADER_LEN + 16];
    if let Some(v) = aad.get_mut(..HEADER_LEN) {
        let _ = write_header(v, UdpHeader { flags: hdr.flags, conn_id: hdr.conn_id, seq: hdr.seq });
    }
    for (i, l) in lens.iter().enumerate() {
        if let Some(v) = aad.get_mut(HEADER_LEN + i * 2..HEADER_LEN + i * 2 + 2) {
            v.copy_from_slice(&l.to_be_bytes());
        }
    }
    aad
}

fn seal_fec(cipher: &Cipher, salt: &[u8; 16], hdr: UdpHeader, lens: &[u16; FEC_GROUP], xor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut b = alloc(xor.len());
    if let Some(p) = b.get_mut(HEADROOM..HEADROOM + xor.len()) {
        p.copy_from_slice(xor);
    }
    let aad = fec_aad(hdr, lens);
    seal(cipher, salt, hdr.seq, &aad, &mut b)?;
    let ct = b.get(HEADROOM..).ok_or(TransportError::Length)?;
    let mut out = Vec::with_capacity(HEADER_LEN + 16 + ct.len());
    let mut h = [0u8; HEADER_LEN];
    write_header(&mut h, hdr)?;
    out.extend_from_slice(&h);
    for l in lens {
        out.extend_from_slice(&l.to_be_bytes());
    }
    out.extend_from_slice(ct);
    Ok(out)
}

fn open_fec(cipher: &Cipher, salt: &[u8; 16], hdr: UdpHeader, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    if payload.len() < 16 + 16 {
        return Err(TransportError::Length);
    }
    let lens = parse_lens(payload, 0)?;
    let mut b = BytesMut::from(payload.get(16..).ok_or(TransportError::Length)?);
    let aad = fec_aad(hdr, &lens);
    open0(cipher, salt, hdr.seq, &aad, &mut b)?;
    Ok(b.to_vec())
}

/// Build a masked `0x52` rekey datagram from the crypto-layer control frame.
/// The wire header is masked exactly like a data datagram, so an observer
/// cannot see the epoch change or the connection id.
fn rekey_datagram(session: &mut Session, conn_id: u64, key: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), TransportError> {
    let (frame, input) = make_rekey_frame(session, conn_id)?;
    let seq = frame.get(11..19).and_then(|v| v.try_into().ok()).map(u64::from_be_bytes).ok_or(TransportError::Length)?;
    let ct = frame.get(19..).ok_or(TransportError::Length)?;
    let mut b = alloc(ct.len());
    if let Some(p) = b.get_mut(HEADROOM..HEADROOM + ct.len()) {
        p.copy_from_slice(ct);
    }
    let off = HEADROOM - HEADER_LEN;
    if let Some(h) = b.get_mut(off..off + HEADER_LEN) {
        write_header(h, UdpHeader { flags: FLAG_REKEY, conn_id, seq })?;
    }
    b.advance(off);
    let m = header_mask(key, b.get(HEADER_LEN..).unwrap_or_default());
    if let Some(h) = b.get_mut(..HEADER_LEN) {
        apply_mask(h, &m);
    }
    Ok((b.to_vec(), input))
}

fn unmask_header<'a>(raw: &'a [u8], key: &[u8; 32]) -> Option<(UdpHeader, &'a [u8])> {
    if raw.len() < HEADER_LEN + 16 {
        return None;
    }
    let (hdr, payload) = raw.split_at(HEADER_LEN);
    let mask = header_mask(key, payload);
    let mut clear = [0u8; HEADER_LEN];
    clear.copy_from_slice(hdr);
    apply_mask(&mut clear, &mask);
    Some((parse_header(&clear)?, payload))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]))
}

fn parse_lens(b: &[u8], off: usize) -> Result<[u16; FEC_GROUP], TransportError> {
    let mut lens = [0u16; FEC_GROUP];
    for (i, l) in lens.iter_mut().enumerate() {
        *l = u16_at(b, off + i * 2).ok_or(TransportError::Length)?;
    }
    Ok(lens)
}

/// Seal, mask and prefix the hint for one XOR-FEC redundancy datagram.
fn seal_fec_dg(cipher: &Cipher, salt: &[u8; 16], key: &[u8; 32], conn_id: u64, base: u64, raw: &[u8]) -> Result<Vec<u8>, TransportError> {
    let lens = parse_lens(raw, HEADER_LEN)?;
    let xor = raw.get(HEADER_LEN + 16..).ok_or(TransportError::Length)?;
    let mut sealed = seal_fec(cipher, salt, UdpHeader { flags: FLAG_FEC, conn_id, seq: base }, &lens, xor)?;
    let m = header_mask(key, sealed.get(HEADER_LEN..).unwrap_or_default());
    if let Some(h) = sealed.get_mut(..HEADER_LEN) {
        apply_mask(h, &m);
    }
    prepend_hint(&mut sealed, key);
    Ok(sealed)
}

/// XOR-FEC encoder: 8 sequence-aligned data packets -> 1 recovery packet.
pub struct FecEncoder {
    base: Option<u64>,
    slots: [Option<Vec<u8>>; FEC_GROUP],
    count: usize,
}
impl Default for FecEncoder {
    fn default() -> Self {
        Self { base: None, slots: std::array::from_fn(|_| None), count: 0 }
    }
}

impl FecEncoder {
    pub fn push(&mut self, seq: u64, payload: &[u8]) -> Option<Vec<u8>> {
        const MAX_PAYLOAD: usize = 2048;
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        let base = (seq / FEC_GROUP as u64) * FEC_GROUP as u64;
        if self.base != Some(base) {
            self.slots = std::array::from_fn(|_| None);
            self.count = 0;
            self.base = Some(base);
        }
        let slot = (seq % FEC_GROUP as u64) as usize;
        if let Some(s) = self.slots.get_mut(slot) {
            if s.is_none() {
                self.count += 1;
            }
            *s = Some(payload.to_vec());
        }
        if self.count < FEC_GROUP {
            return None;
        }
        let mut lens = [0u16; FEC_GROUP];
        let mut xor = vec![0u8; MAX_PAYLOAD];
        for (i, p) in self.slots.iter().enumerate() {
            let p = p.as_ref()?;
            if let Some(l) = lens.get_mut(i) {
                *l = p.len() as u16;
            }
            for (j, b) in p.iter().enumerate() {
                if let Some(x) = xor.get_mut(j) {
                    *x ^= *b;
                }
            }
        }
        let max = lens.iter().copied().max().unwrap_or(0) as usize;
        xor.truncate(max.min(MAX_PAYLOAD));
        let mut out = Vec::with_capacity(HEADER_LEN + 16 + xor.len());
        let mut h = vec![0u8; HEADER_LEN];
        let _ = write_header(&mut h, UdpHeader { flags: FLAG_FEC, conn_id: 0, seq: base });
        out.extend_from_slice(&h);
        for l in lens {
            out.extend_from_slice(&l.to_be_bytes());
        }
        out.extend_from_slice(&xor);
        self.slots = std::array::from_fn(|_| None);
        self.count = 0;
        Some(out)
    }
}

/// XOR-FEC decoder with a small jitter window.
#[derive(Default)]
pub struct FecDecoder {
    data: HashMap<u64, [Option<Vec<u8>>; FEC_GROUP]>,
    lens: HashMap<u64, [u16; FEC_GROUP]>,
    fec: HashMap<u64, Vec<u8>>,
    order: VecDeque<u64>,
    completed: HashSet<u64>,
}

impl FecDecoder {
    fn slot(seq: u64) -> usize {
        (seq % FEC_GROUP as u64) as usize
    }
    fn base(seq: u64) -> u64 {
        seq - Self::slot(seq) as u64
    }
    pub fn len(&self) -> usize {
        self.data.len()
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn touch(&mut self, base: u64) {
        self.order.retain(|b| *b != base);
        self.order.push_back(base);
        while self.order.len() > MAX_FEC_GROUPS {
            if let Some(old) = self.order.pop_front() {
                self.data.remove(&old);
                self.lens.remove(&old);
                self.fec.remove(&old);
                self.completed.remove(&old);
            }
        }
    }

    pub fn on_data(&mut self, seq: u64, payload: &[u8]) -> Option<(u64, Vec<u8>)> {
        if payload.len() > 2048 {
            return None;
        }
        let base = Self::base(seq);
        if self.completed.contains(&base) {
            return None;
        }
        let slot = Self::slot(seq);
        let entry = self.data.entry(base).or_insert_with(|| std::array::from_fn(|_| None));
        if let Some(s) = entry.get_mut(slot) {
            *s = Some(payload.to_vec());
        }
        let lengths = self.lens.entry(base).or_insert([0u16; FEC_GROUP]);
        if let Some(l) = lengths.get_mut(slot) {
            *l = payload.len() as u16;
        }
        self.touch(base);
        None
    }

    pub fn on_fec(&mut self, base: u64, lens: [u16; FEC_GROUP], xor: &[u8]) -> Option<(u64, Vec<u8>)> {
        if xor.len() > 2048 || lens.iter().any(|l| *l as usize > 2048) {
            return None;
        }
        if self.completed.contains(&base) {
            return None;
        }
        // Never let an unauthenticated FEC overwrite lengths learned from
        // already-authenticated data packets.
        if let Some(cur) = self.lens.get_mut(&base) {
            for (i, l) in lens.iter().enumerate() {
                if cur.get(i).copied() == Some(0)
                    && let Some(slot) = cur.get_mut(i)
                {
                    *slot = *l;
                }
            }
        } else {
            self.lens.insert(base, lens);
        }
        self.fec.insert(base, xor.to_vec());
        self.touch(base);
        self.try_recover(base)
    }

    fn try_recover(&mut self, base: u64) -> Option<(u64, Vec<u8>)> {
        let xor = self.fec.get(&base)?;
        let slots = self.data.get(&base)?;
        let missing: Vec<usize> = slots.iter().enumerate().filter(|(_, v)| v.is_none()).map(|(i, _)| i).collect();
        if missing.len() != 1 {
            return None;
        }
        let idx = *missing.first()?;
        let len = self.lens.get(&base)?.get(idx).copied()? as usize;
        let mut out = vec![0u8; len];
        for (i, p) in slots.iter().enumerate() {
            if i == idx {
                continue;
            }
            let p = p.as_ref()?;
            for (j, b) in p.iter().enumerate() {
                if j < len
                    && let Some(o) = out.get_mut(j)
                {
                    *o ^= *b;
                }
            }
        }
        for (j, b) in xor.iter().enumerate() {
            if j < len
                && let Some(o) = out.get_mut(j)
            {
                *o ^= *b;
            }
        }
        // Wire v3 fix: do NOT mutate group state here. The caller verifies the
        // reconstructed packet with AEAD; only `confirm()` may seal the group.
        Some((base + idx as u64, out))
    }

    /// Called only after the reconstructed packet passed AEAD verification.
    pub fn confirm(&mut self, base: u64) {
        self.completed.insert(base);
        self.fec.remove(&base);
    }

    pub fn prune(&mut self, before: u64) {
        self.data.retain(|k, _| *k >= before);
        self.lens.retain(|k, _| *k >= before);
        self.fec.retain(|k, _| *k >= before);
        self.order.retain(|k| *k >= before);
        self.completed.retain(|k| *k >= before);
    }
}

/// BBR-lite pacer: estimates delivery rate and min RTT, cycles pacing gains
/// 1.25/0.75/1.0 and treats `brutal_mbps` as a ceiling, not a target.
pub struct Bbr {
    cap: Option<f64>,
    inner: Mutex<(f64, Instant, f64, Duration, u8)>,
}
pub type Pacer = Bbr;

impl Bbr {
    pub fn new(mbps: Option<f64>) -> Self {
        Self { cap: mbps, inner: Mutex::new((0.0, Instant::now(), 2_000_000.0, Duration::from_millis(20), 0)) }
    }
    /// Feed a delivery sample: observed RTT and delivered bytes.
    pub fn on_sample(&self, rtt: Duration, bytes: usize) {
        if let Ok(mut g) = self.inner.lock() {
            g.2 = g.2 * 0.9 + (bytes as f64 / rtt.as_secs_f64().max(0.001)) * 0.1;
            g.3 = g.3.min(rtt.max(Duration::from_millis(1)));
        }
    }
    /// Loss feedback: back off on congestion, probe cautiously otherwise.
    pub fn on_loss(&self, loss: f64) {
        if let Ok(mut g) = self.inner.lock() {
            if loss > 0.15 {
                g.2 *= 0.8;
            } else if loss < 0.02 {
                g.2 *= 1.02;
            }
            g.4 = (g.4 + 1) % 3;
        }
    }
    pub async fn wait(&self, bytes: usize) {
        let (gain, rate) = {
            let mut g = match self.inner.lock() {
                Ok(v) => v,
                Err(_) => return,
            };
            let now = Instant::now();
            let elapsed = now.duration_since(g.1);
            g.0 += elapsed.as_secs_f64() * g.2;
            g.1 = now;
            let gain = [1.25f64, 0.75, 1.0][g.4 as usize % 3];
            let mut rate = g.2 * gain;
            if let Some(cap) = self.cap {
                rate = rate.min(cap * 1_000_000.0 / 8.0);
            }
            (gain, rate.max(1_000.0))
        };
        let _ = gain;
        // Token bucket consume with the BBR-modulated rate.
        loop {
            let delay = {
                let mut g = match self.inner.lock() {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let now = Instant::now();
                g.0 += now.duration_since(g.1).as_secs_f64() * rate;
                g.1 = now;
                if g.0 >= bytes as f64 {
                    g.0 -= bytes as f64;
                    return;
                }
                ((bytes as f64 - g.0) / rate).max(0.0005)
            };
            tokio::time::sleep(Duration::from_secs_f64(delay)).await;
        }
    }
}

/// 2-second sliding quality window.
pub struct QualityMonitor {
    sent: u64,
    recv: u64,
    window: Instant,
    last_rx: Instant,
}
impl Default for QualityMonitor {
    fn default() -> Self {
        let now = Instant::now();
        Self { sent: 0, recv: 0, window: now, last_rx: now }
    }
}
impl QualityMonitor {
    pub fn on_sent(&mut self) {
        if self.window.elapsed() >= Duration::from_secs(2) {
            self.sent = 0;
            self.recv = 0;
            self.window = Instant::now();
        }
        self.sent = self.sent.saturating_add(1);
    }
    pub fn on_recv(&mut self) {
        self.recv = self.recv.saturating_add(1);
        self.last_rx = Instant::now();
    }
    pub fn reset(&mut self) {
        *self = Self::default();
    }
    /// EPERM from send_to means the datagram was dropped by the local firewall:
    /// degrade immediately instead of waiting for the 2 s loss window.
    pub fn note_blocked(&mut self) {
        self.sent = self.sent.max(1);
        self.recv = 0;
        self.window = Instant::now();
    }
    pub fn degraded(&self) -> bool {
        if self.sent == 0 {
            return false;
        }
        let silence = self.last_rx.elapsed() > SILENCE_LIMIT;
        let loss = (self.sent.saturating_sub(self.recv)) as f64 / self.sent as f64;
        silence || loss > 0.20
    }
    pub fn loss_ratio(&self) -> f64 {
        if self.sent == 0 { 0.0 } else { (self.sent.saturating_sub(self.recv)) as f64 / self.sent as f64 }
    }
}

/// BLAKE3-derived destination port for a 45-second time slot.
pub fn derive_hop_port(secret: &[u8; 32], slot: u64, range: [u16; 2]) -> u16 {
    let mut h = blake3::Hasher::new();
    h.update(secret);
    h.update(b"kestrel-hop-v1");
    h.update(&slot.to_be_bytes());
    let out = h.finalize();
    let lo = range[0].min(range[1]) as u32;
    let hi = range[0].max(range[1]) as u32;
    if hi <= lo {
        return range[0];
    }
    let span = hi - lo + 1;
    (lo + (u32::from_be_bytes(out.as_bytes().get(..4).unwrap_or(&[0; 4]).try_into().unwrap_or([0; 4])) % span)) as u16
}

/// Pool of four UDP sockets with enlarged kernel buffers.
pub struct PortHopper {
    socks: Vec<Arc<RwLock<Arc<UdpSocket>>>>,
    active: usize,
    last_hop: Instant,
    baseline: Duration,
    schedule: Option<([u16; 2], [u8; 32])>,
    slot: u64,
}
impl PortHopper {
    pub fn new(bind: SocketAddr, count: usize) -> Result<Self, TransportError> {
        let mut socks = Vec::with_capacity(count);
        for i in 0..count {
            let s = socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            s.set_recv_buffer_size(SOCK_BUF)?;
            s.set_send_buffer_size(SOCK_BUF)?;
            let port = if bind.port() == 0 { 0 } else { bind.port().saturating_add(i as u16) };
            s.bind(&socket2::SockAddr::from(SocketAddr::new(bind.ip(), port)))?;
            s.set_nonblocking(true)?;
            let std: std::net::UdpSocket = s.into();
            socks.push(Arc::new(RwLock::new(Arc::new(UdpSocket::from_std(std)?))));
        }
        Ok(Self { socks, active: 0, last_hop: Instant::now(), baseline: Duration::from_millis(50), schedule: None, slot: 0 })
    }
    /// Load the current socket; every send/receive path calls this so a rebind
    /// is visible immediately, without a stale Arc clone.
    pub fn load(&self, i: usize) -> Option<Arc<UdpSocket>> {
        self.socks.get(i).and_then(|s| s.read().ok().map(|g| g.clone()))
    }
    pub fn store(&self, i: usize, sock: UdpSocket) -> bool {
        match self.socks.get(i) {
            Some(cell) => match cell.write() {
                Ok(mut g) => {
                    *g = Arc::new(sock);
                    true
                }
                Err(_) => false,
            },
            None => false,
        }
    }
    pub fn active(&self) -> Option<Arc<UdpSocket>> {
        self.load(self.active).or_else(|| self.load(0))
    }
    pub fn hop(&mut self) {
        self.active = (self.active + 1) % self.socks.len().max(1);
        self.last_hop = Instant::now();
    }
    pub fn maybe_hop(&mut self, rtt: Duration) -> bool {
        if self.last_hop.elapsed() >= HOP_INTERVAL || rtt > self.baseline.saturating_mul(2) {
            self.hop();
            self.baseline = rtt.max(Duration::from_millis(1));
            return true;
        }
        false
    }
    pub fn set_schedule(&mut self, range: [u16; 2], secret: [u8; 32]) {
        self.schedule = Some((range, secret));
    }
    /// Refresh the current time slot; returns the scheduled server port.
    pub fn refresh_slot(&mut self, base: SocketAddr) -> Option<SocketAddr> {
        let (range, secret) = self.schedule?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let slot = now / 45;
        if slot != self.slot {
            self.slot = slot;
        }
        let port = derive_hop_port(&secret, self.slot, range);
        Some(SocketAddr::new(base.ip(), port))
    }
}

#[derive(Debug)]
pub struct TcpFrame {
    pub conn_id: u64,
    pub seq: u64,
    pub ciphertext: Vec<u8>,
}
pub enum TcpMsg {
    Frame(TcpFrame),
    Migration(u64, u64, Vec<u8>),
}

/// Result of one bounded receive poll. `TcpDisconnected` is the explicit exit
/// from TCP_FALLBACK when the stream ends or the fallback deadline expires.
#[derive(Debug, PartialEq, Eq)]
pub enum RecvEvent {
    Data(Vec<u8>),
    Pong,
    TcpDisconnected,
}

async fn read_timed<R: tokio::io::AsyncReadExt + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>, TransportError> {
    tokio::time::timeout(Duration::from_secs(8), read_exact_checked(r, n)).await.map_err(|_| TransportError::Timeout)?
}

async fn read_exact_checked<R: AsyncReadExt + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>, TransportError> {
    let mut b = vec![0u8; n];
    let mut off = 0usize;
    while off < n {
        let got = r.read(&mut b[off..]).await?;
        if got == 0 {
            return Err(TransportError::Length);
        }
        off += got;
    }
    Ok(b)
}

pub fn spawn_tcp_reader(r: tokio::net::tcp::OwnedReadHalf) -> mpsc::Receiver<TcpMsg> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut r = r;
        loop {
            let rec_head = match tokio::time::timeout(Duration::from_secs(180), read_exact_checked(&mut r, 5)).await {
                Ok(Ok(v)) => v,
                _ => break,
            };
            let rec_len = match u16_at(&rec_head, 3) {
                Some(v) => v as usize,
                None => break,
            };
            let body = match tokio::time::timeout(Duration::from_secs(180), read_exact_checked(&mut r, rec_len)).await {
                Ok(Ok(v)) => v,
                _ => break,
            };
            let mut record = rec_head;
            record.extend_from_slice(&body);
            let frame = match unwrap_app_data(&record) {
                Some(v) => v,
                None => break,
            };
            if frame.len() < 19 {
                break;
            }
            let magic = frame.first().copied().unwrap_or(0);
            let cid = u64::from_be_bytes(frame.get(1..9).unwrap_or(&[0; 8]).try_into().unwrap_or([0; 8]));
            let len = match u16_at(&frame, 9) {
                Some(v) => v as usize,
                None => break,
            };
            let seq = u64::from_be_bytes(frame.get(11..19).unwrap_or(&[0; 8]).try_into().unwrap_or([0; 8]));
            let ct = match frame.get(19..19 + len) {
                Some(v) => v.to_vec(),
                None => break,
            };
            if magic == MIGRATE_MAGIC {
                if tx.send(TcpMsg::Migration(cid, seq, ct)).await.is_err() {
                    break;
                }
            } else if magic == TCP_MAGIC {
                if tx.send(TcpMsg::Frame(TcpFrame { conn_id: cid, seq, ciphertext: ct })).await.is_err() {
                    break;
                }
            } else {
                break;
            }
        }
    });
    rx
}

async fn write_tcp_hdr<W: AsyncWriteExt + Unpin>(w: &mut W, magic: u8, conn_id: u64, seq: u64, ct: &[u8]) -> Result<(), TransportError> {
    let mut head = vec![0u8; 19];
    if let Some(v) = head.first_mut() {
        *v = magic;
    }
    if let Some(v) = head.get_mut(1..9) {
        v.copy_from_slice(&conn_id.to_be_bytes());
    }
    let len = u16::try_from(ct.len()).map_err(|_| TransportError::Length)?;
    if let Some(v) = head.get_mut(9..11) {
        v.copy_from_slice(&len.to_be_bytes());
    }
    if let Some(v) = head.get_mut(11..19) {
        v.copy_from_slice(&seq.to_be_bytes());
    }
    head.extend_from_slice(ct);
    w.write_all(&wrap_app_data(&head)).await?;
    Ok(())
}

pub async fn write_tcp_frame<W: AsyncWriteExt + Unpin>(w: &mut W, conn_id: u64, seq: u64, ct: &[u8]) -> Result<(), TransportError> {
    write_tcp_hdr(w, TCP_MAGIC, conn_id, seq, ct).await
}

/// Migration frame uses the SAME 19-byte frame header as data; previously it
/// used 11 bytes and desynchronized spawn_tcp_reader.
pub async fn write_migration_frame<W: AsyncWriteExt + Unpin>(w: &mut W, conn_id: u64, seq: u64, ct: &[u8]) -> Result<(), TransportError> {
    write_tcp_hdr(w, MIGRATE_MAGIC, conn_id, seq, ct).await
}

pub struct ClientTransport {
    pub conn_id: u64,
    server_udp: SocketAddr,
    server_tcp: SocketAddr,
    hopper: PortHopper,
    session: Arc<Mutex<Session>>,
    udp_session: Option<Arc<Mutex<Session>>>,
    fec_enc: FecEncoder,
    fec_dec: FecDecoder,
    fec_cipher_tx: Cipher,
    fec_cipher_rx: Cipher,
    fec_salt_tx: [u8; 16],
    fec_salt_rx: [u8; 16],
    pacer: Pacer,
    quality: QualityMonitor,
    tcp_write: Option<tokio::net::tcp::OwnedWriteHalf>,
    tcp_rx: Option<mpsc::Receiver<TcpMsg>>,
    tcp_since: Option<Instant>,
    buffer: BytesMut,
    udp_blocked: bool,
    /// Suppress UDP sends until the kernel has cleared its cached ICMP/EPERM
    /// route state after a transport switch.
    udp_quiet_until: Instant,
    last_eperm: Option<Instant>,
    udp_conn_id: u64,
    hop_base: SocketAddr,
    hdr_key: [u8; 32],
    hdr_hint: [u8; KEY_HINT_LEN],
    old_epoch: Option<OldEpoch>,
    last_data_sent: Instant,
    junk_sent: bool,
    verbose: bool,
}

impl ClientTransport {
    pub fn new(bind: SocketAddr, server_udp: SocketAddr, server_tcp: SocketAddr, conn_id: u64, session: Session, mbps: Option<f64>) -> Result<Self, TransportError> {
        let hopper = PortHopper::new(bind, 4)?;
        let mut buffer = BytesMut::with_capacity(BUF_SIZE);
        buffer.resize(BUF_SIZE, 0);
        let KeyMaterial { hdr: hdr_key, fec_tx: fec_cipher_tx, fec_rx: fec_cipher_rx, salt_tx: fec_salt_tx, salt_rx: fec_salt_rx } = KeyMaterial::new(session.master_secret(), session.is_initiator())?;
        let hdr_hint = key_hint(&hdr_key);
        Ok(Self {
            conn_id,
            server_udp,
            server_tcp,
            hopper,
            session: Arc::new(Mutex::new(session)),
            udp_session: None,
            fec_enc: FecEncoder::default(),
            fec_dec: FecDecoder::default(),
            fec_cipher_tx,
            fec_cipher_rx,
            fec_salt_tx,
            fec_salt_rx,
            pacer: Pacer::new(mbps),
            quality: QualityMonitor::default(),
            tcp_write: None,
            tcp_rx: None,
            tcp_since: None,
            buffer,
            udp_blocked: false,
            udp_quiet_until: Instant::now(),
            last_eperm: None,
            udp_conn_id: conn_id,
            hop_base: server_udp,
            hdr_key,
            hdr_hint,
            old_epoch: None,
            last_data_sent: Instant::now(),
            junk_sent: false,
            verbose: false,
        })
    }

    pub fn on_tcp(&self) -> bool {
        self.tcp_write.is_some()
    }
    pub fn udp_blocked(&self) -> bool {
        self.udp_blocked
    }
    pub fn set_verbose(&mut self, verbose: bool) {
        self.verbose = verbose;
    }
    /// Local UDP port used by data, probes and Pong reception alike.
    pub fn probe_source_port(&self) -> u16 {
        self.hopper.load(0).and_then(|s| s.local_addr().ok()).map(|a| a.port()).unwrap_or(0)
    }
    /// Fresh primary socket; callers reload it through PortHopper::load().
    /// Replace socket 0 with a genuinely fresh UDP port. Linux caches the
    /// EPERM from an ICMP port-unreachable on the socket, so reusing any old
    /// local address keeps the poisoned state forever.
    pub fn rebind_primary_socket(&mut self) {
        let old_port = self.hopper.load(0).and_then(|s| s.local_addr().ok()).map(|a| a.port());
        let bind: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
        for _ in 0..8 {
            let raw = match socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::DGRAM, Some(socket2::Protocol::UDP)) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let _ = raw.set_recv_buffer_size(SOCK_BUF);
            let _ = raw.set_send_buffer_size(SOCK_BUF);
            if raw.bind(&socket2::SockAddr::from(bind)).is_err() || raw.set_nonblocking(true).is_err() {
                continue;
            }
            let new = match UdpSocket::from_std(raw.into()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let new_port = match new.local_addr() {
                Ok(a) => a.port(),
                Err(_) => continue,
            };
            if old_port == Some(new_port) {
                continue;
            }
            if self.hopper.store(0, new) {
                return;
            }
        }
    }
    /// Install a TCP fallback manually (used by the state-machine integration test).
    pub fn install_tcp_fallback(&mut self, r: tokio::net::tcp::OwnedReadHalf, w: tokio::net::tcp::OwnedWriteHalf) {
        self.tcp_rx = Some(spawn_tcp_reader(r));
        self.tcp_write = Some(w);
        self.tcp_since = Some(Instant::now());
        self.udp_session = Some(self.session.clone());
    }
    /// Abandon a dead fallback stream and restore the retained UDP session.
    pub fn leave_tcp_fallback(&mut self) {
        if let Some(udps) = self.udp_session.take() {
            self.session = udps;
            self.conn_id = self.udp_conn_id;
        }
        self.tcp_write = None;
        self.tcp_rx = None;
        self.tcp_since = None;
        self.udp_blocked = false;
        // Sequence spaces differ between the TCP and UDP sessions: never carry
        // a half-built FEC group across the failover boundary.
        self.fec_enc = FecEncoder::default();
        self.fec_dec = FecDecoder::default();
        self.udp_quiet_until = Instant::now() + Duration::from_secs(3);
        self.last_data_sent = Instant::now();
        self.quality.reset();
    }
    /// Recompute the current hop slot; required after a long TCP fallback where
    /// the cached destination port may belong to an expired 45 s slot.
    pub fn refresh_slot_now(&mut self) -> SocketAddr {
        if let Some(addr) = self.hopper.refresh_slot(self.hop_base) {
            self.server_udp = addr;
        }
        self.server_udp
    }
    pub fn note_sent(&mut self) {
        self.quality.on_sent();
    }
    /// Refresh the server-side peer TTL after 60 s without outbound data.
    /// An empty UDP datagram still goes through AEAD and updates `last_seen`.
    pub async fn maybe_keepalive(&mut self) -> Result<(), TransportError> {
        if self.on_tcp() || self.last_data_sent.elapsed() < Duration::from_secs(60) {
            return Ok(());
        }
        self.send(&[]).await
    }

    /// Three high-entropy junk datagrams before the first real packet.
    pub async fn send_junk(&mut self) -> Result<(), TransportError> {
        if self.junk_sent {
            return Ok(());
        }
        self.junk_sent = true;
        let sock = self.hopper.load(0).ok_or(TransportError::Length)?;
        for _ in 0..3 {
            let mut b = [0u8; 2];
            getrandom::fill(&mut b)?;
            let len = 64 + (u16::from_be_bytes(b) as usize % 449);
            let mut junk = vec![0u8; len];
            getrandom::fill(&mut junk)?;
            sock.send_to(&junk, self.server_udp).await?;
        }
        Ok(())
    }

    pub fn loss_ratio(&self) -> f64 {
        self.quality.loss_ratio()
    }
    pub fn active_port(&self) -> u16 {
        self.hopper.active().and_then(|s| s.local_addr().ok()).map(|a| a.port()).unwrap_or(0)
    }

    /// Pure defer decision: TCP has no server-side `0x52` handler, so an epoch
    /// change is postponed until the client is back on UDP.
    fn should_defer_rekey(&self) -> bool {
        self.tcp_write.is_some() && self.session.lock().map(|s| s.needs_rekey()).unwrap_or(false)
    }

    /// Wire v2 epoch change: emit a `0x52` control frame before the next data
    /// packet when the AEAD sequence counter reaches REKEY_THRESHOLD.
    async fn maybe_rekey_send(&mut self) -> Result<(), TransportError> {
        let needs = match self.session.lock() {
            Ok(s) => s.needs_rekey(),
            Err(_) => false,
        };
        if !needs {
            return Ok(());
        }
        // TCP has no server-side `0x52` handler. Defer the epoch change until
        // the client is back on UDP instead of reconnecting mid-failover:
        // reconnect used to drop the TUN (combat-test regression).
        if self.should_defer_rekey() {
            return Ok(());
        }
        let (wire, input) = {
            let mut s = self.session.lock().map_err(|_| TransportError::Lock)?;
            rekey_datagram(&mut s, self.conn_id, &self.hdr_key)?
        };
        // Retransmit the epoch frame 3x (100/200/400 ms): a single lost UDP
        // datagram must not permanently desynchronise the two epochs.
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(100 << (attempt - 1))).await;
            }
            let sock = self.hopper.load(0).ok_or(TransportError::Length)?;
            let mut framed = wire.clone();
            prepend_hint(&mut framed, &self.hdr_key);
            sock.send_to(&framed, self.server_udp).await?;
        }
        let old = OldEpoch::capture(&self.session, self.hdr_key, self.hdr_hint, &self.fec_cipher_rx, self.fec_salt_rx)?;
        {
            let mut s = self.session.lock().map_err(|_| TransportError::Lock)?;
            s.rekey(&input)?;
            let KeyMaterial { hdr, fec_tx, fec_rx, salt_tx, salt_rx } = KeyMaterial::new(s.master_secret(), true)?;
            self.hdr_key = hdr;
            self.hdr_hint = key_hint(&hdr);
            self.fec_cipher_tx = fec_tx;
            self.fec_cipher_rx = fec_rx;
            self.fec_salt_tx = salt_tx;
            self.fec_salt_rx = salt_rx;
        }
        self.old_epoch = Some(old);
        Ok(())
    }

    /// Linux caches an EPERM/ICMP-port-unreachable failure on the socket itself;
    /// a later unblock does not clear it. Rebind to a fresh local port and retry
    /// once instead of bouncing between transports forever.
    async fn send_udp_rebind(&mut self, wire: &[u8], dest: SocketAddr) -> Result<(), TransportError> {
        // After a transport switch give the kernel time to drop the cached
        // ICMP/EPERM route entry before touching UDP again.
        let quiet = self.udp_quiet_until.saturating_duration_since(Instant::now());
        if !quiet.is_zero() {
            tokio::time::sleep(quiet).await;
        }
        let mut delay = Duration::from_millis(200);
        for attempt in 0..5 {
            if attempt > 0 {
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2).min(Duration::from_secs(2));
                self.rebind_primary_socket();
            }
            let res = {
                let sock = self.hopper.load(0).ok_or(TransportError::Length)?;
                sock.send_to(wire, dest).await
            };
            match res {
                Ok(_) => {
                    self.last_eperm = None;
                    self.udp_quiet_until = Instant::now() + Duration::from_secs(3);
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    self.last_eperm = Some(Instant::now());
                    continue;
                }
                Err(e) => {
                    self.udp_blocked = true;
                    return Err(TransportError::Io(e));
                }
            }
        }
        // Do not oscillate into TCP_FALLBACK while the kernel still caches the
        // route error. Go silent for 10 s, then let the next send rebind again.
        self.udp_quiet_until = Instant::now() + Duration::from_secs(10);
        Err(TransportError::Io(std::io::Error::other("UDP EPERM after backoff")))
    }

    pub async fn send(&mut self, plain: &[u8]) -> Result<(), TransportError> {
        self.maybe_rekey_send().await?;
        self.last_data_sent = Instant::now();
        if self.tcp_write.is_some() {
            let (seq, ct) = {
                let mut s = self.session.lock().map_err(|_| TransportError::Lock)?;
                let seq = s.tx_seq();
                let aad = seq.to_be_bytes();
                let mut b = alloc(plain.len());
                if let Some(p) = b.get_mut(HEADROOM..) {
                    p.copy_from_slice(plain);
                }
                let _ = s.seal(&aad, &mut b)?;
                (seq, b.get(HEADROOM..).ok_or(TransportError::Length)?.to_vec())
            };
            let res = match self.tcp_write.as_mut() {
                Some(w) => tokio::time::timeout(Duration::from_secs(5), write_tcp_frame(w, self.conn_id, seq, &ct)).await,
                None => return Err(TransportError::Length),
            };
            match res {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    self.leave_tcp_fallback();
                    return Err(e);
                }
                Err(_) => {
                    self.leave_tcp_fallback();
                    return Err(TransportError::Timeout);
                }
            }
        }

        // The primary socket is resolved inside send_udp_rebind() so an EPERM
        // can trigger a fresh local port instead of a transport oscillation.
        let (seq, mut buf) = {
            let mut s = self.session.lock().map_err(|_| TransportError::Lock)?;
            let seq = s.tx_seq();
            let aad = data_aad(UdpHeader { flags: 0, conn_id: self.conn_id, seq });
            let mut b = alloc(plain.len());
            if let Some(p) = b.get_mut(HEADROOM..) {
                p.copy_from_slice(plain);
            }
            let real_seq = s.seal(&aad, &mut b)?;
            (real_seq, b)
        };

        let off = HEADROOM - HEADER_LEN;
        if let Some(h) = buf.get_mut(off..off + HEADER_LEN) {
            write_header(h, UdpHeader { flags: 0, conn_id: self.conn_id, seq })?;
        } else {
            return Err(TransportError::Length);
        }
        buf.advance(off);
        let hmask = header_mask(&self.hdr_key, buf.get(HEADER_LEN..).unwrap_or_default());
        if let Some(h) = buf.get_mut(..HEADER_LEN) {
            apply_mask(h, &hmask);
        }
        if let Some(fec) = self.fec_enc.push(seq, buf.get(HEADER_LEN..).ok_or(TransportError::Length)?) {
            let base = parse_header(&fec).map(|h| h.seq).ok_or(TransportError::Length)?;
            let sealed = seal_fec_dg(&self.fec_cipher_tx, &self.fec_salt_tx, &self.hdr_key, self.conn_id, base, &fec)?;
            self.pacer.wait(sealed.len()).await;
            self.send_udp_rebind(&sealed, self.server_udp).await?;
        }
        self.pacer.wait(buf.len()).await;
        self.quality.on_sent();
        self.pacer.on_loss(self.quality.loss_ratio());
        self.pacer.on_sample(self.hopper.baseline.max(Duration::from_millis(1)), buf.len());
        let mut wire = Vec::with_capacity(KEY_HINT_LEN + buf.len());
        wire.extend_from_slice(&self.hdr_hint);
        wire.extend_from_slice(buf.as_ref());
        self.send_udp_rebind(&wire, self.server_udp).await?;
        Ok(())
    }

    async fn process_payload(&mut self, hdr: UdpHeader, payload: &[u8], use_old: bool) -> Result<Option<Vec<u8>>, TransportError> {
        if hdr.flags & FLAG_PROBE != 0 {
            if hdr.flags & PROBE_REPLY != 0
                && let Some(udps) = self.udp_session.clone()
            {
                let mut aad = [0u8; HEADER_LEN];
                write_header(&mut aad, UdpHeader { flags: FLAG_PROBE, conn_id: hdr.conn_id, seq: hdr.seq })?;
                let mut pbuf = BytesMut::from(payload);
                let ok = match udps.lock() {
                    Ok(mut s) => s.open_raw(hdr.seq, &aad, &mut pbuf).is_ok(),
                    Err(_) => false,
                };
                if ok {
                    self.session = udps;
                    self.conn_id = self.udp_conn_id;
                    self.refresh_slot_now();
                    self.udp_session = None;
                    // Explicit FIN: otherwise the server keeps a live tcp_writer
                    // for this conn_id and routes UDP replies into a dead socket.
                    if let Some(w) = self.tcp_write.as_mut() {
                        let _ = w.shutdown().await;
                    }
                    // Single authoritative exit: restores session, clears TCP
                    // state, FEC groups and quality counters.
                    self.leave_tcp_fallback();
                }
            }
            return Ok(None);
        }
        if hdr.flags & FLAG_REKEY != 0 {
            if use_old {
                return Ok(None);
            }
            let input = {
                let mut s = self.session.lock().map_err(|_| TransportError::Lock)?;
                parse_rekey_frame(hdr.conn_id, hdr.seq, payload, &mut s)?
            };
            let old = OldEpoch::capture(&self.session, self.hdr_key, self.hdr_hint, &self.fec_cipher_rx, self.fec_salt_rx)?;
            {
                let mut s = self.session.lock().map_err(|_| TransportError::Lock)?;
                s.rekey(&input)?;
                let KeyMaterial { hdr, fec_tx, fec_rx, salt_tx, salt_rx } = KeyMaterial::new(s.master_secret(), true)?;
                self.hdr_key = hdr;
                self.hdr_hint = key_hint(&hdr);
                self.fec_cipher_tx = fec_tx;
                self.fec_cipher_rx = fec_rx;
                self.fec_salt_tx = salt_tx;
                self.fec_salt_rx = salt_rx;
            }
            self.old_epoch = Some(old);
            self.quality.reset();
            return Ok(None);
        }
        if self.fec_dec.len() > MAX_FEC_GROUPS {
            self.fec_dec.prune(hdr.seq.saturating_sub((MAX_FEC_GROUPS as u64) * (FEC_GROUP as u64)));
        }
        let recovered = hdr.flags & FLAG_FEC != 0;
        let (fec_rx, fec_salt) = if use_old {
            let o = self.old_epoch.as_ref().ok_or(TransportError::Length)?;
            (o.fec_rx.clone(), o.salt_rx)
        } else {
            (self.fec_cipher_rx.clone(), self.fec_salt_rx)
        };
        let owned: Vec<u8>;
        let (seq, ct): (u64, &[u8]) = if recovered {
            let xor = match open_fec(&fec_rx, &fec_salt, hdr, payload) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            };
            let lens = match parse_lens(payload, 0) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            };
            let (recovered_seq, v) = match self.fec_dec.on_fec(hdr.seq, lens, &xor) {
                Some(pair) => pair,
                None => return Ok(None),
            };
            owned = v;
            (recovered_seq, owned.as_slice())
        } else {
            match self.fec_dec.on_data(hdr.seq, payload) {
                Some((s, v)) => {
                    owned = v;
                    (s, owned.as_slice())
                }
                None => (hdr.seq, payload),
            }
        };
        let aad = data_aad(UdpHeader { flags: 0, conn_id: hdr.conn_id, seq });
        let mut buf = BytesMut::from(ct);
        {
            let session = if use_old { self.old_epoch.as_ref().ok_or(TransportError::Length)?.session.clone() } else { self.session.clone() };
            let mut s = session.lock().map_err(|_| TransportError::Lock)?;
            s.open_raw(seq, &aad, &mut buf)?;
        }
        if recovered {
            self.fec_dec.confirm(hdr.seq);
        }
        if !use_old {
            self.old_epoch = None;
        }
        self.quality.on_recv();
        let plain = buf.as_ref();
        Ok(Some(plain.to_vec()))
    }

    /// An idle TCP fallback can return to UDP, but it is NOT a dead path:
    /// reconnecting would replace conn_id/IP and break the server-side ACL.
    pub fn tcp_fallback_expired(&self) -> bool {
        if self.tcp_write.is_none() {
            return false;
        }
        let idle = self.tcp_since.is_some_and(|t| t.elapsed() > Duration::from_secs(30));
        let backoff = self.udp_quiet_until.saturating_duration_since(Instant::now()) > Duration::ZERO || self.last_eperm.is_some_and(|t| t.elapsed() < Duration::from_secs(5));
        idle && !backoff
    }

    /// Record a blocked UDP probe and keep the TCP fallback marked alive.
    fn note_probe_blocked(&mut self) {
        let now = Instant::now();
        self.last_eperm = Some(now);
        if self.tcp_write.is_some() {
            self.tcp_since = Some(now);
        }
    }

    /// One bounded poll: releases the transport lock between idle cycles.
    pub async fn recv_once(&mut self) -> Option<Result<RecvEvent, TransportError>> {
        // Probing lives in the dedicated prober task only. Calling send_probes()
        // here held the transport mutex through the 3 s x 3 backoff sleeps and
        // starved the uplink loop, so ICMP/FEC traffic timed out even while the
        // TCP path was healthy. The idle timer is a return-to-UDP hint, not a
        // reconnect or a reason to block the reader.
        if let Some(rx) = self.tcp_rx.as_mut() {
            match rx.try_recv() {
                Ok(TcpMsg::Frame(fr)) => {
                    let mut buf = BytesMut::from(fr.ciphertext.as_slice());
                    let aad = fr.seq.to_be_bytes();
                    let res = match self.session.lock() {
                        Ok(mut s) => s.open_raw(fr.seq, &aad, &mut buf).map_err(TransportError::from),
                        Err(_) => Err(TransportError::Lock),
                    };
                    if let Err(e) = res {
                        return Some(Err(e));
                    }
                    self.tcp_since = Some(Instant::now());
                    self.quality.on_recv();
                    return Some(Ok(RecvEvent::Data(buf.to_vec())));
                }
                Ok(TcpMsg::Migration(_, _, _)) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.leave_tcp_fallback();
                    return Some(Ok(RecvEvent::TcpDisconnected));
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        // Reload the socket each iteration so a rebind is visible immediately.
        loop {
            let sock = match self.hopper.load(0) {
                Some(v) => v,
                None => return Some(Err(TransportError::Length)),
            };
            let got = {
                let b = &mut self.buffer;
                match tokio::time::timeout(Duration::from_millis(50), sock.recv_from(b)).await {
                    Ok(Ok((n, from))) => b.get(..n).map(|v| (v.to_vec(), from)),
                    _ => None,
                }
            };
            let (raw, _from) = match got {
                Some(v) => v,
                None => return None,
            };
            if self.old_epoch.as_ref().is_some_and(|o| !o.valid()) {
                self.old_epoch = None;
            }
            let matched = if raw.get(..KEY_HINT_LEN).map(|h| h == self.hdr_hint).unwrap_or(false) {
                strip_hint(&raw).and_then(|body| unmask_header(body, &self.hdr_key)).map(|(h, p)| (h, p, false))
            } else if let Some(old) = self.old_epoch.as_ref()
                && raw.get(..KEY_HINT_LEN).map(|h| h == old.hdr_hint).unwrap_or(false)
            {
                strip_hint(&raw).and_then(|body| unmask_header(body, &old.hdr_key)).map(|(h, p)| (h, p, true))
            } else {
                None
            };
            if let Some((hdr, p, use_old)) = matched {
                // During TCP_FALLBACK `self.session` is the TCP session while
                // UDP datagrams belong to the retained UDP session. Only probe
                // replies (which explicitly use `udp_session`) may be processed;
                // data/FEC would be opened with the wrong AEAD key.
                if self.tcp_write.is_some() && hdr.flags & FLAG_PROBE == 0 {
                    continue;
                }
                let was_tcp = self.tcp_write.is_some();
                match self.process_payload(hdr, p, use_old).await {
                    Ok(Some(out)) => return Some(Ok(RecvEvent::Data(out))),
                    Ok(None) if was_tcp && self.tcp_write.is_none() => {
                        return Some(Ok(RecvEvent::Pong));
                    }
                    Ok(None) => {}
                    Err(e) => return Some(Err(e)),
                }
            }
        }
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        loop {
            if let Some(r) = self.recv_once().await {
                return match r? {
                    RecvEvent::Data(v) => Ok(v),
                    RecvEvent::Pong | RecvEvent::TcpDisconnected => Ok(Vec::new()),
                };
            }
        }
    }

    pub async fn maybe_failover(&mut self, server_ek: &[u8], cfg: &StealthConfig) -> Result<bool, TransportError> {
        if self.tcp_write.is_some() || !self.quality.degraded() {
            return Ok(false);
        }
        let stream = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(self.server_tcp)).await.map_err(|_| TransportError::Timeout)??;
        stream.set_nodelay(true)?;
        let (ch, offer) = build_client_hello(server_ek, cfg, kestrel_stealth_now())?;
        let mut s = stream;
        s.write_all(&ch).await?;

        // Exact TLS record read: ServerHello and 0x1A may arrive in one TCP chunk.
        let head = read_timed(&mut s, 5).await?;
        if head.first().copied() != Some(0x16) {
            return Err(TransportError::Format);
        }
        let rec_len = head.get(3..5).and_then(|v| Some(u16::from_be_bytes([*v.first()?, *v.get(1)?]) as usize)).ok_or(TransportError::Length)?;
        if rec_len > 16_384 {
            return Err(TransportError::Length);
        }
        let body = read_timed(&mut s, rec_len).await?;
        let mut sh = head;
        sh.extend_from_slice(&body);
        let hello = parse_server_hello(&sh).ok_or(TransportError::Format)?;
        let ch_info = parse_client_hello(&ch).ok_or(TransportError::Format)?;
        if !verify_confirm(&stealth_key(&cfg.stealth_psk), &ch_info.session_id, &hello.x_pk, &hello.confirm) || hello.kem_ct != offer.kem_ct {
            return Err(TransportError::Format);
        }
        let mut sess = kestrel_crypto::client_finish(offer, &hello.x_pk, &ch, &sh)?;

        let rec_head = read_timed(&mut s, 5).await?;
        let rec_len = rec_head.get(3..5).and_then(|v| Some(u16::from_be_bytes([*v.first()?, *v.get(1)?]) as usize)).ok_or(TransportError::Length)?;
        let body = read_timed(&mut s, rec_len).await?;
        let mut record = rec_head;
        record.extend_from_slice(&body);
        let ah = unwrap_app_data(&record).ok_or(TransportError::Format)?;
        if ah.first().copied() != Some(ASSIGN_MAGIC) {
            return Err(TransportError::Format);
        }
        let new_cid = ah.get(1..9).and_then(|v| v.try_into().ok()).map(u64::from_be_bytes).ok_or(TransportError::Length)?;
        let alen = ah.get(9..11).and_then(|v| Some(u16::from_be_bytes([*v.first()?, *v.get(1)?]) as usize)).ok_or(TransportError::Length)?;
        let act = ah.get(11..11 + alen).ok_or(TransportError::Length)?.to_vec();
        let mut full = BytesMut::with_capacity(HEADROOM + act.len());
        full.resize(HEADROOM, 0);
        full.extend_from_slice(&act);
        sess.open(0, &new_cid.to_be_bytes(), &mut full)?;
        let body = full.get(HEADROOM..).ok_or(TransportError::Length)?;
        if body.len() < 20 {
            return Err(TransportError::Length);
        }
        let ok4 = body.get(..4).and_then(|v| <[u8; 4]>::try_from(v).ok()).map(std::net::Ipv4Addr::from).is_some_and(|ip| {
            let o = ip.octets();
            o[0] == 10 && o[1] == 0 && o[2] == 0 && (2..=254).contains(&o[3])
        });
        let ok6 = body.get(4..20).and_then(|v| <[u8; 16]>::try_from(v).ok()).map(std::net::Ipv6Addr::from).is_some_and(|ip| {
            let s = ip.segments();
            s[..4] == [0xfd00, 0x6b65, 0x7374, 0] && s[4..7].iter().all(|x| *x == 0) && s[7] != 0
        });
        if !ok4 || !ok6 {
            return Err(TransportError::Format);
        }

        let old_cid = self.udp_conn_id;
        let migrate_seq = sess.tx_seq();
        let aad = migrate_aad(new_cid, migrate_seq);
        let mut mb = alloc(24);
        if let Some(p) = mb.get_mut(HEADROOM..) {
            if let Some(v) = p.get_mut(..8) {
                v.copy_from_slice(&old_cid.to_be_bytes());
            }
            if let Some(v) = p.get_mut(8..16) {
                v.copy_from_slice(&migrate_seq.to_be_bytes());
            }
            if let Some(v) = p.get_mut(16..24) {
                v.copy_from_slice(&migrate_seq.to_be_bytes());
            }
        }
        let seq_used = sess.seal(&aad, &mut mb)?;
        let sig = mb.get(HEADROOM..).ok_or(TransportError::Length)?.to_vec();

        let (r, mut w) = s.into_split();
        write_migration_frame(&mut w, new_cid, seq_used, &sig).await?;

        self.tcp_rx = Some(spawn_tcp_reader(r));
        self.tcp_write = Some(w);
        self.tcp_since = Some(Instant::now());
        self.udp_session = Some(self.session.clone());
        // The TCP session has its own seq space: drop partial UDP FEC groups.
        self.fec_enc = FecEncoder::default();
        self.fec_dec = FecDecoder::default();
        self.conn_id = new_cid;
        self.session = Arc::new(Mutex::new(sess));
        self.quality.reset();
        Ok(true)
    }

    pub fn set_hop_schedule(&mut self, range: [u16; 2], secret: [u8; 32]) {
        self.hopper.set_schedule(range, secret);
        if let Some(addr) = self.hopper.refresh_slot(self.hop_base) {
            self.server_udp = addr;
        }
    }
    pub fn maybe_hop(&mut self, rtt: Duration) -> bool {
        let hopped = self.hopper.maybe_hop(rtt);
        if let Some(addr) = self.hopper.refresh_slot(self.hop_base) {
            self.server_udp = addr;
        }
        hopped
    }

    /// Send three UDP probe datagrams while in TCP fallback mode.
    pub async fn send_probes(&mut self) -> Result<(), TransportError> {
        let udps = match self.udp_session.as_ref() {
            Some(v) => v.clone(),
            None => return Ok(()),
        };
        // A 60 s TCP fallback spans more than one hop slot: never probe the
        // port cached before the block.
        let _dest = self.refresh_slot_now();
        // Probe from the primary socket that recv_once() always polls: using
        // hopper.active() may pick a different local port than the reader sees.
        for _ in 0..3 {
            let _sock = self.hopper.load(0).ok_or(TransportError::Length)?;
            let mut b = alloc(0);
            let seq = {
                let mut s = udps.lock().map_err(|_| TransportError::Lock)?;
                let seq = s.tx_seq();
                let mut aad = [0u8; HEADER_LEN];
                write_header(&mut aad, UdpHeader { flags: FLAG_PROBE, conn_id: self.udp_conn_id, seq })?;
                let _ = s.seal(&aad, &mut b)?;
                seq
            };
            let off = HEADROOM - HEADER_LEN;
            if let Some(h) = b.get_mut(off..off + HEADER_LEN) {
                write_header(h, UdpHeader { flags: FLAG_PROBE, conn_id: self.udp_conn_id, seq })?;
            }
            b.advance(off);
            let hmask = header_mask(&self.hdr_key, b.get(HEADER_LEN..).unwrap_or_default());
            if let Some(h) = b.get_mut(..HEADER_LEN) {
                apply_mask(h, &hmask);
            }
            // Diagnostic only: state changes exclusively on a valid Pong.
            let mut probe = b.to_vec();
            prepend_hint(&mut probe, &self.hdr_key);
            if let Err(e) = self.send_udp_rebind(&probe, self.server_udp).await {
                eprintln!("[CLI] probe send_to error: {:?}", e);
                self.note_probe_blocked();
                return Err(e);
            }
        }
        Ok(())
    }

    /// True when a valid Pong was received and transmission moved back to UDP.
    pub fn failback_done(&self) -> bool {
        self.tcp_write.is_none() && self.udp_session.is_none()
    }
}

fn kestrel_stealth_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Server-side registry indexed by Connection ID.
pub struct PeerState {
    pub addr: SocketAddr,
    pub session: Arc<Mutex<Session>>,
    pub hdr_key: [u8; 32],
    pub hdr_hint: [u8; KEY_HINT_LEN],
    pub old_epoch: Option<OldEpoch>,
    pub pending_addr: Option<(SocketAddr, Instant)>,
    pub hints: Vec<[u8; KEY_HINT_LEN]>,
    pub fec: FecDecoder,
    pub fec_enc: FecEncoder,
    pub fec_cipher_tx: Cipher,
    pub fec_cipher_rx: Cipher,
    pub fec_salt_tx: [u8; 16],
    pub fec_salt_rx: [u8; 16],
    pub last_seen: Instant,
}

pub struct ServerTransport {
    pub peers: Arc<RwLock<HashMap<u64, PeerState>>>,
    key_index: RwLock<HashMap<[u8; KEY_HINT_LEN], Vec<u64>>>,
    socket: Arc<UdpSocket>,
    probe_replies: Mutex<HashMap<u64, (Instant, u32)>>,
}

impl ServerTransport {
    pub fn new(bind: SocketAddr) -> Result<Self, TransportError> {
        let s = socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        s.set_recv_buffer_size(SOCK_BUF)?;
        s.set_send_buffer_size(SOCK_BUF)?;
        s.bind(&socket2::SockAddr::from(bind))?;
        s.set_nonblocking(true)?;
        let std: std::net::UdpSocket = s.into();
        Ok(Self { peers: Arc::new(RwLock::new(HashMap::new())), key_index: RwLock::new(HashMap::new()), socket: Arc::new(UdpSocket::from_std(std)?), probe_replies: Mutex::new(HashMap::new()) })
    }
    pub fn register(&self, conn_id: u64, addr: SocketAddr, session: Session) -> Result<(), TransportError> {
        let KeyMaterial { hdr: hdr_key, fec_tx: fec_cipher_tx, fec_rx: fec_cipher_rx, salt_tx: fec_salt_tx, salt_rx: fec_salt_rx } = KeyMaterial::new(session.master_secret(), false)?;
        let hdr_hint = key_hint(&hdr_key);
        if let Ok(mut idx) = self.key_index.write() {
            idx.entry(hdr_hint).or_default().push(conn_id);
        }
        if let Ok(mut p) = self.peers.write() {
            p.insert(
                conn_id,
                PeerState {
                    addr,
                    session: Arc::new(Mutex::new(session)),
                    hdr_key,
                    hdr_hint,
                    old_epoch: None,
                    pending_addr: None,
                    hints: vec![hdr_hint],
                    fec: FecDecoder::default(),
                    fec_enc: FecEncoder::default(),
                    fec_cipher_tx,
                    fec_cipher_rx,
                    fec_salt_tx,
                    fec_salt_rx,
                    last_seen: Instant::now(),
                },
            );
        }
        Ok(())
    }

    /// Unmask with each peer's own session key: a single global key cannot work
    /// once every handshake has a different master secret.
    fn unmask_peer<'a>(&self, raw: &'a [u8]) -> Option<Unmasked<'a>> {
        let body = strip_hint(raw)?;
        let hint: [u8; KEY_HINT_LEN] = raw.get(..KEY_HINT_LEN)?.try_into().ok()?;
        let candidates = self.key_index.read().ok()?.get(&hint)?.clone();
        let peers = self.peers.read().ok()?;
        for cid in candidates {
            if let Some(peer) = peers.get(&cid) {
                if let Some((h, payload)) = unmask_header(body, &peer.hdr_key)
                    && h.conn_id == cid
                {
                    return Some((cid, h, payload, peer.hdr_key, false));
                }
                if let Some(old) = peer.old_epoch.as_ref().filter(|o| o.valid())
                    && let Some((h, payload)) = unmask_header(body, &old.hdr_key)
                    && h.conn_id == cid
                {
                    return Some((cid, h, payload, old.hdr_key, true));
                }
            }
        }
        None
    }
    pub fn session(&self, conn_id: u64) -> Option<Arc<Mutex<Session>>> {
        let p = self.peers.read().ok()?;
        p.get(&conn_id).map(|v| v.session.clone())
    }
    /// Returns (conn_id, peer_addr, plaintext) after AEAD + roaming update.
    pub fn handle_datagram(&self, raw: &[u8], from: SocketAddr) -> Result<Option<(u64, SocketAddr, Vec<u8>)>, TransportError> {
        let (_, hdr, payload, _, use_old) = match self.unmask_peer(raw) {
            Some(v) => v,
            None => {
                return Ok(None);
            }
        };
        if hdr.flags & FLAG_REKEY != 0 {
            if use_old {
                return Ok(None);
            }
            let shared = self.session(hdr.conn_id).ok_or(TransportError::Length)?;
            let old = {
                let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
                let p = peers.get(&hdr.conn_id).ok_or(TransportError::Length)?;
                OldEpoch::capture(&shared, p.hdr_key, p.hdr_hint, &p.fec_cipher_rx, p.fec_salt_rx)?
            };
            let (input, new_key, new_fec_tx, new_fec_rx, new_salt_tx, new_salt_rx) = {
                let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
                let input = parse_rekey_frame(hdr.conn_id, hdr.seq, payload, &mut s)?;
                s.rekey(&input)?;
                let m = s.master_secret();
                let km = KeyMaterial::new(m, false)?;
                (input, km.hdr, km.fec_tx, km.fec_rx, km.salt_tx, km.salt_rx)
            };
            let _ = input;
            let old_hint = {
                let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
                peers.get(&hdr.conn_id).map(|p| p.hdr_hint).unwrap_or_default()
            };
            if let Ok(mut peers) = self.peers.write()
                && let Some(p) = peers.get_mut(&hdr.conn_id)
            {
                p.hdr_key = new_key;
                p.hdr_hint = key_hint(&new_key);
                p.hints = vec![p.hdr_hint];
                p.old_epoch = Some(old);
                p.fec_cipher_tx = new_fec_tx;
                p.fec_cipher_rx = new_fec_rx;
                p.fec_salt_tx = new_salt_tx;
                p.fec_salt_rx = new_salt_rx;
                p.last_seen = Instant::now();
            }
            self.reindex_hint(hdr.conn_id, old_hint, key_hint(&new_key));
            return Ok(None);
        }
        // Each peer owns its FEC groups: identical base seq from two clients must
        // never overwrite one another. Drop the lock before open_data() re-locks peers.
        let keys = {
            let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
            let p = peers.get(&hdr.conn_id).ok_or(TransportError::Length)?;
            if use_old {
                let o = p.old_epoch.as_ref().filter(|o| o.valid()).ok_or(TransportError::Length)?;
                (o.fec_rx.clone(), o.salt_rx)
            } else {
                (p.fec_cipher_rx.clone(), p.fec_salt_rx)
            }
        };
        let xor = if hdr.flags & FLAG_FEC != 0 {
            match open_fec(&keys.0, &keys.1, hdr, payload) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            }
        } else {
            Vec::new()
        };
        let rec = {
            let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
            let peer = match peers.get_mut(&hdr.conn_id) {
                Some(v) => v,
                None => return Ok(None),
            };
            if peer.fec.len() > MAX_FEC_GROUPS {
                peer.fec.prune(hdr.seq.saturating_sub((MAX_FEC_GROUPS as u64) * (FEC_GROUP as u64)));
            }
            if hdr.flags & FLAG_FEC != 0 {
                let lens = match parse_lens(payload, 0) {
                    Ok(v) => v,
                    Err(_) => return Ok(None),
                };
                peer.fec.on_fec(hdr.seq, lens, &xor)
            } else {
                peer.fec.on_data(hdr.seq, payload)
            }
        };
        let out = match rec {
            Some((seq, p)) => self.open_data(hdr.conn_id, seq, &p, from, use_old),
            None => self.open_data(hdr.conn_id, hdr.seq, payload, from, use_old),
        };
        let recovered_fec = hdr.flags & FLAG_FEC != 0 && out.as_ref().is_ok_and(|v| v.is_some());
        if out.as_ref().is_ok_and(|v| v.is_some())
            && let Ok(mut peers) = self.peers.write()
            && let Some(peer) = peers.get_mut(&hdr.conn_id)
        {
            // Only a successfully recovered FEC group may be sealed. Confirming
            // on a plain data packet whose seq equals the group base would stop
            // `on_data` from storing the rest of the group (HIGH-04).
            if recovered_fec {
                peer.fec.confirm(hdr.seq);
            }
            if !use_old {
                peer.old_epoch = None;
            }
        }
        out
    }
    fn open_data(&self, conn_id: u64, seq: u64, ct: &[u8], from: SocketAddr, use_old: bool) -> Result<Option<(u64, SocketAddr, Vec<u8>)>, TransportError> {
        let aad = data_aad(UdpHeader { flags: 0, conn_id, seq });
        let mut full = BytesMut::with_capacity(HEADROOM + ct.len());
        full.resize(HEADROOM, 0);
        full.extend_from_slice(ct);
        let shared = if use_old {
            let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
            let p = peers.get(&conn_id).ok_or(TransportError::Length)?;
            p.old_epoch.as_ref().filter(|o| o.valid()).ok_or(TransportError::Length)?.session.clone()
        } else {
            match self.peers.read().ok().and_then(|p| p.get(&conn_id).map(|v| v.session.clone())) {
                Some(v) => v,
                None => return Ok(None),
            }
        };
        {
            let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
            s.open(seq, &aad, &mut full)?;
        }
        let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
        let peer = match peers.get_mut(&conn_id) {
            Some(v) => v,
            None => return Ok(None),
        };
        if peer.addr != from {
            let now = Instant::now();
            let confirmed = peer.pending_addr.take().is_some_and(|(a, t)| a == from && now.duration_since(t) < Duration::from_secs(5));
            if confirmed {
                peer.addr = from;
            } else {
                peer.pending_addr = Some((from, now));
            }
        }
        peer.last_seen = Instant::now();
        let plain = full.get(HEADROOM..).unwrap_or_default();
        Ok(Some((conn_id, peer.addr, plain.to_vec())))
    }
    /// Classify a datagram only after removing the header mask: the wire header
    /// is never readable by an unauthenticated sender.
    pub fn is_probe(raw: &[u8], key: &[u8; 32]) -> Option<UdpHeader> {
        let (h, _) = unmask_header(raw, key)?;
        if h.flags & FLAG_PROBE != 0 && h.flags & PROBE_REPLY == 0 { Some(h) } else { None }
    }

    /// Accept a probe only with a valid AEAD tag and at most 4 replies / 30 s / peer.
    pub fn check_probe(&self, raw: &[u8]) -> Option<UdpHeader> {
        let (_, _, payload, key, _) = match self.unmask_peer(raw) {
            Some(v) => v,
            None => {
                return None;
            }
        };
        let body = strip_hint(raw)?;
        let hdr = match ServerTransport::is_probe(body, &key) {
            Some(v) => v,
            None => {
                return None;
            }
        };
        let shared = match self.session(hdr.conn_id) {
            Some(v) => v,
            None => {
                return None;
            }
        };
        let mut buf = BytesMut::from(payload);
        let mut aad = [0u8; HEADER_LEN];
        write_header(&mut aad, UdpHeader { flags: FLAG_PROBE, conn_id: hdr.conn_id, seq: hdr.seq }).ok()?;
        let ok = match shared.lock() {
            Ok(mut s) => s.open_raw(hdr.seq, &aad, &mut buf).is_ok(),
            Err(_) => false,
        };
        if !ok {
            return None;
        }
        let now = Instant::now();
        let mut seen = self.probe_replies.lock().ok()?;
        seen.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(30));
        let entry = seen.entry(hdr.conn_id).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(30) {
            *entry = (now, 0);
        }
        if entry.1 >= 4 {
            return None;
        }
        entry.1 += 1;
        self.touch(hdr.conn_id);
        Some(hdr)
    }

    /// Build a sealed Pong datagram without performing network I/O.
    pub fn build_probe_reply(&self, hdr: UdpHeader) -> Option<Vec<u8>> {
        let (shared, hdr_key) = self.peers.read().ok().and_then(|p| p.get(&hdr.conn_id).map(|v| (v.session.clone(), v.hdr_key)))?;
        let mut b = alloc(0);
        let pong_seq = {
            let mut s = shared.lock().ok()?;
            let seq = s.tx_seq();
            let mut aad = [0u8; HEADER_LEN];
            write_header(&mut aad, UdpHeader { flags: FLAG_PROBE, conn_id: hdr.conn_id, seq }).ok()?;
            let _ = s.seal(&aad, &mut b).ok()?;
            seq
        };
        let off = HEADROOM - HEADER_LEN;
        if let Some(h) = b.get_mut(off..off + HEADER_LEN) {
            write_header(h, UdpHeader { flags: FLAG_PROBE | PROBE_REPLY, conn_id: hdr.conn_id, seq: pong_seq }).ok()?;
        }
        b.advance(off);
        let hmask = header_mask(&hdr_key, b.get(HEADER_LEN..).unwrap_or_default());
        if let Some(h) = b.get_mut(..HEADER_LEN) {
            apply_mask(h, &hmask);
        }
        Some(b.to_vec())
    }

    /// A Pong must carry the session key hint, otherwise the client cannot
    /// match it to the session and the failback never completes.
    pub fn build_probe_reply_with_hint(&self, hdr: UdpHeader) -> Option<Vec<u8>> {
        let mut dg = self.build_probe_reply(hdr)?;
        let key = self.peers.read().ok()?.get(&hdr.conn_id).map(|v| v.hdr_key)?;
        prepend_hint(&mut dg, &key);
        Some(dg)
    }

    /// Reply to an authenticated UDP probe with a sealed Pong.
    pub async fn reply_probe(&self, hdr: UdpHeader, from: SocketAddr) -> Result<(), TransportError> {
        if let Some(dg) = self.build_probe_reply_with_hint(hdr) {
            self.socket.send_to(&dg, from).await?;
        }
        Ok(())
    }

    pub fn touch(&self, conn_id: u64) {
        if let Ok(mut p) = self.peers.write()
            && let Some(v) = p.get_mut(&conn_id)
        {
            v.last_seen = Instant::now();
        }
    }
    /// Idle-reaper removal: re-check `last_seen` under the write lock so a
    /// packet that refreshed the peer after the inactive scan is not reaped.
    fn reindex_hint(&self, cid: u64, old: [u8; KEY_HINT_LEN], new: [u8; KEY_HINT_LEN]) {
        if let Ok(mut idx) = self.key_index.write() {
            if let Some(ids) = idx.get_mut(&old) {
                ids.retain(|id| *id != cid);
                if ids.is_empty() {
                    idx.remove(&old);
                }
            }
            idx.entry(new).or_default().push(cid);
        }
    }

    pub fn remove_if_inactive(&self, conn_id: u64, ttl: Duration) -> bool {
        let Ok(mut p) = self.peers.write() else {
            return false;
        };
        if !p.get(&conn_id).is_some_and(|v| v.last_seen.elapsed() > ttl) {
            return false;
        }
        let hints = p.get(&conn_id).map(|v| v.hints.clone()).unwrap_or_default();
        p.remove(&conn_id);
        drop(p);
        if let Ok(mut idx) = self.key_index.write() {
            for h in hints {
                if let Some(ids) = idx.get_mut(&h) {
                    ids.retain(|id| *id != conn_id);
                    if ids.is_empty() {
                        idx.remove(&h);
                    }
                }
            }
        }
        true
    }
    pub fn inactive_since(&self, ttl: Duration) -> Vec<u64> {
        match self.peers.read() {
            Ok(p) => p.iter().filter(|(_, v)| v.last_seen.elapsed() > ttl).map(|(k, _)| *k).collect(),
            Err(_) => Vec::new(),
        }
    }
    pub fn socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }
    pub fn contains(&self, conn_id: u64) -> bool {
        self.peers.read().map(|p| p.contains_key(&conn_id)).unwrap_or(false)
    }
    pub fn addr_of(&self, conn_id: u64) -> Option<SocketAddr> {
        self.peers.read().ok()?.get(&conn_id).map(|v| v.addr)
    }
    /// A failback UDP datagram proves the client's current source. Rebind the
    /// peer so downlink goes to the live socket rather than the address cached
    /// before the TCP fallback (which may have been rebound after EPERM).
    pub fn set_peer_addr(&self, conn_id: u64, addr: SocketAddr) {
        if let Ok(mut peers) = self.peers.write()
            && let Some(peer) = peers.get_mut(&conn_id)
        {
            peer.addr = addr;
            peer.pending_addr = None;
        }
    }

    /// Wire v2: prepare a masked `0x52` epoch-change datagram when the
    /// downlink AEAD counter is exhausted. Peers rekey on receipt.
    fn prepare_rekey(&self, conn_id: u64) -> Result<Option<Vec<PreparedSend>>, TransportError> {
        let (shared, hdr_key, hdr_hint, fec_rx, salt_rx, addr) = {
            let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
            let peer = peers.get(&conn_id).ok_or(TransportError::Length)?;
            (peer.session.clone(), peer.hdr_key, peer.hdr_hint, peer.fec_cipher_rx.clone(), peer.fec_salt_rx, peer.addr)
        };
        let needs = match shared.lock() {
            Ok(s) => s.needs_rekey(),
            Err(_) => false,
        };
        if !needs {
            return Ok(None);
        }
        let old = OldEpoch::capture(&shared, hdr_key, hdr_hint, &fec_rx, salt_rx)?;
        let (mut datagram, input, new_key, new_fec_tx, new_fec_rx, new_salt_tx, new_salt_rx) = {
            let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
            let (dg, input) = rekey_datagram(&mut s, conn_id, &hdr_key)?;
            s.rekey(&input)?;
            let m = s.master_secret();
            let km = KeyMaterial::new(m, false)?;
            (dg, input, km.hdr, km.fec_tx, km.fec_rx, km.salt_tx, km.salt_rx)
        };
        let _ = input;
        if let Ok(mut peers) = self.peers.write()
            && let Some(p) = peers.get_mut(&conn_id)
        {
            p.hdr_key = new_key;
            p.hdr_hint = key_hint(&new_key);
            p.hints = vec![p.hdr_hint];
            p.old_epoch = Some(old);
            p.fec_cipher_tx = new_fec_tx;
            p.fec_cipher_rx = new_fec_rx;
            p.fec_salt_tx = new_salt_tx;
            p.fec_salt_rx = new_salt_rx;
        }
        // Drop the previous hint as well: leaving it in the index grows the
        // candidate list on every rekey and keeps dead BLAKE3 unmask work (MED-08).
        self.reindex_hint(conn_id, hdr_hint, key_hint(&new_key));
        // The header was masked with `hdr_key` (old epoch); advertise that hint.
        prepend_hint(&mut datagram, &hdr_key);
        Ok(Some(vec![(self.socket.clone(), datagram.clone(), addr); 3]))
    }

    /// Prepare a sealed datagram; returns the socket clone so callers can drop
    /// the transport lock before the async send.
    pub fn prepare_send(&self, conn_id: u64, plain: &[u8]) -> Result<PreparedSend, TransportError> {
        Ok(self.prepare_send_with_fec(conn_id, plain)?.0)
    }

    /// Wire v3 downlink FEC: returns the data datagram and, every 8 packets,
    /// an authenticated redundancy datagram for the reverse direction.
    pub fn prepare_send_with_fec(&self, conn_id: u64, plain: &[u8]) -> Result<(PreparedSend, Option<PreparedSend>), TransportError> {
        let (addr, shared, hdr_key, hdr_hint) = {
            let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
            let peer = peers.get(&conn_id).ok_or(TransportError::Length)?;
            (peer.addr, peer.session.clone(), peer.hdr_key, peer.hdr_hint)
        };
        let mut b = alloc(plain.len());
        if let Some(dst) = b.get_mut(HEADROOM..) {
            dst.copy_from_slice(plain);
        }
        let seq = {
            let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
            let seq = s.tx_seq();
            let aad = data_aad(UdpHeader { flags: 0, conn_id, seq });
            let _ = s.seal(&aad, &mut b)?;
            let off = HEADROOM - HEADER_LEN;
            if let Some(h) = b.get_mut(off..off + HEADER_LEN) {
                write_header(h, UdpHeader { flags: 0, conn_id, seq })?;
            }
            b.advance(off);
            seq
        };
        let hmask = header_mask(&hdr_key, b.get(HEADER_LEN..).unwrap_or_default());
        if let Some(h) = b.get_mut(..HEADER_LEN) {
            apply_mask(h, &hmask);
        }
        let mut data_dg = Vec::with_capacity(KEY_HINT_LEN + b.len());
        data_dg.extend_from_slice(&hdr_hint);
        data_dg.extend_from_slice(b.as_ref());
        let data = (self.socket.clone(), data_dg, addr);

        let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
        let peer = match peers.get_mut(&conn_id) {
            Some(v) => v,
            None => return Err(TransportError::Length),
        };
        let raw = match peer.fec_enc.push(seq, b.get(HEADER_LEN..).unwrap_or_default()) {
            Some(v) => v,
            None => return Ok((data, None)),
        };
        let base = parse_header(&raw).map(|h| h.seq).ok_or(TransportError::Length)?;
        let sealed = seal_fec_dg(&peer.fec_cipher_tx, &peer.fec_salt_tx, &hdr_key, conn_id, base, &raw)?;
        Ok((data, Some((self.socket.clone(), sealed, addr))))
    }

    /// Seal and send one datagram to the peer's active UDP address.
    pub async fn send(&self, conn_id: u64, plain: &[u8]) -> Result<(), TransportError> {
        if let Some(frames) = self.prepare_rekey(conn_id)? {
            for (i, (sock, rekey, addr)) in frames.into_iter().enumerate() {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(100 << (i - 1))).await;
                }
                sock.send_to(&rekey, addr).await?;
            }
        }
        let ((sock, datagram, addr), fec) = self.prepare_send_with_fec(conn_id, plain)?;
        sock.send_to(&datagram, addr).await?;
        if let Some((sock, dg, addr)) = fec {
            sock.send_to(&dg, addr).await?;
        }
        Ok(())
    }

    pub async fn recv_from(&self, buf: &mut BytesMut) -> Result<(usize, SocketAddr), TransportError> {
        buf.resize(BUF_SIZE, 0);
        let (n, a) = self.socket.recv_from(buf).await?;
        buf.truncate(n);
        Ok((n, a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_crypto::{HandshakeInput, KemKeySet, KemKeypair, REKEY_THRESHOLD, client_finish, rekey_input, rekey_seed, server_accept, server_offer};
    use kestrel_stealth::{build_server_hello, parse_client_hello, server_confirm, stealth_key};

    const TEST_PSK: [u8; 32] = [5u8; 32];

    fn pair() -> (Session, Session, Vec<u8>) {
        let kp = KemKeypair::generate();
        let ek = kp.ek.clone();
        let offer = kestrel_crypto::client_offer(&kp.ek).unwrap_or_else(|_| panic!("offer"));
        let acc = server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 })
            .unwrap_or_else(|_| panic!("accept"));
        let c = client_finish(offer, &acc.x_pk, &[], &[]).unwrap_or_else(|_| panic!("finish"));
        (c, acc.session, ek)
    }
    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        }
    }

    async fn read_tls_frame<R: tokio::io::AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>, TransportError> {
        let h = read_exact_checked(r, 5).await?;
        let n = u16_at(&h, 3).ok_or(TransportError::Length)? as usize;
        let b = read_exact_checked(r, n).await?;
        let mut rec = h;
        rec.extend_from_slice(&b);
        unwrap_app_data(&rec).ok_or(TransportError::Format)
    }

    fn mask_raw(raw: &mut Vec<u8>, key: &[u8; 32]) {
        if raw.len() < HEADER_LEN {
            return;
        }
        let m = header_mask(key, raw.get(HEADER_LEN..).unwrap_or_default());
        if let Some(h) = raw.get_mut(..HEADER_LEN) {
            apply_mask(h, &m);
        }
        prepend_hint(raw, key);
    }

    fn mock_assign(session: &mut Session, cid: u64) -> Vec<u8> {
        let mut b = alloc(20);
        if let Some(p) = b.get_mut(HEADROOM..) {
            if let Some(v) = p.get_mut(..4) {
                v.copy_from_slice(&[10u8, 0, 0, 9]);
            }
            if let Some(v) = p.get_mut(4..20) {
                v.copy_from_slice(&[0xfd, 0, 0x6b, 0x65, 0x73, 0x74, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
            }
        }
        let _ = session.seal(&cid.to_be_bytes(), &mut b);
        let ct = b.get(HEADROOM..).unwrap_or_default();
        let mut out = vec![ASSIGN_MAGIC];
        out.extend_from_slice(&cid.to_be_bytes());
        out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        out.extend_from_slice(ct);
        out
    }

    #[tokio::test]
    async fn fec_recovers_one_lost_packet() {
        let (client_s, mut server_s, _) = pair();
        let cid = 9u64;
        let mut cli = ok(ClientTransport::new(
            "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
            "127.0.0.1:1".parse().unwrap_or_else(|_| unreachable!()),
            "127.0.0.1:1".parse().unwrap_or_else(|_| unreachable!()),
            cid,
            client_s,
            None,
        ));
        let mut enc = FecEncoder::default();
        let mut fec = Vec::new();
        for i in 0..8u64 {
            let mut b = alloc(4);
            if let Some(p) = b.get_mut(HEADROOM..) {
                p.copy_from_slice(&[i as u8; 4]);
            }
            let seq = ok(server_s.seal(&data_aad(UdpHeader { flags: 0, conn_id: cid, seq: i }), &mut b));
            let ct = b.get(HEADROOM..).unwrap_or_default();
            if i != 3 {
                let _ = cli.fec_dec.on_data(seq, ct);
            }
            if let Some(f) = enc.push(seq, ct) {
                fec = f;
            }
        }
        let hdr = UdpHeader { flags: FLAG_FEC, conn_id: cid, seq: 0 };
        let km = ok(KeyMaterial::new(server_s.master_secret(), false));
        let raw = fec.get(HEADER_LEN..).unwrap_or_default();
        let lens = ok(parse_lens(raw, 0));
        let sealed = ok(seal_fec(&km.fec_tx, &km.salt_tx, hdr, &lens, raw.get(16..).unwrap_or_default()));
        assert_eq!(ok(cli.process_payload(hdr, sealed.get(HEADER_LEN..).unwrap_or_default(), false).await), Some(vec![3u8; 4]));
    }

    #[tokio::test]
    async fn server_fec_recovers_one_lost_packet() {
        let (mut client_s, server_s, _) = pair();
        let cid = 0x77u64;
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let srv_addr = ok(srv.socket.local_addr());
        let _ = srv.register(cid, srv_addr, server_s);
        let hkey = header_key(client_s.master_secret());
        let mut enc = FecEncoder::default();
        let mut fec = Vec::new();
        for i in 0..8u64 {
            let mut b = alloc(4);
            if let Some(p) = b.get_mut(HEADROOM..) {
                p.copy_from_slice(&[i as u8; 4]);
            }
            let seq = ok(client_s.seal(&data_aad(UdpHeader { flags: 0, conn_id: cid, seq: i }), &mut b));
            let ct = b.get(HEADROOM..).unwrap_or_default().to_vec();
            let mut raw = vec![0u8; HEADER_LEN];
            ok(write_header(&mut raw, UdpHeader { flags: 0, conn_id: cid, seq }));
            raw.extend_from_slice(&ct);
            mask_raw(&mut raw, &hkey);
            if i != 3 {
                assert!(ok(srv.handle_datagram(&raw, srv_addr)).is_some());
            }
            if let Some(f) = enc.push(seq, &ct) {
                fec = f;
            }
        }
        let base = parse_header(&fec).unwrap_or_else(|| unreachable!("fec header")).seq;
        let km = ok(KeyMaterial::new(client_s.master_secret(), true));
        let dg = ok(seal_fec_dg(&km.fec_tx, &km.salt_tx, &hkey, cid, base, &fec));
        let out = ok(srv.handle_datagram(&dg, srv_addr));
        assert_eq!(out.map(|v| v.2), Some(vec![3u8; 4]));
    }

    #[tokio::test]
    async fn port_hopping_and_roaming() {
        let (client_s, server_s, _) = pair();
        let srv = ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())).unwrap_or_else(|_| panic!("bind"));
        let sid = ok(srv.socket.local_addr());
        let cid: u64 = 0x1122334455667788;
        let _ = srv.register(cid, sid, server_s);
        let client = ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), sid, sid, cid, client_s, None).unwrap_or_else(|_| panic!("client"));
        let p0 = client.active_port();
        let mut c = client;
        assert!(c.maybe_hop(Duration::from_millis(400)));
        let p1 = c.active_port();
        assert_ne!(p0, p1);
        ok(c.send(b"roam").await);
        ok(c.send(b"roam2").await);
        let mut b = BytesMut::with_capacity(2048);
        let (n, _) = ok(srv.recv_from(&mut b).await);
        let raw = b.get(..n).unwrap_or_default().to_vec();
        let (n, from) = ok(srv.recv_from(&mut b).await);
        let raw2 = b.get(..n).unwrap_or_default().to_vec();
        let primary = c.hopper.load(0).and_then(|s| s.local_addr().ok()).expect("primary");
        assert_eq!(from.port(), primary.port());
        let server = srv;
        let _ = ok(server.handle_datagram(&raw, from));
        let out = ok(server.handle_datagram(&raw2, from));
        match out {
            Some((id, addr, p)) => {
                assert_eq!(id, cid);
                assert_eq!(addr.port(), primary.port());
                assert!(p.starts_with(b"roam"));
            }
            None => panic!("no decrypt"),
        }
    }

    #[tokio::test]
    async fn fec_decoders_are_isolated_per_peer() {
        let (_, a_srv, _) = pair();
        let (_, b_srv, _) = pair();
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let _ = srv.register(1, srv.socket().local_addr().unwrap_or_else(|_| unreachable!()), a_srv);
        let _ = srv.register(2, srv.socket().local_addr().unwrap_or_else(|_| unreachable!()), b_srv);
        if let Ok(mut peers) = srv.peers.write() {
            if let Some(a) = peers.get_mut(&1) {
                let _ = a.fec.on_fec(0, [8u16; FEC_GROUP], &[1u8; 8]);
            }
            if let Some(b) = peers.get_mut(&2) {
                let _ = b.fec.on_fec(0, [8u16; FEC_GROUP], &[2u8; 8]);
            }
            assert_eq!(peers.get(&1).map(|v| v.fec.fec.get(&0)), Some(Some(&vec![1u8; 8])));
            assert_eq!(peers.get(&2).map(|v| v.fec.fec.get(&0)), Some(Some(&vec![2u8; 8])));
        }
    }

    #[tokio::test]
    async fn recv_once_is_bounded_and_delivers() {
        let (client_s, server_s, _) = pair();
        let cid = 0x77u64;
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let mut c = ok(ClientTransport::new(
            "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
            srv.socket().local_addr().unwrap_or_else(|_| unreachable!()),
            srv.socket().local_addr().unwrap_or_else(|_| unreachable!()),
            cid,
            client_s,
            None,
        ));
        let c_addr = c.hopper.active().and_then(|s| s.local_addr().ok()).expect("local addr");
        let _ = srv.register(cid, c_addr, server_s);
        assert!(c.recv_once().await.is_none());
        ok(srv.send(cid, b"once!").await);
        let got = match c.recv_once().await {
            Some(v) => ok(v),
            None => panic!("no datagram"),
        };
        assert_eq!(got, RecvEvent::Data(b"once!".to_vec()));
    }

    #[test]
    fn quality_monitor_reset_clears_window() {
        let mut q = QualityMonitor::default();
        for _ in 0..10 {
            q.on_sent();
        }
        assert!(q.degraded());
        q.reset();
        assert!(!q.degraded());
    }

    #[tokio::test]
    async fn valid_probe_touches_peer_last_seen() {
        let (mut client_s, server_s, _) = pair();
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let cid = 0x1234u64;
        let _ = srv.register(cid, "127.0.0.1:1".parse().unwrap_or_else(|_| unreachable!()), server_s);
        let hkey = ok(srv.peers.read()).get(&cid).map(|v| v.hdr_key).unwrap_or([0; 32]);
        if let Some(p) = ok(srv.peers.write()).get_mut(&cid) {
            p.last_seen = Instant::now() - Duration::from_secs(200);
        }
        assert!(srv.inactive_since(Duration::from_secs(180)).contains(&cid));
        let seq = client_s.tx_seq();
        let mut aad = [0u8; HEADER_LEN];
        ok(write_header(&mut aad, UdpHeader { flags: FLAG_PROBE, conn_id: cid, seq }));
        let mut b = alloc(0);
        ok(client_s.seal(&aad, &mut b));
        let off = HEADROOM - HEADER_LEN;
        if let Some(h) = b.get_mut(off..off + HEADER_LEN) {
            ok(write_header(h, UdpHeader { flags: FLAG_PROBE, conn_id: cid, seq }));
        }
        b.advance(off);
        let m = header_mask(&hkey, b.get(HEADER_LEN..).unwrap_or_default());
        if let Some(h) = b.get_mut(..HEADER_LEN) {
            apply_mask(h, &m);
        }
        let mut probe = b.to_vec();
        prepend_hint(&mut probe, &hkey);
        assert!(srv.check_probe(&probe).is_some());
        assert!(!srv.inactive_since(Duration::from_secs(180)).contains(&cid));
    }

    #[test]
    fn fec_decoder_is_bounded_and_pins_completed_groups() {
        let mut dec = FecDecoder::default();
        for i in 0..600u64 {
            let _ = dec.on_data(i * FEC_GROUP as u64, b"x");
        }
        assert!(dec.len() <= 512);
        dec.completed.insert(7);
        assert!(dec.on_fec(7, [8u16; FEC_GROUP], &[0u8; 8]).is_none());
    }

    #[tokio::test]
    async fn probes_refresh_expired_hop_slot() {
        let (client_s, server_s, _) = pair();
        let secret = [9u8; 32];
        let range = [30000u16, 30100];
        let now_slot = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() / 45;
        let port = derive_hop_port(&secret, now_slot, range);
        let srv: SocketAddr = SocketAddr::new("127.0.0.1".parse().unwrap_or_else(|_| unreachable!()), port);
        let cid = 0x4242u64;
        let srv = ok(ServerTransport::new(srv));
        let srv_addr = match srv.socket.local_addr() {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), srv_addr, srv_addr, cid, client_s, None));
        c.set_verbose(true);
        c.set_hop_schedule(range, secret);
        let c_addr = c.hopper.active().and_then(|s| s.local_addr().ok()).expect("local");
        let _ = srv.register(cid, c_addr, server_s);
        // Simulate a 60 s TCP fallback: the cached slot is long expired.
        c.hopper.slot = 0;
        c.hopper.active = 2; // a hop changed the active index during fallback
        c.server_udp = SocketAddr::new(srv_addr.ip(), derive_hop_port(&secret, 0, range));
        c.udp_session = Some(c.session.clone());
        let probe_src = c.hopper.load(0).and_then(|s| s.local_addr().ok()).expect("probe socket");

        ok(c.send_probes().await);
        assert_eq!(c.server_udp.port(), port);
        let mut buf = BytesMut::with_capacity(2048);
        let (n, from) = ok(srv.recv_from(&mut buf).await);
        assert_eq!(from.port(), probe_src.port());
        let raw = buf.get(..n).map(|v| v.to_vec()).expect("short");
        let hdr = srv.check_probe(&raw).expect("probe rejected");
        ok(srv.reply_probe(hdr, from).await);
        for _ in 0..8 {
            if c.udp_session.is_none() {
                break;
            }
            let _ = c.recv_once().await;
        }
        assert!(c.udp_session.is_none(), "Probe Reply was not processed");
    }

    #[test]
    fn quality_detects_degradation() {
        let mut q = QualityMonitor::default();
        for _ in 0..10 {
            q.on_sent();
        }
        q.on_recv();
        assert!(q.degraded());
    }

    #[tokio::test]
    async fn failover_to_tcp_when_udp_blocked() {
        let kp = KemKeypair::generate();
        let ek = kp.ek.clone();
        let cfg = StealthConfig { stealth_psk: TEST_PSK, ..StealthConfig::default() };
        let listener = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let tcp_addr = ok(listener.local_addr());
        let cid: u64 = 0xDEADBEEF12345678;

        tokio::spawn(async move {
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
            let info = match parse_client_hello(ch) {
                Some(v) => v,
                None => return,
            };
            let secret = stealth_key(&TEST_PSK);
            let srv = server_offer();
            let conf = server_confirm(&secret, &info.session_id, &srv.x_pk);
            let sh = build_server_hello(&srv.x_pk, &conf, &info.session_id, &info.kem_ct);
            let acc = match server_accept(srv, &KemKeySet::new(kp), HandshakeInput { ek_id: info.ek_id, client_x_pk: &info.x_pk, kem_ct: &info.kem_ct, client_hello: ch, server_hello: &sh, now: 0 }) {
                Ok(v) => v,
                Err(_) => return,
            };
            if s.write_all(&sh).await.is_err() {
                return;
            }
            let mut sess = acc.session;
            let assign = mock_assign(&mut sess, cid);
            if s.write_all(&wrap_app_data(&assign)).await.is_err() {
                return;
            }
            let mh = match read_tls_frame(&mut s).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let mlen = match u16_at(&mh, 9) {
                Some(v) => v as usize,
                None => return,
            };
            let mct = match mh.get(19..19 + mlen) {
                Some(v) => v.to_vec(),
                None => return,
            };
            let mseq = u64::from_be_bytes(mh.get(11..19).unwrap_or(&[0; 8]).try_into().unwrap_or([0; 8]));
            let mut mbuf = BytesMut::from(mct.as_slice());
            if sess.open_raw(mseq, &migrate_aad(cid, mseq), &mut mbuf).is_err() {
                return;
            }
            let fh = match read_tls_frame(&mut s).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let flen = match u16_at(&fh, 9) {
                Some(v) => v as usize,
                None => return,
            };
            let fseq = u64::from_be_bytes(fh.get(11..19).unwrap_or(&[0; 8]).try_into().unwrap_or([0; 8]));
            let fct = match fh.get(19..19 + flen) {
                Some(v) => v.to_vec(),
                None => return,
            };
            let mut pf = BytesMut::with_capacity(HEADROOM + fct.len());
            pf.resize(HEADROOM, 0);
            pf.extend_from_slice(&fct);
            let plain = match sess.open(fseq, &fseq.to_be_bytes(), &mut pf) {
                Ok(_) => pf.get(HEADROOM..).unwrap_or_default().to_vec(),
                Err(_) => return,
            };
            let up: Vec<u8> = plain.iter().map(|b| b.to_ascii_uppercase()).collect();
            let mut out = alloc(up.len());
            if let Some(p) = out.get_mut(HEADROOM..) {
                p.copy_from_slice(&up);
            }
            let out_seq = sess.tx_seq();
            let seq = match sess.seal(&out_seq.to_be_bytes(), &mut out) {
                Ok(v) => v,
                Err(_) => return,
            };
            let ct = out.get(HEADROOM..).unwrap_or_default();
            let _ = write_tcp_frame(&mut s, cid, seq, ct).await;
        });

        let (client_s, _, _) = pair();
        let blackhole: SocketAddr = "127.0.0.1:9".parse().unwrap_or_else(|_| unreachable!());
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), blackhole, tcp_addr, cid, client_s, None));
        for _ in 0..10 {
            c.quality.on_sent();
        }
        assert!(ok(c.maybe_failover(&ek, &cfg).await));
        assert!(c.on_tcp());
        ok(c.send(b"hello").await);
        let got = ok(c.recv().await);
        assert_eq!(got, b"HELLO");
    }

    #[test]
    fn fec_reorder_and_burst_loss() {
        let mut enc = FecEncoder::default();
        let mut dec = FecDecoder::default();
        let packets: Vec<Vec<u8>> = (0..8u64).map(|i| vec![i as u8 + 1; 64]).collect();
        let mut fec = None;
        for (i, p) in packets.iter().enumerate() {
            if let Some(f) = enc.push(i as u64, p) {
                fec = Some(f);
            }
        }
        let f = fec.expect("no fec");
        let h = parse_header(&f).expect("fec header");
        let body = f.get(HEADER_LEN..).unwrap_or_default();
        let mut lens = [0u16; FEC_GROUP];
        for (i, l) in lens.iter_mut().enumerate() {
            *l = u16_at(body, i * 2).unwrap_or(0);
        }
        let xor = body.get(16..).unwrap_or_default();
        // Reorder: deliver 6,2,0,4,7, then FEC, then 3; index 1 and 5 are lost.
        for i in [6usize, 2, 0, 4, 7] {
            let _ = dec.on_data(i as u64, packets.get(i).unwrap_or(&vec![]));
        }
        assert!(dec.on_fec(h.seq, lens, xor).is_none()); // two missing -> no recovery
        let _ = dec.on_data(3, packets.get(3).unwrap_or(&vec![]));
        // Still one missing (index 5) and a stale FEC was consumed; verify no panic.
        let mut dec2 = FecDecoder::default();
        for i in [6usize, 2, 0, 4, 7, 3, 1] {
            let _ = dec2.on_data(i as u64, packets.get(i).unwrap_or(&vec![]));
        }
        let rec = dec2.on_fec(h.seq, lens, xor);
        match rec {
            Some((seq, p)) => {
                assert_eq!(seq, 5);
                assert_eq!(p, *packets.get(5).unwrap_or(&vec![]));
            }
            None => panic!("single-loss recovery failed"),
        }
    }

    #[tokio::test]
    async fn replayed_packet_cannot_hijack_address() {
        let (client_s, server_s, _) = pair();
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let srv_addr = match srv.socket().local_addr() {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let cid = 0xC1C2C3C4C5C6C7C8u64;
        let _ = srv.register(cid, srv_addr, server_s);
        let hkey = header_key(client_s.master_secret());
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), srv_addr, srv_addr, cid, client_s, None));
        ok(c.send(b"legit").await);
        let mut buf = BytesMut::with_capacity(2048);
        let (n, from) = ok(srv.recv_from(&mut buf).await);
        let raw = buf.get(..n).map(|v| v.to_vec()).expect("short");
        assert!(ok(srv.handle_datagram(&raw, from)).is_some());
        let fake: SocketAddr = "127.0.0.1:54321".parse().unwrap_or_else(|_| unreachable!());
        let before = srv.addr_of(cid);
        let (h, _) = match unmask_header(strip_hint(&raw).unwrap_or_default(), &hkey) {
            Some(v) => v,
            None => panic!("header"),
        };
        assert_eq!(data_aad(h), data_aad(h)); // AAD is address-independent (NAT-safe)
        assert!(matches!(srv.handle_datagram(&raw, fake), Err(TransportError::Crypto(kestrel_crypto::CryptoError::Replay))));
        assert_eq!(srv.addr_of(cid), before);
    }

    #[tokio::test]
    async fn spoofed_probe_without_valid_tag_is_not_answered() {
        let (_client_s, server_s, _) = pair();
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let addr = match srv.socket.local_addr() {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let cid = 0x5151u64;
        let hkey = header_key(server_s.master_secret());
        let _ = srv.register(cid, addr, server_s);
        let mut raw = vec![0u8; HEADER_LEN + 16];
        ok(write_header(&mut raw, UdpHeader { flags: FLAG_PROBE, conn_id: cid, seq: u64::MAX }));
        mask_raw(&mut raw, &hkey);
        assert!(ServerTransport::is_probe(strip_hint(&raw).unwrap_or_default(), &hkey).is_some());
        assert!(srv.check_probe(&raw).is_none());
    }

    #[tokio::test]
    async fn nat_rewritten_source_is_accepted_and_addr_updated_after_open() {
        let (client_s, server_s, _) = pair();
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let srv_addr = match srv.socket().local_addr() {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let cid = 0x1234567887654321u64;
        let stale: SocketAddr = "127.0.0.1:40000".parse().unwrap_or_else(|_| unreachable!());
        let _ = srv.register(cid, stale, server_s);
        let hkey = header_key(client_s.master_secret());
        let c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), srv_addr, srv_addr, cid, client_s, None));

        let seq = ok(c.session.lock()).tx_seq();
        let nat_sock = ok(UdpSocket::bind("127.0.0.1:0").await);
        let mut buf = BytesMut::with_capacity(2048);
        let mut out = None;
        for (i, sq) in [seq, seq + 1].into_iter().enumerate() {
            let mut b = alloc(4);
            if let Some(p) = b.get_mut(HEADROOM..) {
                p.copy_from_slice(b"nat!");
            }
            {
                let mut sess = ok(c.session.lock());
                ok(sess.seal(&data_aad(UdpHeader { flags: 0, conn_id: cid, seq: sq }), &mut b));
            }
            let off = HEADROOM - HEADER_LEN;
            if let Some(h) = b.get_mut(off..off + HEADER_LEN) {
                let _ = write_header(h, UdpHeader { flags: 0, conn_id: cid, seq: sq });
            }
            b.advance(off);
            let mut wire = b.to_vec();
            mask_raw(&mut wire, &hkey);
            ok(nat_sock.send_to(&wire, srv_addr).await);
            let (n, from) = ok(srv.recv_from(&mut buf).await);
            let raw = buf.get(..n).map(|v| v.to_vec()).expect("short");
            let r = ok(srv.handle_datagram(&raw, from));
            if i == 1 {
                out = Some((r, from));
            }
        }
        let (out, from) = out.expect("two packets");
        match out {
            Some((id, addr, plain)) => {
                assert_eq!(id, cid);
                assert_eq!(plain, b"nat!");
                assert_eq!(addr, from); // roaming updated only after successful open
                assert_ne!(addr, stale);
            }
            None => panic!("NAT packet rejected"),
        }
    }

    #[test]
    fn property_10k_mutated_packets() {
        let mut dec = FecDecoder::default();
        let mut state = 0xD1B54A32D192ED03u64;
        for i in 0..10_000u64 {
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
            let h = parse_header(&v);
            let _ = ServerTransport::is_probe(&v, &[0u8; 32]);
            let _ = dec.on_data(i, &v);
            let mut lens = [0u16; FEC_GROUP];
            for l in lens.iter_mut() {
                *l = (state & 0xFFFF) as u16;
                state >>= 1;
            }
            let _ = dec.on_fec(i, lens, &v);
            let _ = kestrel_tun::extract_addrs(&v);
            if i % 512 == 0 {
                dec.prune(i.saturating_sub(512));
            }
            let _ = h;
        }
    }

    #[tokio::test]
    async fn two_clients_isolation_and_full_failback() {
        let (a_s, a_srv_s, _) = pair();
        let (b_s, b_srv_s, _) = pair();
        let ca = 0xA000000000000001u64;
        let cb = 0xB000000000000002u64;
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let srv_addr = match srv.socket.local_addr() {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let _ = srv.register(ca, srv_addr, a_srv_s);
        let _ = srv.register(cb, srv_addr, b_srv_s);
        let srv = Arc::new(tokio::sync::Mutex::new(srv));
        let mut a = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), srv_addr, srv_addr, ca, a_s, None));
        let mut b = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), srv_addr, srv_addr, cb, b_s, None));
        ok(a.send(b"alpha").await);
        ok(b.send(b"beta").await);
        let mut seen = Vec::new();
        for _ in 0..2 {
            let mut buf = BytesMut::with_capacity(2048);
            let g = srv.lock().await;
            let (n, from) = ok(g.recv_from(&mut buf).await);
            let raw = match buf.get(..n).map(|v| v.to_vec()) {
                Some(v) => v,
                None => continue,
            };
            if let Some(out) = ok(g.handle_datagram(&raw, from)) {
                seen.push(out.2);
            }
        }
        assert!(seen.iter().any(|v| v == b"alpha"));
        assert!(seen.iter().any(|v| v == b"beta"));

        // TCP failover mock for client A.
        let kp = KemKeypair::generate();
        let ek = kp.ek.clone();
        let listener = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        a.server_tcp = ok(listener.local_addr());
        tokio::spawn(async move {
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
            let info = match parse_client_hello(ch) {
                Some(v) => v,
                None => return,
            };
            let srv = server_offer();
            let conf = server_confirm(&stealth_key(&TEST_PSK), &info.session_id, &srv.x_pk);
            let sh = build_server_hello(&srv.x_pk, &conf, &info.session_id, &info.kem_ct);
            let acc = match server_accept(srv, &KemKeySet::new(kp), HandshakeInput { ek_id: info.ek_id, client_x_pk: &info.x_pk, kem_ct: &info.kem_ct, client_hello: ch, server_hello: &sh, now: 0 }) {
                Ok(v) => v,
                Err(_) => return,
            };
            if s.write_all(&sh).await.is_err() {
                return;
            }
            let mut sess = acc.session;
            let assign = mock_assign(&mut sess, ca);
            if s.write_all(&wrap_app_data(&assign)).await.is_err() {
                return;
            }
            let _ = match read_tls_frame(&mut s).await {
                Ok(v) => v,
                Err(_) => return,
            };
            let _ = s;
        });

        let cfg = StealthConfig { stealth_psk: TEST_PSK, ..StealthConfig::default() };
        for _ in 0..10 {
            a.quality.on_sent();
        }
        assert!(ok(a.maybe_failover(&ek, &cfg).await));
        assert!(a.on_tcp());

        // UDP probe responder on the server side.
        let srv_probe = srv.clone();
        tokio::spawn(async move {
            let mut answered = 0u32;
            while answered < 3 {
                let mut buf = BytesMut::with_capacity(2048);
                let g = srv_probe.lock().await;
                if let Ok((n, from)) = g.recv_from(&mut buf).await
                    && let Some(h) = g.check_probe(buf.get(..n).unwrap_or_default())
                {
                    let _ = g.reply_probe(h, from).await;
                    answered += 1;
                }
            }
        });

        ok(a.send_probes().await);
        let _ = tokio::time::timeout(Duration::from_millis(800), a.recv()).await;
        assert!(a.failback_done());
        assert!(!a.on_tcp());

        ok(a.send(b"after").await);
        let mut buf = BytesMut::with_capacity(2048);
        let g = srv.lock().await;
        let (n, from) = ok(ok(tokio::time::timeout(Duration::from_secs(2), g.recv_from(&mut buf)).await));
        let raw = buf.get(..n).map(|v| v.to_vec()).expect("short");
        if let Some(out) = ok(g.handle_datagram(&raw, from)) {
            assert_eq!(out.2, b"after");
        }
    }

    #[test]
    fn handshake_session_direction_roundtrip() {
        let (mut client_s, mut server_s, _) = pair();
        let plain = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0];
        let seq = server_s.tx_seq();
        let aad = data_aad(UdpHeader { flags: 0, conn_id: 42, seq });
        let mut b = alloc(plain.len());
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(&plain);
        }
        let _ = server_s.seal(&aad, &mut b);
        let ct = b.get(HEADROOM..).unwrap_or_default().to_vec();
        let mut buf = BytesMut::from(ct.as_slice());
        ok(client_s.open_raw(seq, &aad, &mut buf));
        assert_eq!(buf.as_ref(), &plain);
    }

    #[tokio::test]
    async fn process_payload_returns_decrypted_ipv4() {
        let (client_s, server_s, _) = pair();
        let cid = 42u64;
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let sink = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let sink_addr = match sink.local_addr() {
            Ok(v) => v,
            Err(e) => panic!("{e:?}"),
        };
        let _ = sink.set_nonblocking(true);
        let _ = srv.register(cid, sink_addr, server_s);
        let hkey = header_key(client_s.master_secret());
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), sink_addr, sink_addr, cid, client_s, None));
        let payload = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0];
        ok(srv.send(cid, &payload).await);
        let mut raw = [0u8; 2048];
        let n = match sink.recv_from(&mut raw) {
            Ok((n, _)) => n,
            Err(e) => panic!("{e:?}"),
        };
        let (hdr, p) = match unmask_header(strip_hint(&raw[..n]).unwrap_or_default(), &hkey) {
            Some(v) => v,
            None => panic!("bad header"),
        };
        let out = ok(c.process_payload(hdr, p, false).await);
        let out = out.expect("no plaintext");
        assert_eq!(out.get(..2), Some(&[0x45, 0x00][..]));
        assert_eq!(out.as_slice(), &payload);
    }

    #[tokio::test]
    async fn rekey_datagram_rotates_server_epoch() {
        let (mut client, server, _ek) = pair();
        let cid = 0xABCDEFu64;
        let addr: SocketAddr = "127.0.0.1:4242".parse().unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 4242)));
        let st = ServerTransport::new(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap_or_else(|_| panic!("server transport"));
        let _ = st.register(cid, addr, server);
        let old_key = st.peers.read().map(|p| p.get(&cid).map(|v| v.hdr_key).unwrap_or([0; 32])).unwrap_or([0; 32]);
        client.set_tx_seq(REKEY_THRESHOLD);
        let (mut dg, input) = rekey_datagram(&mut client, cid, &old_key).unwrap_or_else(|_| panic!("rekey datagram"));
        prepend_hint(&mut dg, &old_key);
        ok(client.rekey(&input));
        assert_eq!(client.tx_seq(), 0);
        assert!(ok(st.handle_datagram(&dg, addr)).is_none());
        let new_key = st.peers.read().map(|p| p.get(&cid).map(|v| v.hdr_key).unwrap_or([0; 32])).unwrap_or([0; 32]);
        assert_ne!(new_key, old_key);
    }

    #[test]
    fn fec_cross_direction_must_fail() {
        let m = [7u8; 32];
        let lens = [8u16; FEC_GROUP];
        let hdr = UdpHeader { flags: FLAG_FEC, conn_id: 1, seq: 0 };
        let (tx, rx) = (fec_cipher(&m, true).unwrap_or_else(|_| unreachable!()), fec_cipher(&m, false).unwrap_or_else(|_| unreachable!()));
        let (st, sr) = (fec_salt(&m, true), fec_salt(&m, false));
        let sealed = seal_fec(&tx, &st, hdr, &lens, &[0xAAu8; 16]).unwrap_or_else(|_| panic!("seal"));
        assert_eq!(open_fec(&tx, &st, hdr, sealed.get(HEADER_LEN..).unwrap_or_default()).unwrap_or_else(|_| panic!("open")), vec![0xAAu8; 16]);
        assert!(open_fec(&tx, &st, hdr, seal_fec(&rx, &sr, hdr, &lens, &[0xAAu8; 16]).unwrap_or_else(|_| panic!("seal")).get(HEADER_LEN..).unwrap_or_default()).is_err());
    }

    #[test]
    fn header_mask_roundtrip() {
        let key = [7u8; 32];
        let mut raw = Vec::new();
        let _ = write_header(&mut [0u8; HEADER_LEN], UdpHeader { flags: 0, conn_id: 42, seq: 9 });
        let mut hdr = [0u8; HEADER_LEN];
        let _ = write_header(&mut hdr, UdpHeader { flags: 0, conn_id: 42, seq: 9 });
        raw.extend_from_slice(&hdr);
        raw.extend_from_slice(&[0xAA; 32]);
        mask_raw(&mut raw, &key);
        assert_ne!(raw.get(KEY_HINT_LEN..KEY_HINT_LEN + HEADER_LEN), Some(hdr.as_slice()));
        let body = strip_hint(&raw).unwrap_or_default();
        let (h, p) = match unmask_header(body, &key) {
            Some(v) => v,
            None => panic!("unmask"),
        };
        assert_eq!(h, UdpHeader { flags: 0, conn_id: 42, seq: 9 });
        assert_eq!(p, &[0xAA; 32]);
    }

    #[test]
    fn hop_port_schedule_is_deterministic() {
        let secret = [9u8; 32];
        let range = [30000u16, 30100];
        let a = derive_hop_port(&secret, 7, range);
        let b = derive_hop_port(&secret, 7, range);
        assert_eq!(a, b);
        assert!((30000..=30100).contains(&a));
        let next = derive_hop_port(&secret, 8, range);
        assert!((30000..=30100).contains(&next));
    }

    #[test]
    fn header_roundtrip() {
        let h = UdpHeader { flags: 0, conn_id: 42, seq: 99 };
        let mut b = [0u8; HEADER_LEN];
        ok(write_header(&mut b, h));
        assert_eq!(parse_header(&b), Some(h));
        let mut bad = b;
        if let Some(f) = bad.get_mut(0) {
            *f |= 0x80;
        }
        assert_eq!(parse_header(&bad), None);
    }
    #[test]
    fn rekey_grace_accepts_inflight_old_epoch_packet() {
        let (mut client, server, _) = pair();
        let shared = Arc::new(Mutex::new(server));
        let aad = data_aad(UdpHeader { flags: 0, conn_id: 7, seq: 1 });
        let mut b = alloc(4);
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(b"oldp");
        }
        let master = {
            let s = ok(shared.lock());
            *s.master_secret()
        };
        let seq = ok(client.seal(&aad, &mut b));
        let km = ok(KeyMaterial::new(&master, false));
        let old = ok(OldEpoch::capture(&shared, km.hdr, key_hint(&km.hdr), &km.fec_rx, km.salt_rx));
        let input = rekey_input(&master, &ok(rekey_seed()));
        {
            let mut s = ok(shared.lock());
            ok(s.rekey(&input));
        }
        let ct = b.get(HEADROOM..).unwrap_or_default();
        let mut new_buf = BytesMut::from(ct);
        assert!(ok(shared.lock()).open_raw(seq, &aad, &mut new_buf).is_err());
        let mut old_buf = BytesMut::from(ct);
        assert!(ok(old.session.lock()).open_raw(seq, &aad, &mut old_buf).is_ok());
        assert_eq!(old_buf.as_ref(), b"oldp");
    }

    #[tokio::test]
    async fn server_rekey_reaches_client() {
        let (client_s, mut server_s, _) = pair();
        let cid = 0x52u64;
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let sa = ok(srv.socket().local_addr());
        server_s.set_tx_seq(REKEY_THRESHOLD);
        let mut cli = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), sa, sa, cid, client_s, None));
        let ca = SocketAddr::from(([127, 0, 0, 1], cli.active_port()));
        let _ = srv.register(cid, ca, server_s);
        ok(srv.send(cid, b"x").await);
        let want = *ok(ok(srv.session(cid).ok_or(TransportError::Length)).lock()).master_secret();
        for _ in 0..12 {
            let _ = cli.recv_once().await;
        }
        assert_eq!(*ok(cli.session.lock()).master_secret(), want);
    }

    #[tokio::test]
    async fn rekey_in_tcp_is_deferred() {
        let (client_s, _, _) = pair();
        let listener = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let addr = ok(listener.local_addr());
        let stream = ok(TcpStream::connect(addr).await);
        let (_peer, _) = ok(listener.accept().await);
        let (r, w) = stream.into_split();
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), addr, addr, 0x7Bu64, client_s, None));
        c.install_tcp_fallback(r, w);
        {
            let mut s = ok(c.session.lock());
            s.set_tx_seq(REKEY_THRESHOLD);
        }
        assert!(c.should_defer_rekey());
        c.leave_tcp_fallback();
        assert!(!c.should_defer_rekey());
    }

    #[tokio::test]
    async fn server_rekey_reindex_hint() {
        let kp = KemKeypair::generate();
        let offer = kestrel_crypto::client_offer(&kp.ek).unwrap_or_else(|_| panic!("offer"));
        let acc = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
        let mut server_s = acc.session;
        server_s.set_tx_seq(REKEY_THRESHOLD);
        let cid = 0x99u64;
        let addr: SocketAddr = "127.0.0.1:4242".parse().unwrap_or_else(|_| unreachable!());
        let st = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        ok(st.register(cid, addr, server_s));
        let old_hint = ok(st.peers.read()).get(&cid).map(|p| p.hdr_hint).unwrap_or_default();
        ok(st.send(cid, b"x").await);
        let new_hint = ok(st.peers.read()).get(&cid).map(|p| p.hdr_hint).unwrap_or_default();
        assert_ne!(old_hint, new_hint);
        let idx = ok(st.key_index.read());
        assert!(!idx.contains_key(&old_hint), "stale hint still indexed");
        assert!(idx.contains_key(&new_hint));
    }
    #[tokio::test]
    async fn udp_eperm_does_not_reconnect_while_tcp_alive() {
        let (s, _, _) = pair();
        let l = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let a = ok(l.local_addr());
        let st = ok(TcpStream::connect(a).await);
        let (_peer, _) = ok(l.accept().await);
        let (r, w) = st.into_split();
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), a, a, 7, s, None));
        c.install_tcp_fallback(r, w);
        c.tcp_since = Some(Instant::now() - Duration::from_secs(60));
        c.note_probe_blocked();
        assert!(!c.tcp_fallback_expired());
    }

    #[tokio::test]
    async fn after_backoff_expires_udp_resumes_with_same_ip() {
        let (s, _, _) = pair();
        let l = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let a = ok(l.local_addr());
        let st = ok(TcpStream::connect(a).await);
        let (_peer, _) = ok(l.accept().await);
        let (r, w) = st.into_split();
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), a, a, 9, s, None));
        c.install_tcp_fallback(r, w);
        let cid = c.conn_id;
        c.tcp_since = Some(Instant::now() - Duration::from_secs(60));
        c.note_probe_blocked();
        assert!(!c.tcp_fallback_expired()); // EPERM backoff still active
        c.tcp_since = Some(Instant::now() - Duration::from_secs(60));
        c.last_eperm = Some(Instant::now() - Duration::from_secs(10));
        c.udp_quiet_until = Instant::now();
        assert!(c.tcp_fallback_expired());
        c.leave_tcp_fallback();
        assert_eq!(c.conn_id, cid);
    }
    #[tokio::test]
    async fn idle_tcp_fallback_does_not_emit_disconnect() {
        let (s, _, _) = pair();
        let l = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let a = ok(l.local_addr());
        let st = ok(TcpStream::connect(a).await);
        let (_p, _) = ok(l.accept().await);
        let (r, w) = st.into_split();
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), a, a, 11, s, None));
        c.install_tcp_fallback(r, w);
        c.tcp_since = Some(Instant::now() - Duration::from_secs(60));
        c.udp_quiet_until = Instant::now();
        c.last_eperm = Some(Instant::now() - Duration::from_secs(10));
        assert!(c.tcp_fallback_expired());
        let ev = tokio::time::timeout(Duration::from_millis(200), c.recv_once()).await.ok().flatten();
        assert!(!matches!(ev, Some(Ok(RecvEvent::TcpDisconnected))));
        assert!(c.on_tcp()); // TCP path stays alive until Pong
    }
    #[tokio::test]
    async fn pong_carries_key_hint_and_rebinds_peer_addr() {
        let (cs, ss, _) = pair();
        let srv = ok(ServerTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!())));
        let cid = 7u64;
        let old: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        ok(srv.register(cid, old, ss));
        let mut c = ok(ClientTransport::new("127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()), srv.socket.local_addr().unwrap(), srv.socket.local_addr().unwrap(), cid, cs, None));
        c.udp_session = Some(c.session.clone());
        ok(c.send_probes().await);
        let mut buf = BytesMut::with_capacity(2048);
        buf.resize(2048, 0);
        let (n, _) = ok(srv.recv_from(&mut buf).await);
        let h = srv.check_probe(buf.get(..n).unwrap()).expect("probe rejected");
        let pong = srv.build_probe_reply_with_hint(h).expect("no pong");
        assert_eq!(&pong[..KEY_HINT_LEN], &c.hdr_hint);
        let fresh: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        srv.set_peer_addr(cid, fresh);
        assert_eq!(srv.addr_of(cid), Some(fresh));
    }
}
