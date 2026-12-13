#![forbid(unsafe_code)]
//! Kestrel dual transport: QUIC-shaped UDP datagrams, XOR-FEC, token-bucket
//! pacer, port hopping, quality monitor and seamless TCP failover.
use bytes::{Buf, Bytes, BytesMut};
use ipnet::Ipv4Net;
use kestrel_crypto::{Cipher, HEADROOM, REKEY_MAGIC, Session, TAG_LEN, alloc, ct_eq, make_rekey_frame, open0, parse_rekey_frame, rekey_aad, seal};
use kestrel_stealth::{StealthConfig, build_client_hello, parse_client_hello, parse_server_hello, stealth_key, unwrap_app_data, verify_confirm, wrap_app_data};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant as EpochInstant;
use zeroize::{Zeroize, Zeroizing};

pub const HEADER_LEN: usize = 17;
/// Eight-byte cleartext key hint prepended to every UDP datagram.
pub const KEY_HINT_LEN: usize = 8;
pub const FEC_GROUP: usize = 8;
/// Independent caps on group metadata and retained FEC payload bytes per peer.
pub const MAX_FEC_GROUPS: usize = 16;
pub const MAX_FEC_BYTES_PER_PEER: usize = 256 * 1024;
const FLAG_FEC: u8 = 0x40;
pub const FLAG_PROBE: u8 = 0x20;
/// Masked datagram carrying an encrypted rekey seed (epoch change).
pub const FLAG_REKEY: u8 = 0x08;
pub const FLAG_REKEY_ACK: u8 = 0x09;
const PROBE_REPLY: u8 = 0x01;
const TCP_MAGIC: u8 = 0x18;
const MIGRATE_MAGIC: u8 = 0x4D;
const ASSIGN_MAGIC: u8 = 0x1A;
pub const UDP_BUFFER_LEN: usize = 2048;
const SOCK_BUF: usize = 4 * 1024 * 1024;
/// (socket, wire datagram, destination) triple returned by send preparation.
type PreparedSend = (Arc<UdpSocket>, Bytes, SocketAddr);
type ReceivedPackets = Vec<(u64, SocketAddr, Vec<u8>)>;
const HOP_INTERVAL: Duration = Duration::from_secs(45);
const SILENCE_LIMIT: Duration = Duration::from_secs(2);
static FEC_RECOVERED: AtomicU64 = AtomicU64::new(0);

/// Number of reconstructed packets that passed data AEAD in this process.
pub fn fec_recovered_total() -> u64 {
    FEC_RECOVERED.load(Ordering::Relaxed)
}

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
    out.get_mut(..HEADER_LEN).ok_or(TransportError::Length)?.copy_from_slice(&data_aad(h));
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
    out[0] = hdr.flags;
    out[1..9].copy_from_slice(&hdr.conn_id.to_be_bytes());
    out[9..17].copy_from_slice(&hdr.seq.to_be_bytes());
    out
}

/// Wire v4 binds both session ids and the new session's sequence number.
pub fn migrate_aad(old: u64, conn_id: u64, seq: u64) -> [u8; 24] {
    let mut out = [0; 24];
    for (slot, value) in out.as_chunks_mut::<8>().0.iter_mut().zip([old, conn_id, seq]) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
    out
}

pub fn migration_proof(master: &[u8; 32], old: u64, new: u64, seq: u64) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(master);
    h.update(b"Kestrel-v4/migrate");
    h.update(&migrate_aad(old, new, seq));
    let mut proof = [0; 16];
    proof.copy_from_slice(&h.finalize().as_bytes()[..16]);
    proof
}

/// Header-mask key derived from the session master.
pub fn header_key(master: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("Kestrel-v4/hdr", master)
}

/// Short public identifier of a session's header key, used for O(1) lookup.
pub fn key_hint(key: &[u8; 32]) -> [u8; KEY_HINT_LEN] {
    blake3::hash(key).as_bytes().first_chunk().copied().unwrap_or_default()
}

fn prepend_hint(datagram: &mut Vec<u8>, key: &[u8; 32]) {
    let hint = key_hint(key);
    let mut out = Vec::with_capacity(KEY_HINT_LEN + datagram.len());
    out.extend_from_slice(&hint);
    out.append(datagram);
    *datagram = out;
}

pub fn header_mask(key: &[u8; 32], ct: &[u8]) -> [u8; HEADER_LEN] {
    let mut h = blake3::Hasher::new();
    h.update(key);
    h.update(b"kestrel-hdr-mask");
    h.update(ct.get(..16).unwrap_or(ct));
    h.finalize().as_bytes().first_chunk().copied().unwrap_or_default()
}

pub fn apply_mask(hdr: &mut [u8], mask: &[u8; HEADER_LEN]) {
    for (b, m) in hdr.iter_mut().zip(mask.iter()) {
        *b ^= *m;
    }
}

fn mask_datagram(raw: &mut [u8], key: &[u8; 32]) -> Result<(), TransportError> {
    let (hdr, ct) = raw.split_at_mut_checked(HEADER_LEN).ok_or(TransportError::Length)?;
    apply_mask(hdr, &header_mask(key, ct));
    Ok(())
}

fn finish_udp(mut b: BytesMut, hdr: UdpHeader, key: &[u8; 32]) -> Result<BytesMut, TransportError> {
    let off = HEADROOM - HEADER_LEN - KEY_HINT_LEN;
    b.advance(off);
    let (hint, body) = b.split_at_mut_checked(KEY_HINT_LEN).ok_or(TransportError::Length)?;
    hint.copy_from_slice(&key_hint(key));
    write_header(body, hdr)?;
    mask_datagram(body, key)?;
    Ok(b)
}

fn seal_payload(s: &mut Session, aad: &[u8], plain: &[u8]) -> Result<(u64, BytesMut), TransportError> {
    let mut b = alloc(plain.len());
    b.get_mut(HEADROOM..).ok_or(TransportError::Length)?.copy_from_slice(plain);
    Ok((s.seal(aad, &mut b)?, b))
}

fn seal_udp(shared: &Mutex<Session>, flags: u8, conn_id: u64, plain: &[u8]) -> Result<(u64, BytesMut), TransportError> {
    let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
    let aad = data_aad(UdpHeader { flags, conn_id, seq: s.tx_seq() });
    seal_payload(&mut s, &aad, plain)
}

fn decrypt_data(session: &Mutex<Session>, h: UdpHeader, mut buf: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    let len = session.lock().map_err(|_| TransportError::Lock)?.open_slice(h.seq, &data_aad(UdpHeader { flags: 0, ..h }), &mut buf)?;
    buf.truncate(len);
    Ok(buf)
}

fn valid_probe(shared: &Mutex<Session>, h: UdpHeader, payload: &[u8]) -> bool {
    let Ok(mut tag) = <[u8; TAG_LEN]>::try_from(payload) else { return false };
    shared.lock().is_ok_and(|mut s| s.open_slice(h.seq, &data_aad(UdpHeader { flags: FLAG_PROBE, ..h }), &mut tag).is_ok())
}

pub fn seal_tcp(shared: &Mutex<Session>, plain: &[u8]) -> Result<(u64, BytesMut), TransportError> {
    let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
    let aad = s.tx_seq().to_be_bytes();
    let (seq, mut buf) = seal_payload(&mut s, &aad, plain)?;
    buf.advance(HEADROOM);
    Ok((seq, buf))
}

/// Wire v3: FEC packets carry an AEAD tag over `header || lens || xor`, so an
/// unauthenticated on-path packet can no longer poison a recovery group.
fn fec_cipher(master: &[u8; 32], initiator: bool) -> Result<Cipher, TransportError> {
    let ctx = if initiator { "Kestrel-v4/fec-c2s" } else { "Kestrel-v4/fec-s2c" };
    let key = blake3::derive_key(ctx, master);
    Ok(Cipher::new(&key)?)
}

fn fec_salt(master: &[u8; 32], initiator: bool) -> [u8; 16] {
    let ctx = if initiator { "Kestrel-v4/fec-salt-c2s" } else { "Kestrel-v4/fec-salt-s2c" };
    blake3::derive_key(ctx, master).first_chunk().copied().unwrap_or_default()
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

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.hdr.zeroize();
        self.salt_tx.zeroize();
        self.salt_rx.zeroize();
    }
}

/// Previous epoch, retained briefly so in-flight packets sealed before a rekey
/// can still be opened. Both the AEAD session and the FEC receive keys are kept.
pub struct OldEpoch {
    session: Arc<Mutex<Session>>,
    keys: KeyMaterial,
    until: EpochInstant,
    received: Option<(u64, [u8; 32])>,
    ignored: Option<(u64, [u8; 32])>,
}

impl OldEpoch {
    fn capture(session: &Mutex<Session>, keys: &KeyMaterial, overlap: Duration) -> Result<Self, TransportError> {
        let snap = session.lock().map_err(|_| TransportError::Lock)?.clone();
        Ok(Self { session: Arc::new(Mutex::new(snap)), keys: keys.clone(), until: EpochInstant::now() + overlap, received: None, ignored: None })
    }
    fn valid(&self) -> bool {
        EpochInstant::now() <= self.until
    }
}

struct PendingRekey {
    frame: Vec<u8>,
    started: EpochInstant,
    next: EpochInstant,
    retried: bool,
}

pub type EpochControl = (Vec<u8>, [u8; 32]);

/// Shared UDP/TCP epoch state. Always locked outside the peer registry write lock.
pub struct Epoch {
    keys: KeyMaterial,
    old: Option<OldEpoch>,
    pending: Option<PendingRekey>,
    rtt: Duration,
}
impl Epoch {
    fn unmask<'a>(&self, raw: &'a [u8]) -> Option<(UdpHeader, &'a [u8], bool)> {
        let (hint, body) = raw.split_at_checked(KEY_HINT_LEN)?;
        let old = hint != key_hint(&self.keys.hdr);
        let keys = if old { &self.old.as_ref().filter(|o| o.valid() && hint == key_hint(&o.keys.hdr))?.keys } else { &self.keys };
        let (h, ct) = unmask_header(body, &keys.hdr)?;
        Some((h, ct, old))
    }
    pub fn new(s: &Session) -> Result<Self, TransportError> {
        Ok(Self { keys: KeyMaterial::new(s.master_secret(), s.is_initiator())?, old: None, pending: None, rtt: Duration::from_millis(50) })
    }
    fn interval(&self) -> Duration {
        (self.rtt * 2).clamp(Duration::from_millis(100), Duration::from_secs(2))
    }
    fn overlap(&self) -> Duration {
        (self.interval() * 16).clamp(Duration::from_secs(3), Duration::from_secs(30))
    }
    fn rotate(&mut self, shared: &Mutex<Session>, input: &[u8; 32]) -> Result<(), TransportError> {
        let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
        s.rekey(input)?;
        self.keys = KeyMaterial::new(s.master_secret(), s.is_initiator())?;
        Ok(())
    }
    pub fn poll(&mut self, shared: &Mutex<Session>, cid: u64) -> Result<Option<EpochControl>, TransportError> {
        if self.old.as_ref().is_some_and(|o| !o.valid()) {
            self.old = None;
        }
        if self.pending.is_some() && self.old.is_none() {
            return Err(TransportError::Timeout);
        }
        if self.pending.is_none() && self.old.is_none() && shared.lock().map_err(|_| TransportError::Lock)?.needs_rekey() {
            let (frame, input) = make_rekey_frame(&mut *shared.lock().map_err(|_| TransportError::Lock)?, cid)?;
            self.old = Some(OldEpoch::capture(shared, &self.keys, self.overlap())?);
            self.rotate(shared, &Zeroizing::new(input))?;
            let now = EpochInstant::now();
            self.pending = Some(PendingRekey { frame, started: now, next: now, retried: false });
        }
        let interval = self.interval();
        if let Some(p) = self.pending.as_mut().filter(|p| EpochInstant::now() >= p.next) {
            p.retried |= p.next > p.started;
            p.next = EpochInstant::now() + interval;
            return Ok(Some((p.frame.clone(), self.old.as_ref().ok_or(TransportError::Format)?.keys.hdr)));
        }
        Ok(None)
    }
    pub fn control(&mut self, shared: &Mutex<Session>, h: UdpHeader, ct: &[u8], old: bool) -> Result<Option<Vec<u8>>, TransportError> {
        if h.flags == FLAG_REKEY_ACK {
            let epoch_seq = u64::from_be_bytes(ct.get(..8).and_then(|b| b.try_into().ok()).ok_or(TransportError::Length)?);
            let mut tag = BytesMut::from(ct.get(8..).ok_or(TransportError::Length)?);
            shared.lock().map_err(|_| TransportError::Lock)?.open_raw(h.seq, &rekey_aad(h.conn_id, epoch_seq), &mut tag)?;
            if !tag.is_empty() || self.pending.as_ref().is_some_and(|p| p.frame.get(11..19) != Some(epoch_seq.to_be_bytes().as_slice())) {
                return Err(TransportError::Format);
            }
            if let Some(p) = self.pending.take().filter(|p| !p.retried) {
                self.rtt = (self.rtt * 3 + p.started.elapsed()) / 4;
            }
            return Ok(None);
        }
        let digest = *blake3::hash(ct).as_bytes();
        if self.old.as_ref().is_some_and(|o| o.valid() && o.ignored == Some((h.seq, digest))) {
            return Ok(None);
        }
        let duplicate = self.old.as_ref().is_some_and(|o| o.valid() && o.received == Some((h.seq, digest)));
        if !duplicate {
            let current = if old { Err(kestrel_crypto::CryptoError::Replay) } else { parse_rekey_frame(h.conn_id, h.seq, ct, &mut *shared.lock().map_err(|_| TransportError::Lock)?) };
            let (input, previous) = match current {
                Ok(input) => (input, false),
                Err(e) => {
                    let Some(o) = self.old.as_ref().filter(|o| o.valid()) else { return Err(e.into()) };
                    let input = Zeroizing::new(parse_rekey_frame(h.conn_id, h.seq, ct, &mut *o.session.lock().map_err(|_| TransportError::Lock)?)?);
                    if shared.lock().map_err(|_| TransportError::Lock)?.is_initiator() {
                        if let Some(o) = self.old.as_mut() {
                            o.ignored = Some((h.seq, digest));
                        }
                        return Ok(None);
                    } // Client proposal wins collisions.
                    (*input, true)
                }
            };
            let input = Zeroizing::new(input);
            if !previous {
                self.old = Some(OldEpoch::capture(shared, &self.keys, self.overlap())?);
            }
            self.rotate(shared, &input)?;
            self.pending = None;
            if let Some(o) = self.old.as_mut() {
                o.received = Some((h.seq, digest));
            }
        }
        let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
        let (seq, b) = seal_payload(&mut s, &rekey_aad(h.conn_id, h.seq), &[])?;
        let mut ct = h.seq.to_be_bytes().to_vec();
        ct.extend_from_slice(b.get(HEADROOM..).ok_or(TransportError::Length)?);
        Ok(Some(tcp_frame(FLAG_REKEY_ACK, h.conn_id, seq, &ct)?))
    }
}

fn open_epoch(shared: &Mutex<Session>, epoch: &Epoch, seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), TransportError> {
    // Replay rejection and both AEAD tag checks leave the ciphertext intact.
    match shared.lock().map_err(|_| TransportError::Lock)?.open_raw(seq, aad, buf) {
        Ok(()) => Ok(()),
        Err(e) => {
            let Some(old) = epoch.old.as_ref().filter(|o| o.valid()) else { return Err(e.into()) };
            Ok(old.session.lock().map_err(|_| TransportError::Lock)?.open_raw(seq, aad, buf)?)
        }
    }
}

fn fec_aad(hdr: UdpHeader, lens: &[u16; FEC_GROUP]) -> [u8; HEADER_LEN + 16] {
    let mut aad = [0u8; HEADER_LEN + 16];
    aad[..HEADER_LEN].copy_from_slice(&data_aad(hdr));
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
    out.extend_from_slice(&data_aad(hdr));
    for l in lens {
        out.extend_from_slice(&l.to_be_bytes());
    }
    out.extend_from_slice(ct);
    Ok(out)
}

fn open_fec(cipher: &Cipher, salt: &[u8; 16], hdr: UdpHeader, payload: &[u8]) -> Result<([u16; FEC_GROUP], Vec<u8>), TransportError> {
    let lens = parse_lens(payload, 0)?;
    let mut b = BytesMut::from(payload.get(16..).ok_or(TransportError::Length)?);
    open0(cipher, salt, hdr.seq, &fec_aad(hdr, &lens), &mut b)?;
    Ok((lens, b.into()))
}

fn control_datagram(frame: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, TransportError> {
    let (h, ct) = frame_parts(frame).ok_or(TransportError::Format)?;
    let mut out = data_aad(h).to_vec();
    out.extend_from_slice(ct);
    mask_datagram(&mut out, key)?;
    prepend_hint(&mut out, key);
    Ok(out)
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
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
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
    mask_datagram(&mut sealed, key)?;
    prepend_hint(&mut sealed, key);
    Ok(sealed)
}

fn xor_into(out: &mut [u8], input: &[u8]) {
    for (dst, src) in out.iter_mut().zip(input) {
        *dst ^= *src;
    }
}

/// XOR-FEC encoder: 8 sequence-aligned data packets -> 1 recovery packet.
#[derive(Default)]
pub struct FecEncoder {
    base: Option<u64>,
    slots: [Option<Vec<u8>>; FEC_GROUP],
}

impl FecEncoder {
    pub fn push(&mut self, seq: u64, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() > UDP_BUFFER_LEN {
            return None;
        }
        let base = FecDecoder::base(seq);
        if self.base != Some(base) {
            self.slots = Default::default();
            self.base = Some(base);
        }
        self.slots[FecDecoder::slot(seq)] = Some(payload.to_vec());
        if self.slots.iter().any(Option::is_none) {
            return None;
        }
        let lens = std::array::from_fn(|i| self.slots[i].as_ref().map_or(0, Vec::len) as u16);
        let aad = fec_aad(UdpHeader { flags: FLAG_FEC, conn_id: 0, seq: base }, &lens);
        let mut out = vec![0; aad.len() + usize::from(lens.iter().copied().max()?)];
        let (head, xor) = out.split_at_mut(aad.len());
        head.copy_from_slice(&aad);
        for slot in std::mem::take(&mut self.slots).iter().flatten() {
            xor_into(xor, slot);
        }
        Some(out)
    }
}

#[derive(Default)]
struct FecGroup {
    slots: [Option<Vec<u8>>; FEC_GROUP],
    parity: Option<([u16; FEC_GROUP], Vec<u8>)>,
}
impl FecGroup {
    fn bytes(&self) -> usize {
        self.slots.iter().flatten().map(Vec::capacity).sum::<usize>() + self.parity.as_ref().map_or(0, |(_, xor)| xor.capacity())
    }
    fn recover(&self, base: u64) -> Option<(u64, Vec<u8>)> {
        let (lens, xor) = self.parity.as_ref()?;
        let mut missing = self.slots.iter().enumerate().filter(|(_, slot)| slot.is_none());
        let (idx, _) = missing.next()?;
        if missing.next().is_some() {
            return None;
        }
        let mut out = vec![0; usize::from(lens[idx])];
        xor_into(&mut out, xor);
        for slot in self.slots.iter().flatten() {
            xor_into(&mut out, slot);
        }
        Some((base.checked_add(idx as u64)?, out))
    }
}

/// XOR-FEC decoder with a small jitter window.
#[derive(Default)]
pub struct FecDecoder {
    groups: HashMap<u64, FecGroup>,
    order: VecDeque<u64>,
    completed: HashSet<u64>,
    bytes: usize,
}

impl FecDecoder {
    fn slot(seq: u64) -> usize {
        (seq % FEC_GROUP as u64) as usize
    }
    fn base(seq: u64) -> u64 {
        seq - Self::slot(seq) as u64
    }
    pub fn len(&self) -> usize {
        self.groups.len()
    }
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.bytes
    }

    fn reserve(&mut self, base: u64, old_bytes: usize, new_bytes: usize) -> &mut FecGroup {
        self.order.retain(|b| *b != base);
        self.order.push_back(base);
        while self.order.len() > MAX_FEC_GROUPS || self.bytes - old_bytes + new_bytes > MAX_FEC_BYTES_PER_PEER {
            let at = if self.order.len() > MAX_FEC_GROUPS { 0 } else { self.order.iter().position(|b| !self.completed.contains(b)).unwrap_or(0) };
            if let Some(old) = self.order.remove(at) {
                self.release(old);
                self.completed.remove(&old);
            }
        }
        self.bytes = self.bytes - old_bytes + new_bytes;
        self.groups.entry(base).or_default()
    }

    fn release(&mut self, base: u64) -> bool {
        if let Some(group) = self.groups.remove(&base) {
            self.bytes -= group.bytes();
            return true;
        }
        false
    }

    pub fn on_data(&mut self, seq: u64, payload: &[u8]) -> Option<(u64, Vec<u8>)> {
        let base = Self::base(seq);
        if payload.len() > UDP_BUFFER_LEN || self.completed.contains(&base) {
            return None;
        }
        let slot = Self::slot(seq);
        let old = self.groups.get(&base).and_then(|g| g.slots[slot].as_ref()).map_or(0, Vec::capacity);
        let group = self.reserve(base, old, payload.len());
        group.slots[slot] = Some(payload.to_vec());
        group.recover(base)
    }

    pub fn on_fec(&mut self, base: u64, lens: [u16; FEC_GROUP], xor: &[u8]) -> Option<(u64, Vec<u8>)> {
        self.store_fec(base, lens, Cow::Borrowed(xor))
    }

    fn store_fec(&mut self, base: u64, lens: [u16; FEC_GROUP], xor: Cow<'_, [u8]>) -> Option<(u64, Vec<u8>)> {
        if xor.len() > UDP_BUFFER_LEN || lens.iter().any(|l| usize::from(*l) > UDP_BUFFER_LEN) || self.completed.contains(&base) {
            return None;
        }
        let old = self.groups.get(&base).and_then(|g| g.parity.as_ref()).map_or(0, |(_, xor)| xor.capacity());
        let xor = xor.into_owned();
        let group = self.reserve(base, old, xor.capacity());
        group.parity = Some((lens, xor));
        group.recover(base)
    }

    /// Called only after the reconstructed packet passed AEAD verification.
    pub fn confirm(&mut self, base: u64) {
        if self.release(base) {
            self.completed.insert(base);
        }
    }

    pub fn prune(&mut self, before: u64) {
        self.groups.retain(|k, _| *k >= before);
        self.bytes = self.groups.values().map(FecGroup::bytes).sum();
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
        // Token bucket consume with the BBR-modulated rate.
        loop {
            let delay = {
                let Ok(mut g) = self.inner.lock() else { return };
                let gain = [1.25f64, 0.75, 1.0][g.4 as usize % 3];
                let rate = (g.2 * gain).min(self.cap.unwrap_or(f64::INFINITY) * 125_000.0).max(1_000.0);
                let now = Instant::now();
                g.0 = (g.0 + now.duration_since(g.1).as_secs_f64() * rate).min((rate * 0.05).max(bytes as f64));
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

/// Estimate inbound loss from authenticated sequence gaps after giving FEC and
/// reordering time to settle. Outbound IP packets imply no inbound IP replies;
/// only a probe makes silence evidence of a broken round trip.
pub struct QualityMonitor {
    window: Instant,
    first: Option<u64>,
    high: u64,
    seen: u64,
    waiting: Option<Instant>,
    probe: Option<Instant>,
    next_probe: Instant,
    blocked: bool,
}
impl Default for QualityMonitor {
    fn default() -> Self {
        let now = Instant::now();
        Self { window: now, first: None, high: 0, seen: 0, waiting: None, probe: None, next_probe: now, blocked: false }
    }
}
impl QualityMonitor {
    pub fn on_sent(&mut self) {
        self.waiting.get_or_insert_with(Instant::now);
    }
    /// A received packet proves liveness independently of the traffic ratio.
    pub fn on_recv(&mut self) {
        self.waiting = None;
        self.probe = None;
    }
    /// Supply each authenticated current-epoch data sequence at most once.
    pub fn on_sequence(&mut self, seq: u64) {
        if self.first.is_none() || self.window.elapsed() >= SILENCE_LIMIT * 2 {
            self.window = Instant::now();
            (self.first, self.high, self.seen) = (Some(seq), seq, 0);
        }
        if self.first.is_some_and(|first| seq >= first) {
            self.high = self.high.max(seq);
            self.seen += 1;
        }
        self.on_recv();
    }
    fn start_probe(&mut self) -> bool {
        let now = Instant::now();
        if now < self.next_probe || self.probe.is_some() || self.waiting.is_none_or(|t| t.elapsed() < Duration::from_secs(1)) {
            return false;
        }
        // One burst fits the Wire v4 server's four replies per 30 s quota.
        self.next_probe = now + Duration::from_secs(31);
        self.probe = Some(now);
        true
    }
    pub fn reset(&mut self) {
        *self = Self { next_probe: self.next_probe, ..Self::default() };
    }
    /// EPERM from send_to means the datagram was dropped by the local firewall:
    /// degrade immediately instead of waiting for the 2 s loss window.
    pub fn note_blocked(&mut self) {
        self.blocked = true;
    }
    pub fn degraded(&self) -> bool {
        self.blocked || self.probe.is_some_and(|t| t.elapsed() >= SILENCE_LIMIT) || self.loss_ratio() > 0.20
    }
    pub fn loss_ratio(&self) -> f64 {
        let Some(first) = self.first.filter(|_| (SILENCE_LIMIT..SILENCE_LIMIT * 2).contains(&self.window.elapsed())) else { return 0.0 };
        let span = (self.high - first).saturating_add(1);
        span.saturating_sub(self.seen).saturating_sub(FEC_GROUP as u64) as f64 / span as f64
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
        if count == 0 || (bind.port() != 0 && count > usize::from(u16::MAX - bind.port()) + 1) {
            return Err(TransportError::Length);
        }
        let mut socks = Vec::with_capacity(count);
        for i in 0..count {
            let s = socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            s.set_recv_buffer_size(SOCK_BUF)?;
            s.set_send_buffer_size(SOCK_BUF)?;
            let port = if bind.port() == 0 { 0 } else { bind.port().checked_add(u16::try_from(i).map_err(|_| TransportError::Length)?).ok_or(TransportError::Length)? };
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
        let Some(cell) = self.socks.get(i) else { return false };
        let Ok(mut g) = cell.write() else { return false };
        *g = Arc::new(sock);
        true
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
    pub ciphertext: BytesMut,
}
pub enum TcpMsg {
    Frame(TcpFrame),
    Migration(u64, u64, u64, BytesMut),
    Control(UdpHeader, BytesMut),
}

pub fn frame_parts(frame: &[u8]) -> Option<(UdpHeader, &[u8])> {
    let flags = match *frame.first()? {
        REKEY_MAGIC => FLAG_REKEY,
        v => v,
    };
    let conn_id = u64::from_be_bytes(frame.get(1..9)?.try_into().ok()?);
    let len = u16_at(frame, 9)? as usize;
    let seq = u64::from_be_bytes(frame.get(11..19)?.try_into().ok()?);
    (frame.len() == 19 + len).then_some((UdpHeader { flags, conn_id, seq }, frame.get(19..)?))
}

fn tcp_frame(magic: u8, cid: u64, seq: u64, ct: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::with_capacity(19 + ct.len());
    out.push(magic);
    out.extend_from_slice(&cid.to_be_bytes());
    out.extend_from_slice(&u16::try_from(ct.len()).map_err(|_| TransportError::Length)?.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(ct);
    Ok(out)
}

/// Result of one bounded receive poll. `TcpDisconnected` is the explicit exit
/// from TCP_FALLBACK when the stream ends or the fallback deadline expires.
#[derive(Debug, PartialEq, Eq)]
pub enum RecvEvent {
    Data(Vec<u8>),
    Pong,
    TcpDisconnected,
}

/// Waiting for an input is cancellation-safe. Once selected, finish processing
/// the whole message (including any control writes) outside `select!`.
pub enum Incoming<'a> {
    Udp(&'a [u8]),
    Tcp(Option<TcpMsg>),
    Pending,
}

pub async fn read_record<R: AsyncReadExt + Unpin>(r: &mut R, kind: u8, timeout: Duration) -> Result<BytesMut, TransportError> {
    let mut head = [0; 5];
    tokio::time::timeout(timeout, r.read_exact(&mut head)).await.map_err(|_| TransportError::Timeout)??;
    let n = usize::from(u16::from_be_bytes([head[3], head[4]]));
    if head[0] != kind || n > 16_384 {
        return Err(TransportError::Length);
    }
    let mut record = BytesMut::zeroed(5 + n);
    record[..5].copy_from_slice(&head);
    tokio::time::timeout(timeout, r.read_exact(&mut record[5..])).await.map_err(|_| TransportError::Timeout)??;
    Ok(record)
}

pub async fn client_handshake(stream: &mut TcpStream, server_ek: &[u8], cfg: &StealthConfig, timeout: Duration) -> Result<Session, TransportError> {
    let (ch, offer) = build_client_hello(server_ek, cfg, kestrel_stealth_now())?;
    tokio::time::timeout(timeout, stream.write_all(&ch)).await.map_err(|_| TransportError::Timeout)??;
    let sh = read_record(stream, 0x16, timeout).await?;
    let hello = parse_server_hello(&sh).ok_or(TransportError::Format)?;
    let ch_info = parse_client_hello(&ch).ok_or(TransportError::Format)?;
    if !verify_confirm(&stealth_key(&cfg.stealth_psk), &ch_info.session_id, &hello.x_pk, &hello.confirm) || hello.kem_ct != offer.kem_ct {
        return Err(TransportError::Format);
    }
    Ok(kestrel_crypto::client_finish(offer, &hello.x_pk, &ch, &sh)?)
}

pub fn valid_tunnel_ip(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    [a, b, c] == [10, 0, 0] && (2..=254).contains(&d)
}

pub fn valid_tunnel_ip6(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    s[..7] == [0xfd00, 0x6b65, 0x7374, 0, 0, 0, 0] && s[7] != 0
}

pub fn open_assignment(ct: &mut [u8], cid: u64, session: &mut Session) -> Result<(std::net::Ipv4Addr, std::net::Ipv6Addr), TransportError> {
    open_assignment_in(ct, cid, session, None)
}
fn open_assignment_in(ct: &mut [u8], cid: u64, session: &mut Session, net: Option<Ipv4Net>) -> Result<(std::net::Ipv4Addr, std::net::Ipv6Addr), TransportError> {
    let len = session.open_slice(0, &cid.to_be_bytes(), ct)?;
    let (v4, rest) = ct[..len].split_first_chunk::<4>().ok_or(TransportError::Length)?;
    let v6 = rest.first_chunk::<16>().ok_or(TransportError::Length)?;
    let (ip4, ip6) = ((*v4).into(), (*v6).into());
    let valid = net.map_or_else(|| valid_tunnel_ip(ip4), |n| n.contains(&ip4) && ip4 != n.network() && ip4 != n.broadcast());
    if !valid || !valid_tunnel_ip6(ip6) {
        return Err(TransportError::Format);
    }
    Ok((ip4, ip6))
}

pub async fn read_assignment<R: AsyncReadExt + Unpin>(r: &mut R, session: &mut Session, timeout: Duration) -> Result<(u64, std::net::Ipv4Addr, std::net::Ipv6Addr), TransportError> {
    read_assignment_in(r, session, timeout, None).await
}
pub async fn read_assignment_in<R: AsyncReadExt + Unpin>(
    r: &mut R,
    session: &mut Session,
    timeout: Duration,
    net: Option<Ipv4Net>,
) -> Result<(u64, std::net::Ipv4Addr, std::net::Ipv6Addr), TransportError> {
    let mut record = read_record(r, 0x17, timeout).await?;
    let frame = unwrap_app_data(&record).ok_or(TransportError::Format)?;
    if frame.first().copied() != Some(ASSIGN_MAGIC) {
        return Err(TransportError::Format);
    }
    let cid = u64::from_be_bytes(*frame.get(1..).and_then(|b| b.first_chunk()).ok_or(TransportError::Length)?);
    let len = usize::from(u16_at(frame, 9).ok_or(TransportError::Length)?);
    frame.get(11..11 + len).ok_or(TransportError::Length)?;
    let (ip4, ip6) = open_assignment_in(&mut record[18..18 + len], cid, session, net)?;
    Ok((cid, ip4, ip6))
}

/// The queue owns one TLS record allocation. Advance past the borrowed headers
/// and discard padding without allocating another frame or ciphertext buffer.
pub fn parse_tcp_message(mut record: BytesMut) -> Option<TcpMsg> {
    let (h, ct) = frame_parts(unwrap_app_data(&record)?)?;
    let len = ct.len();
    record.advance(7 + 19);
    record.truncate(len);
    Some(match h.flags {
        MIGRATE_MAGIC if len >= 8 => TcpMsg::Migration(record.get_u64(), h.conn_id, h.seq, record),
        TCP_MAGIC => TcpMsg::Frame(TcpFrame { conn_id: h.conn_id, seq: h.seq, ciphertext: record }),
        FLAG_REKEY | FLAG_REKEY_ACK => TcpMsg::Control(h, record),
        _ => return None,
    })
}

pub fn spawn_tcp_reader(r: tokio::net::tcp::OwnedReadHalf) -> mpsc::Receiver<TcpMsg> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut r = r;
        while let Ok(record) = read_record(&mut r, 0x17, Duration::from_secs(180)).await {
            let Some(msg) = parse_tcp_message(record) else { break };
            if tx.send(msg).await.is_err() {
                break;
            }
        }
    });
    rx
}

async fn write_tcp_hdr<W: AsyncWriteExt + Unpin>(w: &mut W, magic: u8, conn_id: u64, seq: u64, ct: &[u8]) -> Result<(), TransportError> {
    write_control(w, &tcp_frame(magic, conn_id, seq, ct)?).await
}

pub async fn write_control<W: AsyncWriteExt + Unpin>(w: &mut W, frame: &[u8]) -> Result<(), TransportError> {
    w.write_all(&wrap_app_data(frame)?).await?;
    Ok(())
}

pub async fn write_tcp_frame<W: AsyncWriteExt + Unpin>(w: &mut W, conn_id: u64, seq: u64, ct: &[u8]) -> Result<(), TransportError> {
    write_tcp_hdr(w, TCP_MAGIC, conn_id, seq, ct).await
}

/// Migration frame uses the SAME 19-byte frame header as data; previously it
/// used 11 bytes and desynchronized spawn_tcp_reader.
pub async fn write_migration_frame<W: AsyncWriteExt + Unpin>(w: &mut W, old: u64, conn_id: u64, seq: u64, ct: &[u8]) -> Result<(), TransportError> {
    write_tcp_hdr(w, MIGRATE_MAGIC, conn_id, seq, &[old.to_be_bytes().as_slice(), ct].concat()).await
}

// Own the unsplit stream until the whole migration is written: cancellation,
// errors and timeouts drop both directions instead of retaining a partial frame.
async fn finish_failover<W: AsyncWriteExt + Unpin>(mut stream: W, old: u64, cid: u64, seq: u64, ct: &[u8]) -> Result<W, TransportError> {
    tokio::time::timeout(Duration::from_secs(8), write_migration_frame(&mut stream, old, cid, seq, ct)).await.map_err(|_| TransportError::Timeout)??;
    Ok(stream)
}

pub struct ClientTransport {
    pub conn_id: u64,
    pub tunnel_cidr: Option<Ipv4Net>,
    server_udp: SocketAddr,
    server_tcp: SocketAddr,
    hopper: PortHopper,
    session: Arc<Mutex<Session>>,
    udp_session: Option<Arc<Mutex<Session>>>,
    fec_enc: FecEncoder,
    fec_dec: FecDecoder,
    epoch: Epoch,
    udp_epoch: Option<Epoch>,
    pacer: Pacer,
    sample_started: Instant,
    sample_bytes: usize,
    quality: QualityMonitor,
    tcp_write: Option<tokio::net::tcp::OwnedWriteHalf>,
    tcp_rx: Option<mpsc::Receiver<TcpMsg>>,
    tcp_since: Option<Instant>,
    pending_data: Option<Vec<u8>>,
    udp_blocked: bool,
    /// Suppress UDP sends until the kernel has cleared its cached ICMP/EPERM
    /// route state after a transport switch.
    udp_quiet_until: Instant,
    last_eperm: Option<Instant>,
    udp_conn_id: u64,
    hop_base: SocketAddr,
    last_data_sent: Instant,
    junk_sent: bool,
    verbose: bool,
}

impl ClientTransport {
    pub fn new(bind: SocketAddr, server_udp: SocketAddr, server_tcp: SocketAddr, conn_id: u64, session: Session, mbps: Option<f64>) -> Result<Self, TransportError> {
        let bind = if bind.ip().is_unspecified() && server_udp.is_ipv6() { SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), bind.port()) } else { bind };
        let hopper = PortHopper::new(bind, 4)?;
        let epoch = Epoch::new(&session)?;
        Ok(Self {
            conn_id,
            tunnel_cidr: None,
            server_udp,
            server_tcp,
            hopper,
            session: Arc::new(Mutex::new(session)),
            udp_session: None,
            fec_enc: FecEncoder::default(),
            fec_dec: FecDecoder::default(),
            epoch,
            udp_epoch: None,
            pacer: Pacer::new(mbps),
            sample_started: Instant::now(),
            sample_bytes: 0,
            quality: QualityMonitor::default(),
            tcp_write: None,
            tcp_rx: None,
            tcp_since: None,
            pending_data: None,
            udp_blocked: false,
            udp_quiet_until: Instant::now(),
            last_eperm: None,
            udp_conn_id: conn_id,
            hop_base: server_udp,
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
        let bind = SocketAddr::new(if self.server_udp.is_ipv6() { std::net::Ipv6Addr::UNSPECIFIED.into() } else { std::net::Ipv4Addr::UNSPECIFIED.into() }, 0);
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
        if self.verbose && self.on_tcp() {
            eprintln!("switching state TCP_FALLBACK -> UDP_ACTIVE");
        }
        if let Some(udps) = self.udp_session.take() {
            self.session = udps;
            self.conn_id = self.udp_conn_id;
        }
        if let Some(epoch) = self.udp_epoch.take() {
            self.epoch = epoch;
        }
        self.tcp_write = None;
        self.tcp_rx = None;
        self.tcp_since = None;
        self.udp_blocked = false;
        // Sequence spaces differ between the TCP and UDP sessions: never carry
        // a half-built FEC group across the failover boundary.
        self.fec_enc = FecEncoder::default();
        self.fec_dec = FecDecoder::default();
        self.pending_data = None;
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
    /// Record a request with an explicit expectation of a reply.
    pub fn note_sent(&mut self) {
        self.quality.probe.get_or_insert_with(Instant::now);
    }
    /// Refresh the server-side peer TTL after 60 s without outbound data.
    /// An empty datagram still goes through AEAD; on TCP it is an empty frame,
    /// on UDP an empty datagram. Either proves the peer is still alive.
    pub async fn maybe_keepalive(&mut self) -> Result<(), TransportError> {
        if self.last_data_sent.elapsed() < Duration::from_secs(60) {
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

    pub async fn maybe_rekey_send(&mut self) -> Result<(), TransportError> {
        if let (Some(epoch), Some(shared)) = (self.udp_epoch.as_mut(), self.udp_session.as_ref())
            && let Some((frame, key)) = epoch.poll(shared, self.udp_conn_id)?
        {
            let dg = control_datagram(&frame, &key)?;
            self.hopper.load(0).ok_or(TransportError::Length)?.send_to(&dg, self.server_udp).await?;
        }
        if let Some((frame, key)) = self.epoch.poll(&self.session, self.conn_id)? {
            self.send_control(&frame, &key).await?;
            self.fec_enc = FecEncoder::default();
            self.fec_dec = FecDecoder::default();
            self.quality.reset();
        }
        Ok(())
    }

    async fn send_control(&mut self, frame: &[u8], key: &[u8; 32]) -> Result<(), TransportError> {
        if let Some(w) = self.tcp_write.as_mut() {
            tokio::time::timeout(Duration::from_secs(5), write_control(w, frame)).await.map_err(|_| TransportError::Timeout)??;
        } else {
            let dg = control_datagram(frame, key)?;
            self.hopper.load(0).ok_or(TransportError::Length)?.send_to(&dg, self.server_udp).await?;
        }
        Ok(())
    }

    /// In TCP fallback the probe timer owns rebind/retry. Sleeping here on an
    /// EPERM would stall the live TCP stream for the whole backoff.
    async fn send_udp_rebind(&mut self, wire: &[u8], dest: SocketAddr) -> Result<(), TransportError> {
        // After a transport switch give the kernel time to drop the cached
        // ICMP/EPERM route entry before touching UDP again.
        let quiet = self.udp_quiet_until.saturating_duration_since(Instant::now());
        if !quiet.is_zero() {
            tokio::time::sleep(quiet).await;
        }
        let sock = self.hopper.load(0).ok_or(TransportError::Length)?;
        if let Err(e) = sock.send_to(wire, dest).await {
            self.quality.note_blocked();
            self.udp_blocked = true;
            self.last_eperm = Some(Instant::now());
            return Err(e.into());
        }
        self.last_eperm = None;
        self.quality.blocked = false;
        self.udp_blocked = false;
        Ok(())
    }

    pub async fn send(&mut self, plain: &[u8]) -> Result<(), TransportError> {
        self.maybe_rekey_send().await?;
        self.last_data_sent = Instant::now();
        if let Some(w) = self.tcp_write.as_mut() {
            let (seq, ct) = seal_tcp(&self.session, plain)?;
            let result = tokio::time::timeout(Duration::from_secs(5), write_tcp_frame(w, self.conn_id, seq, &ct)).await.unwrap_or(Err(TransportError::Timeout));
            if result.is_err() {
                self.leave_tcp_fallback();
            }
            return result;
        }

        // The primary socket is resolved inside send_udp_rebind() so an EPERM
        // can trigger a fresh local port instead of a transport oscillation.
        let (seq, buf) = seal_udp(&self.session, 0, self.conn_id, plain)?;
        let buf = finish_udp(buf, UdpHeader { flags: 0, conn_id: self.conn_id, seq }, &self.epoch.keys.hdr)?;
        let fec = self.fec_enc.push(seq, &buf[KEY_HINT_LEN + HEADER_LEN..]);
        self.pacer.wait(buf.len()).await;
        if !plain.is_empty() {
            self.quality.on_sent();
        }
        // One ACK is not a whole RTT's worth of traffic. Sample a full, active
        // interval so an asymmetric download doesn't throttle its own ACKs.
        self.sample_bytes += buf.len();
        let elapsed = self.sample_started.elapsed();
        if elapsed >= self.hopper.baseline {
            if elapsed < self.hopper.baseline * 2 && self.sample_bytes >= UDP_BUFFER_LEN {
                self.pacer.on_loss(self.quality.loss_ratio());
                self.pacer.on_sample(elapsed, self.sample_bytes);
            }
            self.sample_started = Instant::now();
            self.sample_bytes = 0;
        }
        self.send_udp_rebind(&buf, self.server_udp).await?;
        if let Some(fec) = fec {
            let base = parse_header(&fec).map(|h| h.seq).ok_or(TransportError::Length)?;
            let k = &self.epoch.keys;
            let sealed = seal_fec_dg(&k.fec_tx, &k.salt_tx, &k.hdr, self.conn_id, base, &fec)?;
            self.pacer.wait(sealed.len()).await;
            self.send_udp_rebind(&sealed, self.server_udp).await?;
        }
        Ok(())
    }

    async fn process_payload(&mut self, hdr: UdpHeader, payload: &[u8], use_old: bool) -> Result<Option<Vec<u8>>, TransportError> {
        if hdr.flags & FLAG_PROBE != 0 {
            let udp = self.udp_session.as_ref().unwrap_or(&self.session);
            if hdr.flags == FLAG_PROBE | PROBE_REPLY && !use_old && valid_probe(udp, hdr, payload) {
                if self.udp_session.is_some() {
                    self.refresh_slot_now();
                    if let Some(w) = self.tcp_write.as_mut() {
                        let _ = w.shutdown().await;
                    }
                    self.leave_tcp_fallback();
                }
                self.quality.on_sequence(hdr.seq);
            }
            return Ok(None);
        }
        if matches!(hdr.flags, FLAG_REKEY | FLAG_REKEY_ACK) {
            if let Some(reply) = self.epoch.control(&self.session, hdr, payload, use_old)? {
                let key = self.epoch.keys.hdr;
                self.send_control(&reply, &key).await?;
                self.fec_enc = FecEncoder::default();
                self.fec_dec = FecDecoder::default();
                self.quality.reset();
            }
            return Ok(None);
        }
        let session = if use_old { self.epoch.old.as_ref().ok_or(TransportError::Length)?.session.clone() } else { self.session.clone() };
        let mut plain = None;
        let rec = if hdr.flags & FLAG_FEC != 0 {
            if use_old {
                return Ok(None);
            }
            let keys = &self.epoch.keys;
            let Ok((lens, xor)) = open_fec(&keys.fec_rx, &keys.salt_rx, hdr, payload) else { return Ok(None) };
            self.fec_dec.store_fec(hdr.seq, lens, Cow::Owned(xor))
        } else {
            plain = Some(match decrypt_data(&session, hdr, payload.into()) {
                Err(TransportError::Crypto(kestrel_crypto::CryptoError::Replay)) if self.fec_dec.completed.contains(&FecDecoder::base(hdr.seq)) => return Ok(None),
                result => result?,
            });
            if use_old {
                return Ok(plain);
            }
            self.quality.on_sequence(hdr.seq);
            self.fec_dec.on_data(hdr.seq, payload)
        };
        if let Some((seq, ct)) = rec
            && let Ok(recovered) = decrypt_data(&session, UdpHeader { seq, ..hdr }, ct)
        {
            self.fec_dec.confirm(FecDecoder::base(seq));
            FEC_RECOVERED.fetch_add(1, Ordering::Relaxed);
            self.quality.on_sequence(seq);
            if plain.is_some() {
                self.pending_data = Some(recovered);
            } else {
                plain = Some(recovered);
            }
        }
        Ok(plain)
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

    /// Wait without consuming protocol state. Both I/O operations are cancellation-safe.
    pub async fn wait_input<'a>(&mut self, buf: &'a mut [u8]) -> Result<Incoming<'a>, TransportError> {
        if self.pending_data.is_some() {
            return Ok(Incoming::Pending);
        }
        let sock = self.hopper.load(0).ok_or(TransportError::Length)?;
        tokio::select! {
            got = sock.recv_from(buf) => Ok(Incoming::Udp(&buf[..got?.0])),
            msg = async { match &mut self.tcp_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => Ok(Incoming::Tcp(msg)),
        }
    }

    pub async fn handle_input(&mut self, input: Incoming<'_>) -> Result<Option<RecvEvent>, TransportError> {
        match input {
            Incoming::Pending => Ok(self.pending_data.take().map(RecvEvent::Data)),
            Incoming::Tcp(None) => {
                self.leave_tcp_fallback();
                Ok(Some(RecvEvent::TcpDisconnected))
            }
            Incoming::Tcp(Some(TcpMsg::Frame(fr))) if fr.conn_id == self.conn_id => {
                let mut buf = fr.ciphertext;
                open_epoch(&self.session, &self.epoch, fr.seq, &fr.seq.to_be_bytes(), &mut buf)?;
                self.tcp_since = Some(Instant::now());
                Ok(Some(RecvEvent::Data(buf.into())))
            }
            Incoming::Tcp(Some(TcpMsg::Control(h, ct))) if h.conn_id == self.conn_id => Ok(self.process_payload(h, &ct, false).await?.map(RecvEvent::Data)),
            Incoming::Tcp(Some(TcpMsg::Migration(..))) => Ok(None),
            Incoming::Tcp(Some(_)) => Err(TransportError::Format),
            Incoming::Udp(raw) => self.handle_udp(raw).await,
        }
    }

    async fn handle_udp(&mut self, raw: &[u8]) -> Result<Option<RecvEvent>, TransportError> {
        let udp_epoch = self.udp_epoch.as_ref().unwrap_or(&self.epoch);
        let Some((h, ct, old)) = udp_epoch.unmask(raw).filter(|(h, _, _)| h.conn_id == self.udp_conn_id) else { return Ok(None) };
        let was_tcp = self.on_tcp();
        if let (Some(epoch), Some(session)) = (&mut self.udp_epoch, &self.udp_session)
            && matches!(h.flags, FLAG_REKEY | FLAG_REKEY_ACK)
        {
            if let Some(reply) = epoch.control(session, h, ct, old)? {
                let sock = self.hopper.load(0).ok_or(TransportError::Length)?;
                let _ = sock.send_to(&control_datagram(&reply, &epoch.keys.hdr)?, self.server_udp).await;
            }
            return Ok(None);
        }
        // Only Pong can use the retained UDP session while TCP owns the data path.
        if was_tcp && h.flags != FLAG_PROBE | PROBE_REPLY {
            return Ok(None);
        }
        Ok(self.process_payload(h, ct, old).await?.map(RecvEvent::Data).or_else(|| (was_tcp && !self.on_tcp()).then_some(RecvEvent::Pong)))
    }

    /// One bounded receive poll for callers without their own select loop.
    pub async fn recv_once(&mut self) -> Option<Result<RecvEvent, TransportError>> {
        if let Err(e) = self.maybe_rekey_send().await {
            return Some(Err(e));
        }
        let mut buf = [0; UDP_BUFFER_LEN];
        let deadline = EpochInstant::now() + Duration::from_millis(50);
        while let Ok(input) = tokio::time::timeout_at(deadline, self.wait_input(&mut buf)).await {
            match input {
                Ok(input) => match self.handle_input(input).await {
                    Ok(None) => {}
                    other => return other.transpose(),
                },
                Err(e) => return Some(Err(e)),
            }
        }
        None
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
        if self.on_tcp() {
            return Ok(false);
        }
        if !self.quality.degraded() && self.quality.start_probe() {
            let _ = self.send_probes().await; // a local send failure marks the path blocked
        }
        if !self.quality.degraded() {
            return Ok(false);
        }
        let timeout = Duration::from_secs(8);
        let mut s = tokio::time::timeout(timeout, TcpStream::connect(self.server_tcp)).await.map_err(|_| TransportError::Timeout)??;
        s.set_nodelay(true)?;
        let mut sess = client_handshake(&mut s, server_ek, cfg, timeout).await?;
        let (new_cid, _, _) = read_assignment_in(&mut s, &mut sess, timeout, self.tunnel_cidr).await?;

        let old_cid = self.udp_conn_id;
        let migrate_seq = sess.tx_seq();
        let proof = migration_proof(self.session.lock().map_err(|_| TransportError::Lock)?.master_secret(), old_cid, new_cid, migrate_seq);
        let body = [old_cid.to_be_bytes().as_slice(), &proof].concat();
        let (seq_used, mb) = seal_payload(&mut sess, &migrate_aad(old_cid, new_cid, migrate_seq), &body)?;
        let sig = mb.get(HEADROOM..).ok_or(TransportError::Length)?;

        let (r, w) = finish_failover(s, old_cid, new_cid, seq_used, sig).await?.into_split();

        self.tcp_rx = Some(spawn_tcp_reader(r));
        self.tcp_write = Some(w);
        self.tcp_since = Some(Instant::now());
        self.udp_session = Some(self.session.clone());
        // The TCP session has its own seq space: drop partial UDP FEC groups.
        self.fec_enc = FecEncoder::default();
        self.fec_dec = FecDecoder::default();
        self.pending_data = None;
        self.conn_id = new_cid;
        self.udp_epoch = Some(std::mem::replace(&mut self.epoch, Epoch::new(&sess)?));
        self.session = Arc::new(Mutex::new(sess));
        self.quality.reset();
        if self.verbose {
            eprintln!("switching state UDP_ACTIVE -> TCP_FALLBACK");
        }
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

    /// Send three authenticated UDP probes for liveness or failback.
    pub async fn send_probes(&mut self) -> Result<(), TransportError> {
        let udps = self.udp_session.as_ref().unwrap_or(&self.session).clone();
        // A 60 s TCP fallback spans more than one hop slot: never probe the
        // port cached before the block.
        self.refresh_slot_now();
        // Probe from the primary socket that recv_once() always polls: using
        // hopper.active() may pick a different local port than the reader sees.
        for _ in 0..3 {
            let (seq, b) = seal_udp(&udps, FLAG_PROBE, self.udp_conn_id, &[])?;
            let key = self.udp_epoch.as_ref().unwrap_or(&self.epoch).keys.hdr;
            let b = finish_udp(b, UdpHeader { flags: FLAG_PROBE, conn_id: self.udp_conn_id, seq }, &key)?;
            if let Err(e) = self.send_udp_rebind(&b, self.server_udp).await {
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

#[derive(Default)]
pub struct Traffic {
    pub tx: AtomicU64,
    pub rx: AtomicU64,
    pub fec: AtomicU64,
}
/// Server-side registry indexed by Connection ID.
pub struct PeerState {
    pub traffic: Arc<Traffic>,
    probes: (Instant, u8),
    pub addr: SocketAddr,
    pub session: Arc<Mutex<Session>>,
    pub epoch: Arc<Mutex<Epoch>>,
    pub pending_addr: Option<(SocketAddr, Instant)>,
    pub hints: Vec<[u8; KEY_HINT_LEN]>,
    pub fec: FecDecoder,
    pub fec_enc: FecEncoder,
    pub last_seen: Instant,
}

pub struct ServerTransport {
    pub peers: Arc<RwLock<HashMap<u64, PeerState>>>,
    key_index: RwLock<HashMap<[u8; KEY_HINT_LEN], Vec<u64>>>,
    socket: Arc<UdpSocket>,
    pub totals: Traffic,
    controls: Mutex<Vec<PreparedSend>>,
}

fn remove_hints(index: &mut HashMap<[u8; KEY_HINT_LEN], Vec<u64>>, cid: u64, hints: &[[u8; KEY_HINT_LEN]]) {
    for h in hints {
        if let Some(ids) = index.get_mut(h) {
            ids.retain(|id| *id != cid);
            if ids.is_empty() {
                index.remove(h);
            }
        }
    }
}

impl ServerTransport {
    pub fn new(bind: SocketAddr) -> Result<Self, TransportError> {
        let s = socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        s.set_recv_buffer_size(SOCK_BUF)?;
        s.set_send_buffer_size(SOCK_BUF)?;
        s.bind(&socket2::SockAddr::from(bind))?;
        s.set_nonblocking(true)?;
        let std: std::net::UdpSocket = s.into();
        Ok(Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
            key_index: RwLock::new(HashMap::new()),
            socket: Arc::new(UdpSocket::from_std(std)?),
            totals: Traffic::default(),
            controls: Mutex::new(Vec::new()),
        })
    }
    pub fn register(&self, conn_id: u64, addr: SocketAddr, session: Session) -> Result<(), TransportError> {
        let epoch = Epoch::new(&session)?;
        let hdr_hint = key_hint(&epoch.keys.hdr);
        let mut idx = self.key_index.write().map_err(|_| TransportError::Lock)?;
        let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
        let std::collections::hash_map::Entry::Vacant(slot) = peers.entry(conn_id) else { return Err(TransportError::Format) };
        idx.entry(hdr_hint).or_default().push(conn_id);
        slot.insert(PeerState {
            traffic: Arc::default(),
            probes: (Instant::now(), 0),
            addr,
            session: Arc::new(Mutex::new(session)),
            epoch: Arc::new(Mutex::new(epoch)),
            pending_addr: None,
            hints: vec![hdr_hint],
            fec: FecDecoder::default(),
            fec_enc: FecEncoder::default(),
            last_seen: Instant::now(),
        });
        Ok(())
    }
    pub fn record_bytes(&self, cid: u64, size: usize, tx: bool) {
        let add = |t: &Traffic| (if tx { &t.tx } else { &t.rx }).fetch_add(size as u64, Ordering::Relaxed);
        add(&self.totals);
        if let Ok(p) = self.peers.read()
            && let Some(peer) = p.get(&cid)
        {
            add(&peer.traffic);
        }
    }

    /// Unmask with each peer's own session key: a single global key cannot work
    /// once every handshake has a different master secret.
    fn unmask_peer<'a>(&self, raw: &'a [u8]) -> Option<(UdpHeader, &'a [u8], bool)> {
        // Registry mutations also lock the index first, after dropping epoch guards.
        let index = self.key_index.read().ok()?;
        for &cid in index.get(raw.first_chunk::<KEY_HINT_LEN>()?)? {
            if let Ok(epoch) = self.epoch(cid)
                && let Some(parts) = epoch.lock().ok()?.unmask(raw).filter(|(h, _, _)| h.conn_id == cid)
            {
                return Some(parts);
            }
        }
        None
    }
    pub fn session(&self, conn_id: u64) -> Option<Arc<Mutex<Session>>> {
        let p = self.peers.read().ok()?;
        p.get(&conn_id).map(|v| v.session.clone())
    }
    /// Returns current and recovered packets after AEAD + roaming update.
    pub fn handle_datagram(&self, raw: &[u8], from: SocketAddr) -> Result<Vec<(u64, SocketAddr, Vec<u8>)>, TransportError> {
        let Some((hdr, payload, use_old)) = self.unmask_peer(raw) else { return Ok(Vec::new()) };
        self.handle_payload(hdr, payload, use_old, from)
    }

    /// Decode a UDP ingress packet once, returning a valid probe separately
    /// so the caller can restore the UDP address-ownership alias before Pong.
    pub fn receive_datagram(&self, raw: &[u8], from: SocketAddr) -> Result<(Option<UdpHeader>, ReceivedPackets), TransportError> {
        let Some((hdr, payload, use_old)) = self.unmask_peer(raw) else { return Ok((None, Vec::new())) };
        if hdr.flags == FLAG_PROBE && !use_old {
            return Ok((self.accept_probe(hdr, payload).and_then(|h| self.bind_probe(h, from)), Vec::new()));
        }
        Ok((None, self.handle_payload(hdr, payload, use_old, from)?))
    }

    fn handle_payload(&self, hdr: UdpHeader, payload: &[u8], use_old: bool, from: SocketAddr) -> Result<Vec<(u64, SocketAddr, Vec<u8>)>, TransportError> {
        if matches!(hdr.flags, FLAG_REKEY | FLAG_REKEY_ACK) {
            if let Some(reply) = self.handle_control(hdr, payload, use_old)? {
                let epoch = self.epoch(hdr.conn_id)?;
                let key = epoch.lock().map_err(|_| TransportError::Lock)?.keys.hdr;
                let mut controls = self.controls.lock().map_err(|_| TransportError::Lock)?;
                if controls.len() < 64 {
                    controls.push((self.socket.clone(), control_datagram(&reply, &key)?.into(), from));
                }
            }
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(2);
        let is_fec = hdr.flags & FLAG_FEC != 0;
        if use_old && is_fec {
            return Ok(out);
        }
        let parity = if is_fec {
            let epoch = self.epoch(hdr.conn_id)?;
            let epoch = epoch.lock().map_err(|_| TransportError::Lock)?;
            let Ok(parity) = open_fec(&epoch.keys.fec_rx, &epoch.keys.salt_rx, hdr, payload) else { return Ok(out) };
            Some(parity)
        } else {
            match self.open_data(hdr, payload.into(), from, use_old) {
                Ok(Some(packet)) => out.push(packet),
                Err(TransportError::Crypto(kestrel_crypto::CryptoError::Replay))
                    if self.peers.read().map_err(|_| TransportError::Lock)?.get(&hdr.conn_id).is_some_and(|p| p.fec.completed.contains(&FecDecoder::base(hdr.seq))) =>
                {
                    return Ok(out);
                }
                Err(e) => return Err(e),
                Ok(None) => return Ok(out),
            }
            None
        };
        if use_old {
            return Ok(out);
        }
        // Store authenticated data only; never keep the peer lock across AEAD.
        let rec = {
            let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
            let peer = peers.get_mut(&hdr.conn_id).ok_or(TransportError::Length)?;
            match parity {
                Some((lens, xor)) => peer.fec.store_fec(hdr.seq, lens, Cow::Owned(xor)),
                None => peer.fec.on_data(hdr.seq, payload),
            }
        };
        if let Some((seq, ct)) = rec
            && let Ok(Some(packet)) = self.open_data(UdpHeader { seq, ..hdr }, ct, from, false)
        {
            out.push(packet);
            FEC_RECOVERED.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut peers) = self.peers.write()
                && let Some(peer) = peers.get_mut(&hdr.conn_id)
            {
                peer.fec.confirm(FecDecoder::base(seq));
                peer.traffic.fec.fetch_add(1, Ordering::Relaxed);
                self.totals.fec.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(out)
    }
    fn open_data(&self, hdr: UdpHeader, ct: Vec<u8>, from: SocketAddr, use_old: bool) -> Result<Option<(u64, SocketAddr, Vec<u8>)>, TransportError> {
        let conn_id = hdr.conn_id;
        let shared = if use_old {
            let epoch = self.epoch(conn_id)?;
            let epoch = epoch.lock().map_err(|_| TransportError::Lock)?;
            epoch.old.as_ref().filter(|o| o.valid()).ok_or(TransportError::Length)?.session.clone()
        } else {
            let Some(session) = self.session(conn_id) else { return Ok(None) };
            session
        };
        let plain = decrypt_data(&shared, hdr, ct)?;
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
        Ok(Some((conn_id, peer.addr, plain)))
    }
    /// Classify a datagram only after removing the header mask: the wire header
    /// is never readable by an unauthenticated sender.
    pub fn is_probe(raw: &[u8], key: &[u8; 32]) -> Option<UdpHeader> {
        let (h, _) = unmask_header(raw, key)?;
        if h.flags & FLAG_PROBE != 0 && h.flags & PROBE_REPLY == 0 { Some(h) } else { None }
    }

    /// Accept a probe only with a valid AEAD tag and at most 4 replies / 30 s / peer.
    pub fn check_probe(&self, raw: &[u8]) -> Option<UdpHeader> {
        let (hdr, payload, old) = self.unmask_peer(raw)?;
        (hdr.flags == FLAG_PROBE && !old).then_some(())?;
        self.accept_probe(hdr, payload)
    }

    fn accept_probe(&self, hdr: UdpHeader, payload: &[u8]) -> Option<UdpHeader> {
        let session = self.session(hdr.conn_id)?;
        if !valid_probe(&session, hdr, payload) {
            return None;
        }
        let now = Instant::now();
        let mut peers = self.peers.write().ok()?;
        let peer = peers.get_mut(&hdr.conn_id)?;
        let entry = &mut peer.probes;
        if now.duration_since(entry.0) >= Duration::from_secs(30) {
            *entry = (now, 0);
        }
        if entry.1 >= 4 {
            return None;
        }
        entry.1 += 1;
        peer.last_seen = now;
        Some(hdr)
    }

    /// Build a sealed Pong datagram without performing network I/O.
    pub fn build_probe_reply(&self, hdr: UdpHeader) -> Option<BytesMut> {
        let shared = self.session(hdr.conn_id)?;
        let hdr_key = self.epoch(hdr.conn_id).ok()?.lock().ok()?.keys.hdr;
        let (seq, b) = seal_udp(&shared, FLAG_PROBE, hdr.conn_id, &[]).ok()?;
        finish_udp(b, UdpHeader { flags: FLAG_PROBE | PROBE_REPLY, conn_id: hdr.conn_id, seq }, &hdr_key).ok()
    }

    /// Bind the return path to the source of an authenticated UDP probe.
    pub fn check_probe_from(&self, raw: &[u8], from: SocketAddr) -> Option<UdpHeader> {
        self.bind_probe(self.check_probe(raw)?, from)
    }
    fn bind_probe(&self, hdr: UdpHeader, from: SocketAddr) -> Option<UdpHeader> {
        let mut peers = self.peers.write().ok()?;
        let peer = peers.get_mut(&hdr.conn_id)?;
        peer.addr = from;
        peer.pending_addr = None;
        Some(hdr)
    }

    /// Reply to an authenticated UDP probe with a sealed Pong.
    pub async fn reply_probe(&self, hdr: UdpHeader, from: SocketAddr) -> Result<(), TransportError> {
        if let Some(dg) = self.build_probe_reply(hdr) {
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
    fn sync_hints(&self, cid: u64) -> Result<(), TransportError> {
        // Serialize hint snapshots and removal, always index before peers.
        let mut idx = self.key_index.write().map_err(|_| TransportError::Lock)?;
        let epoch = self.epoch(cid)?;
        let epoch = epoch.lock().map_err(|_| TransportError::Lock)?;
        let current = key_hint(&epoch.keys.hdr);
        let grace = epoch.old.as_ref().filter(|o| o.valid()).map(|o| key_hint(&o.keys.hdr));
        drop(epoch);
        let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
        let p = peers.get_mut(&cid).ok_or(TransportError::Length)?;
        if p.hints.first() != Some(&current) || p.hints.get(1) != grace.as_ref() {
            remove_hints(&mut idx, cid, &p.hints);
            p.hints.clear();
            p.hints.push(current);
            p.hints.extend(grace);
            for &h in &p.hints {
                idx.entry(h).or_default().push(cid);
            }
        }
        Ok(())
    }

    pub fn remove_if_inactive(&self, conn_id: u64, ttl: Duration) -> bool {
        let Ok(mut idx) = self.key_index.write() else { return false };
        let Ok(mut p) = self.peers.write() else { return false };
        if !p.get(&conn_id).is_some_and(|v| v.last_seen.elapsed() >= ttl) {
            return false;
        }
        let Some(peer) = p.remove(&conn_id) else { return false };
        remove_hints(&mut idx, conn_id, &peer.hints);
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

    fn epoch(&self, cid: u64) -> Result<Arc<Mutex<Epoch>>, TransportError> {
        self.peers.read().map_err(|_| TransportError::Lock)?.get(&cid).map(|p| p.epoch.clone()).ok_or(TransportError::Length)
    }
    fn reset_fec(&self, cid: u64) -> Result<(), TransportError> {
        if let Some(p) = self.peers.write().map_err(|_| TransportError::Lock)?.get_mut(&cid) {
            p.fec = FecDecoder::default();
            p.fec_enc = FecEncoder::default();
        }
        Ok(())
    }
    pub fn poll_control(&self, cid: u64, tcp: bool) -> Result<Option<Vec<u8>>, TransportError> {
        let shared = self.session(cid).ok_or(TransportError::Length)?;
        let epoch = self.epoch(cid)?;
        let mut epoch = epoch.lock().map_err(|_| TransportError::Lock)?;
        let had_grace = epoch.old.is_some();
        let result = epoch.poll(&shared, cid);
        // A new rekey can start on the same tick as the previous grace expires.
        let changed = had_grace != epoch.old.is_some() || matches!(result, Ok(Some(_)));
        drop(epoch);
        if changed {
            self.sync_hints(cid)?;
        }
        let result = result?;
        if result.is_some() {
            self.reset_fec(cid)?;
        }
        result.map(|(frame, key)| if tcp { Ok(frame) } else { control_datagram(&frame, &key) }).transpose()
    }
    pub fn handle_control(&self, h: UdpHeader, ct: &[u8], old: bool) -> Result<Option<Vec<u8>>, TransportError> {
        let shared = self.session(h.conn_id).ok_or(TransportError::Length)?;
        let result = self.epoch(h.conn_id)?.lock().map_err(|_| TransportError::Lock)?.control(&shared, h, ct, old)?;
        self.sync_hints(h.conn_id)?;
        self.touch(h.conn_id);
        if h.flags == FLAG_REKEY {
            self.reset_fec(h.conn_id)?;
        }
        Ok(result)
    }
    pub fn take_controls(&self) -> Vec<PreparedSend> {
        self.controls.lock().map(|mut c| std::mem::take(&mut *c)).unwrap_or_default()
    }
    pub fn open_tcp(&self, cid: u64, seq: u64, ct: &[u8]) -> Result<Vec<u8>, TransportError> {
        Ok(self.open_tcp_frame(TcpFrame { conn_id: cid, seq, ciphertext: BytesMut::from(ct) })?.into())
    }
    pub fn open_tcp_frame(&self, TcpFrame { conn_id: cid, seq, mut ciphertext }: TcpFrame) -> Result<BytesMut, TransportError> {
        let shared = self.session(cid).ok_or(TransportError::Length)?;
        let epoch = self.epoch(cid)?;
        open_epoch(&shared, &*epoch.lock().map_err(|_| TransportError::Lock)?, seq, &seq.to_be_bytes(), &mut ciphertext)?;
        self.touch(cid);
        Ok(ciphertext)
    }
    pub fn verify_migration(&self, old: u64, new: u64, seq: u64, ct: &[u8], ttl: Duration) -> Result<(), TransportError> {
        let mut plain = BytesMut::from(ct);
        self.session(new).ok_or(TransportError::Format)?.lock().map_err(|_| TransportError::Lock)?.open_raw(seq, &migrate_aad(old, new, seq), &mut plain)?;
        let shared = {
            let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
            peers.get(&old).filter(|p| p.last_seen.elapsed() <= ttl && old != new).map(|p| p.session.clone()).ok_or(TransportError::Format)?
        };
        let proof = migration_proof(shared.lock().map_err(|_| TransportError::Lock)?.master_secret(), old, new, seq);
        if plain.len() != 24 || plain.get(..8) != Some(old.to_be_bytes().as_slice()) || !ct_eq(&proof, plain.get(8..).ok_or(TransportError::Length)?) {
            return Err(TransportError::Format);
        }
        Ok(())
    }

    /// Prepare a sealed datagram; returns the socket clone so callers can drop
    /// the transport lock before the async send.
    pub fn prepare_send(&self, conn_id: u64, plain: &[u8]) -> Result<PreparedSend, TransportError> {
        Ok(self.prepare_send_with_fec(conn_id, plain)?.0)
    }

    /// Wire v3 downlink FEC: returns the data datagram and, every 8 packets,
    /// an authenticated redundancy datagram for the reverse direction.
    pub fn prepare_send_with_fec(&self, conn_id: u64, plain: &[u8]) -> Result<(PreparedSend, Option<PreparedSend>), TransportError> {
        let (addr, shared) = {
            let peers = self.peers.read().map_err(|_| TransportError::Lock)?;
            let peer = peers.get(&conn_id).ok_or(TransportError::Length)?;
            (peer.addr, peer.session.clone())
        };
        let epoch = self.epoch(conn_id)?;
        let epoch = epoch.lock().map_err(|_| TransportError::Lock)?;
        let hdr_key = epoch.keys.hdr;
        let (seq, b) = seal_udp(&shared, 0, conn_id, plain)?;
        let b = finish_udp(b, UdpHeader { flags: 0, conn_id, seq }, &hdr_key)?;
        // Release the peer write lock before sealing the redundancy frame.
        let raw = {
            let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
            let peer = peers.get_mut(&conn_id).ok_or(TransportError::Length)?;
            peer.fec_enc.push(seq, &b[KEY_HINT_LEN + HEADER_LEN..])
        };
        let data = (self.socket.clone(), b.freeze(), addr);
        let Some(raw) = raw else { return Ok((data, None)) };
        let base = parse_header(&raw).map(|h| h.seq).ok_or(TransportError::Length)?;
        let sealed = seal_fec_dg(&epoch.keys.fec_tx, &epoch.keys.salt_tx, &hdr_key, conn_id, base, &raw)?;
        Ok((data, Some((self.socket.clone(), sealed.into(), addr))))
    }

    /// Seal and send one datagram to the peer's active UDP address.
    pub async fn send(&self, conn_id: u64, plain: &[u8]) -> Result<(), TransportError> {
        if let Some(rekey) = self.poll_control(conn_id, false)? {
            self.socket.send_to(&rekey, self.addr_of(conn_id).ok_or(TransportError::Length)?).await?;
        }
        let ((sock, datagram, addr), fec) = self.prepare_send_with_fec(conn_id, plain)?;
        sock.send_to(&datagram, addr).await?;
        if let Some((sock, dg, addr)) = fec {
            sock.send_to(&dg, addr).await?;
        }
        Ok(())
    }

    pub async fn recv_from(&self, buf: &mut BytesMut) -> Result<(usize, SocketAddr), TransportError> {
        buf.resize(UDP_BUFFER_LEN, 0);
        let (n, a) = self.socket.recv_from(buf).await?;
        buf.truncate(n);
        Ok((n, a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_crypto::{KemKeySet, KemKeypair, REKEY_THRESHOLD};

    const TEST_PSK: [u8; 32] = [5u8; 32];
    const BIND: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0));

    fn strip_hint(raw: &[u8]) -> Option<&[u8]> {
        raw.get(KEY_HINT_LEN..)
    }

    fn pair() -> (Session, Session) {
        ok(kestrel_crypto::session_pair())
    }
    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn transports(cid: u64) -> (ClientTransport, ServerTransport) {
        let (client, server) = pair();
        let srv = server_peer(cid, server);
        let dest = ok(srv.socket().local_addr());
        let c = ok(ClientTransport::new(BIND, dest, dest, cid, client, None));
        ok(srv.peers.write()).get_mut(&cid).expect("peer").addr = ([127, 0, 0, 1], c.probe_source_port()).into();
        (c, srv)
    }

    fn server_peer(cid: u64, session: Session) -> ServerTransport {
        let srv = ok(ServerTransport::new(BIND));
        ok(srv.register(cid, ok(srv.socket().local_addr()), session));
        srv
    }

    fn packet(session: &mut Session, flags: u8, cid: u64, plain: &[u8]) -> Vec<u8> {
        let key = header_key(session.master_secret());
        let hdr = UdpHeader { flags, conn_id: cid, seq: session.tx_seq() };
        let (_, b) = ok(seal_payload(session, &data_aad(hdr), plain));
        ok(finish_udp(b, hdr, &key)).into()
    }

    async fn tcp_frame_msg(rx: &mut mpsc::Receiver<TcpMsg>) -> TcpFrame {
        let Some(TcpMsg::Frame(frame)) = ok(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await) else { panic!("TCP data") };
        frame
    }

    async fn fallback_client(cid: u64) -> (ClientTransport, TcpStream) {
        let (s, _) = pair();
        let (st, peer) = tcp_pair().await;
        let (r, w) = st.into_split();
        let a = ok(peer.local_addr());
        let mut c = ok(ClientTransport::new(BIND, a, a, cid, s, None));
        c.install_tcp_fallback(r, w);
        c.tcp_since = Some(Instant::now() - Duration::from_secs(60));
        c.last_eperm = Some(Instant::now() - Duration::from_secs(10));
        c.udp_quiet_until = Instant::now();
        (c, peer)
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = ok(tokio::net::TcpListener::bind(BIND).await);
        let stream = ok(TcpStream::connect(ok(listener.local_addr())).await);
        (stream, ok(listener.accept().await).0)
    }

    async fn datagram(srv: &ServerTransport) -> (Vec<u8>, SocketAddr) {
        let mut raw = BytesMut::new();
        let (_, from) = ok(ok(tokio::time::timeout(Duration::from_secs(2), srv.recv_from(&mut raw)).await));
        (raw.to_vec(), from)
    }

    #[tokio::test]
    async fn active_udp_second_send_is_prompt() {
        let (mut c, srv) = transports(7);
        ok(c.send(b"first").await);
        ok(ok(tokio::time::timeout(Duration::from_millis(500), c.send(b"second")).await));
        for expected in [b"first".as_slice(), b"second"] {
            let (raw, from) = datagram(&srv).await;
            assert_eq!(ok(srv.handle_datagram(&raw, from))[0].2, expected);
        }
    }

    #[tokio::test]
    async fn production_probe_reply_includes_key_hint() {
        let (mut client_s, server_s) = pair();
        let srv = server_peer(7, server_s);
        let reply = srv.build_probe_reply(UdpHeader { flags: FLAG_PROBE, conn_id: 7, seq: 0 }).expect("Pong");
        assert_eq!(reply.get(..KEY_HINT_LEN), Some(key_hint(&header_key(client_s.master_secret())).as_slice()));
        let (h, p) = unmask_header(strip_hint(&reply).expect("hint"), &header_key(client_s.master_secret())).expect("Pong header");
        ok(client_s.open_raw(h.seq, &data_aad(UdpHeader { flags: FLAG_PROBE, ..h }), &mut BytesMut::from(p)));
    }

    async fn accept_fallback(listener: tokio::net::TcpListener, kp: KemKeypair, cid: u64) -> (TcpStream, Session) {
        let stealth = kestrel_stealth::StealthServer::new(KemKeySet::new(kp), StealthConfig { stealth_psk: TEST_PSK, ..Default::default() });
        let (hs, mut stream) = ok(stealth.handle(ok(listener.accept().await).0).await);
        let mut session = hs.expect("handshake").accepted.session;
        ok(stream.write_all(&ok(wrap_app_data(&mock_assign(&mut session, cid)))).await);
        (stream, session)
    }

    fn mask_raw(raw: &mut Vec<u8>, key: &[u8; 32]) {
        ok(mask_datagram(raw, key));
        prepend_hint(raw, key);
    }

    fn mock_assign(session: &mut Session, cid: u64) -> Vec<u8> {
        let mut b = alloc(20);
        b[HEADROOM..HEADROOM + 4].copy_from_slice(&[10u8, 0, 0, 9]);
        b[HEADROOM + 4..].copy_from_slice(&[0xfd, 0, 0x6b, 0x65, 0x73, 0x74, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        ok(session.seal(&cid.to_be_bytes(), &mut b));
        let ct = b.get(HEADROOM..).unwrap_or_default();
        [vec![ASSIGN_MAGIC], cid.to_be_bytes().to_vec(), (ct.len() as u16).to_be_bytes().to_vec(), ct.to_vec()].concat()
    }

    async fn fec_recovery_with_reordering(uplink: bool) {
        for lost in 0..=FEC_GROUP {
            for parity_first in [false, true] {
                let (mut c, srv) = transports(7);
                let key = c.epoch.keys.hdr;
                let from = ok(c.hopper.load(0).expect("primary").local_addr());
                let expected: Vec<Vec<u8>> = (0..FEC_GROUP).map(|i| vec![i as u8 + 1; 64 + i]).collect();
                let mut wire = Vec::new();
                for plain in &expected {
                    if uplink {
                        ok(c.send(plain).await);
                    } else {
                        let ((_, dg, _), fec) = ok(srv.prepare_send_with_fec(7, plain));
                        wire.push(dg);
                        wire.extend(fec.map(|(_, dg, _)| dg));
                    }
                }
                if uplink {
                    for _ in 0..=FEC_GROUP {
                        wire.push(Bytes::from(datagram(&srv).await.0));
                    }
                }
                wire.sort_by_key(|dg| {
                    let h = unmask_header(strip_hint(dg).expect("hint"), &key).expect("header").0;
                    (h.flags & FLAG_FEC != 0, h.seq)
                });
                let km = ok(KeyMaterial::new(c.session.lock().expect("session").master_secret(), uplink));
                let (h, payload) = unmask_header(strip_hint(&wire[FEC_GROUP]).expect("hint"), &key).expect("parity");
                let (lens, mut xor) = ok(open_fec(&km.fec_tx, &km.salt_tx, h, payload));
                xor[0] ^= 1; // Authenticated parity reconstructs data with an invalid AEAD tag.
                let mut bad = ok(seal_fec(&km.fec_tx, &km.salt_tx, h, &lens, &xor));
                mask_raw(&mut bad, &key);
                let mut order: Vec<usize> = (0..FEC_GROUP).rev().filter(|i| *i != lost).collect();
                order.insert(if parity_first { 0 } else { order.len() }, FEC_GROUP);
                if lost < FEC_GROUP {
                    order.extend(0..=FEC_GROUP); // Repeated data, including the recovered slot, delivers no duplicate.
                }
                let mut delivered = Vec::new();
                for dg in std::iter::once(bad.as_slice()).chain(order.iter().map(|i| wire[*i].as_ref())) {
                    if uplink {
                        delivered.extend(ok(srv.handle_datagram(dg, from)).into_iter().map(|v| v.2));
                    } else {
                        ok(srv.socket().send_to(dg, from).await);
                    }
                }
                if !uplink {
                    for _ in 0..FEC_GROUP {
                        delivered.push(ok(ok(tokio::time::timeout(Duration::from_secs(1), c.recv()).await)));
                    }
                    assert!(c.recv_once().await.is_none(), "duplicate after recovery");
                }
                delivered.sort();
                assert_eq!(delivered, expected, "uplink={uplink} lost={lost} parity_first={parity_first}");
                assert_eq!(srv.totals.fec.load(Ordering::Relaxed), ok(srv.peers.read())[&7].traffic.fec.load(Ordering::Relaxed));
            }
        }
    }

    #[tokio::test]
    async fn fec_recovers_one_lost_packet() {
        fec_recovery_with_reordering(false).await;
    }

    #[tokio::test]
    async fn server_fec_recovers_one_lost_packet() {
        fec_recovery_with_reordering(true).await;
    }

    #[tokio::test]
    async fn reused_udp_buffer_survives_fec_eviction_and_recovery() {
        let (mut client, server) = transports(7);
        let (mut raw, mut expected) = ([0; UDP_BUFFER_LEN], Vec::new());
        for seq in 0..128 {
            let data = vec![seq; 1900 - usize::from(seq % 7)];
            let ((_, dg, _), fec) = ok(server.prepare_send_with_fec(7, &data));
            if seq != 123 {
                raw[..dg.len()].copy_from_slice(&dg);
                assert_eq!(ok(client.handle_udp(&raw[..dg.len()]).await), Some(RecvEvent::Data(data)));
            } else {
                expected = data;
            }
            if let Some((_, parity, _)) = fec {
                raw[..parity.len()].copy_from_slice(&parity);
                assert_eq!(ok(client.handle_udp(&raw[..parity.len()]).await), (seq == 127).then(|| RecvEvent::Data(expected.clone())));
            }
            assert!(client.fec_dec.buffered_bytes() <= 256 * 1024);
        }
        assert!(client.fec_dec.completed.contains(&120) && !client.fec_dec.groups.contains_key(&120) && !client.fec_dec.groups.contains_key(&0));
    }

    #[tokio::test]
    async fn failover_not_triggered_by_fec_recoverable_loss() {
        let (listener, (mut c, srv)) = (ok(tokio::net::TcpListener::bind(BIND).await), transports(7));
        c.server_tcp = ok(listener.local_addr());
        let (ek, from) = (KemKeypair::generate().ek, SocketAddr::from(([127, 0, 0, 1], c.probe_source_port())));
        let cfg = StealthConfig { stealth_psk: TEST_PSK, ..Default::default() };
        for _ in 0..2 {
            let mut parity = None;
            for i in 0..FEC_GROUP {
                c.note_sent();
                if i == 3 {
                    c.quality.window = Instant::now() - Duration::from_secs(2);
                }
                assert!(!ok(ok(tokio::time::timeout(Duration::from_millis(100), c.maybe_failover(&ek, &cfg)).await)), "failover before FEC recovery, slot {i}");
                let ((_, data, _), fec) = ok(srv.prepare_send_with_fec(7, &[i as u8]));
                if i != 3 {
                    ok(srv.socket().send_to(&data, from).await);
                }
                parity = fec;
            }
            assert!(c.quality.probe.is_some() && !c.quality.degraded(), "unfinished group survives window boundary");
            let (_, data, _) = parity.expect("parity");
            ok(srv.socket().send_to(&data, from).await);
            let mut delivered = Vec::new();
            for _ in 0..FEC_GROUP {
                delivered.push(ok(ok(tokio::time::timeout(Duration::from_secs(1), c.recv()).await))[0]);
                assert!(!ok(c.maybe_failover(&ek, &cfg).await));
            }
            delivered.sort();
            assert_eq!(delivered, (0..FEC_GROUP as u8).collect::<Vec<_>>());
        }
        assert!(!c.on_tcp());
        assert!(tokio::time::timeout(Duration::from_millis(30), listener.accept()).await.is_err());
    }

    #[tokio::test]
    async fn port_hopping_and_roaming() {
        let cid: u64 = 0x1122334455667788;
        let (mut c, srv) = transports(cid);
        let p0 = c.active_port();
        assert!(c.maybe_hop(Duration::from_millis(400)));
        assert_ne!(p0, c.active_port());
        ok(c.send(b"roam").await);
        ok(c.send(b"roam2").await);
        let ((raw, _), (raw2, from)) = (datagram(&srv).await, datagram(&srv).await);
        let primary = c.hopper.load(0).and_then(|s| s.local_addr().ok()).expect("primary");
        assert_eq!(from.port(), primary.port());
        let _ = ok(srv.handle_datagram(&raw, from));
        let (id, addr, p) = ok(srv.handle_datagram(&raw2, from)).into_iter().next().expect("no decrypt");
        assert_eq!(id, cid);
        assert_eq!(addr.port(), primary.port());
        assert!(p.starts_with(b"roam"));
    }

    #[tokio::test]
    async fn fec_decoders_are_isolated_per_peer() {
        let srv = server_peer(1, pair().1);
        ok(srv.register(2, ok(srv.socket().local_addr()), pair().1));
        let mut peers = ok(srv.peers.write());
        for id in [1, 2] {
            let _ = peers.get_mut(&id).expect("peer").fec.on_fec(0, [8u16; FEC_GROUP], &[id as u8; 8]);
            assert_eq!(peers.get(&id).and_then(|v| v.fec.groups.get(&0)?.parity.as_ref().map(|(_, b)| b.as_slice())), Some(&[id as u8; 8][..]));
        }
    }

    #[tokio::test]
    async fn recv_once_is_bounded_and_delivers() {
        let cid = 0x77u64;
        let (mut c, srv) = transports(cid);
        assert!(c.recv_once().await.is_none());
        ok(srv.send(cid, b"once!").await);
        assert_eq!(ok(c.recv_once().await.expect("no datagram")), RecvEvent::Data(b"once!".to_vec()));
    }

    #[test]
    fn quality_monitor_reset_clears_window() {
        let mut q = QualityMonitor::default();
        (0..10).for_each(|_| q.on_sent());
        assert!(!q.degraded());
        q.waiting = Some(Instant::now() - SILENCE_LIMIT);
        assert!(q.start_probe());
        q.probe = Some(Instant::now() - SILENCE_LIMIT);
        assert!(q.degraded());
        q.reset();
        assert!(!q.degraded());
    }

    #[tokio::test]
    async fn valid_probe_touches_peer_last_seen() {
        let ((mut client_s, server_s), cid) = (pair(), 0x1234u64);
        let srv = server_peer(cid, server_s);
        ok(srv.peers.write()).get_mut(&cid).expect("peer").last_seen = Instant::now() - Duration::from_secs(200);
        assert!(srv.inactive_since(Duration::from_secs(180)).contains(&cid));
        let probe = packet(&mut client_s, FLAG_PROBE, cid, &[]);
        assert!(srv.check_probe(&probe).is_some());
        assert!(!srv.inactive_since(Duration::from_secs(180)).contains(&cid));
    }

    #[test]
    fn fec_decoder_is_bounded_and_pins_completed_groups() {
        let mut dec = FecDecoder::default();
        for i in 0..600u64 {
            let _ = dec.on_data(i * FEC_GROUP as u64, b"x");
        }
        assert!(dec.len() <= MAX_FEC_GROUPS);
        dec.completed.insert(7);
        assert!(dec.on_fec(7, [8u16; FEC_GROUP], &[0u8; 8]).is_none());
    }

    #[test]
    fn fec_byte_quota_evicts_and_releases_buffers() {
        let mut d = FecDecoder::default();
        for seq in 0..(MAX_FEC_GROUPS * FEC_GROUP) as u64 {
            assert!(d.on_data(seq, &[1; 2048]).is_none());
            assert!(d.buffered_bytes() <= MAX_FEC_BYTES_PER_PEER);
        }
        assert_eq!(d.buffered_bytes(), MAX_FEC_BYTES_PER_PEER);
        assert!(d.on_fec(8, [2048; FEC_GROUP], &[1; 2048]).is_none());
        assert!(!d.groups.contains_key(&0), "oldest group retained above quota");
        assert!(d.groups.contains_key(&8));
        assert!(d.buffered_bytes() <= MAX_FEC_BYTES_PER_PEER);
        let before = d.buffered_bytes();
        d.on_data(8, &[1; 2048]);
        assert_eq!(d.buffered_bytes(), before, "duplicate counted twice");
        d.confirm(8);
        assert_eq!(d.buffered_bytes(), before - 9 * 2048);
        d.prune(u64::MAX);
        assert_eq!(d.buffered_bytes(), 0);
    }

    #[tokio::test]
    async fn socket_pool_rejects_port_overflow() {
        for (port, count) in [(65535, 2), (65534, 3), (65535, 65537), (0, 0)] {
            assert!(matches!(PortHopper::new(([127, 0, 0, 1], port).into(), count), Err(TransportError::Length)));
        }
        let pool = ok(PortHopper::new(BIND, 4));
        let ports: HashSet<_> = (0..4).map(|i| ok(pool.load(i).expect("socket").local_addr()).port()).collect();
        assert_eq!(ports.len(), 4);
        assert!(!ports.contains(&0));
    }

    #[tokio::test]
    async fn ipv6_outer_udp_pool_and_rebind() {
        let (a, b) = pair();
        let srv = ok(ServerTransport::new("[::1]:0".parse().expect("IPv6")));
        let dest = ok(srv.socket().local_addr());
        let mut c = ok(ClientTransport::new(([0, 0, 0, 0], 0).into(), dest, dest, 7, a, None));
        c.rebind_primary_socket();
        assert!(ok(c.hopper.load(0).expect("primary").local_addr()).is_ipv6());
        ok(srv.register(7, "[::1]:1234".parse().expect("peer"), b));
        ok(c.send(b"IPv6").await);
        let (raw, from) = datagram(&srv).await;
        assert_eq!(ok(srv.handle_datagram(&raw, from))[0].2, b"IPv6");
    }

    #[tokio::test]
    async fn tcp_reader_rejects_oversized_record_before_body() {
        for len in [16384u16, 16385, 65535] {
            let (c, mut s) = fallback_client(7).await;
            ok(s.write_all(&[&[0x17, 3, 3], len.to_be_bytes().as_slice()].concat()).await);
            let mut rx = c.tcp_rx.expect("reader");
            let result = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await;
            if len > 16384 {
                assert!(ok(result).is_none(), "oversized header waited for body");
            } else {
                assert!(result.is_err(), "legal maximum rejected");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failover_write_error_timeout_and_cancellation_close_stream() {
        for cancel in [false, true] {
            let (writer, mut reader) = tokio::io::duplex(1);
            let write = finish_failover(writer, 6, 7, 0, b"migration");
            if cancel {
                assert!(tokio::time::timeout(Duration::from_secs(1), write).await.is_err());
            } else {
                assert!(matches!(write.await, Err(TransportError::Timeout)));
            }
            let mut partial = Vec::new();
            assert_eq!(ok(reader.read_to_end(&mut partial).await), 1, "partial stream remained open");
        }
        let (writer, reader) = tokio::io::duplex(1);
        drop(reader);
        assert!(matches!(finish_failover(writer, 6, 7, 0, b"migration").await, Err(TransportError::Io(_))));
    }

    #[tokio::test]
    async fn probes_refresh_expired_hop_slot() {
        let ((client_s, server_s), secret, range, cid) = (pair(), [9u8; 32], [30000u16, 30100], 0x4242u64);
        let port = derive_hop_port(&secret, kestrel_stealth_now() / 45, range);
        let srv = ok(ServerTransport::new(([127, 0, 0, 1], port).into()));
        let srv_addr = ok(srv.socket.local_addr());
        let mut c = ok(ClientTransport::new(BIND, srv_addr, srv_addr, cid, client_s, None));
        c.set_verbose(true);
        c.set_hop_schedule(range, secret);
        ok(srv.register(cid, ok(c.hopper.active().expect("local").local_addr()), server_s));
        // Simulate a 60 s TCP fallback: the cached slot is long expired.
        c.hopper.slot = 0;
        c.hopper.active = 2; // a hop changed the active index during fallback
        c.server_udp = SocketAddr::new(srv_addr.ip(), derive_hop_port(&secret, 0, range));
        c.udp_session = Some(c.session.clone());
        let probe_src = c.hopper.load(0).and_then(|s| s.local_addr().ok()).expect("probe socket");

        ok(c.send_probes().await);
        assert_eq!(c.server_udp.port(), port);
        let (raw, from) = datagram(&srv).await;
        assert_eq!(from.port(), probe_src.port());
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
        q.on_sequence(0);
        q.on_sequence(32);
        assert!(!q.degraded());
        q.window -= SILENCE_LIMIT;
        assert!(q.degraded());
        q.on_sent();
        assert!(q.degraded());
        (1..32).rev().for_each(|i| q.on_sequence(i));
        assert!(!q.degraded());
    }

    #[test]
    fn asymmetric_quality_and_expected_loss() {
        // Outbound, inbound, missing from 1000 expected, local EPERM, degraded.
        for (tx, rx, gaps, blocked, degraded) in
            [(10_000, 0, 0, false, false), (0, 10_000, 0, false, false), (10_000, 100, 0, false, false), (1000, 1000, 208, false, false), (1000, 1000, 209, false, true), (1, 0, 0, true, true)]
        {
            let mut q = QualityMonitor::default();
            (0..tx).for_each(|_| q.on_sent());
            (0..rx).filter(|&i| i == 0 || i > gaps).for_each(|i| q.on_sequence(i));
            q.window -= SILENCE_LIMIT;
            if blocked {
                q.note_blocked();
            }
            assert_eq!(q.degraded(), degraded, "tx={tx}, rx={rx}, gaps={gaps}");
        }
    }

    #[tokio::test]
    async fn failover_to_tcp_when_udp_blocked() {
        let (kp, listener, cid) = (KemKeypair::generate(), ok(tokio::net::TcpListener::bind(BIND).await), 0xDEADBEEF12345678u64);
        let (ek, tcp_addr, cfg) = (kp.ek.clone(), ok(listener.local_addr()), StealthConfig { stealth_psk: TEST_PSK, ..Default::default() });

        let server = tokio::spawn(async move {
            let (s, mut sess) = accept_fallback(listener, kp, cid).await;
            let (r, mut w) = s.into_split();
            let mut rx = spawn_tcp_reader(r);
            let Some(TcpMsg::Migration(old, mcid, seq, mut ct)) = rx.recv().await else { panic!("migration") };
            assert_eq!(mcid, cid);
            ok(sess.open_raw(seq, &migrate_aad(old, cid, seq), &mut ct));
            let fr = tcp_frame_msg(&mut rx).await;
            let mut plain = fr.ciphertext;
            ok(sess.open_raw(fr.seq, &fr.seq.to_be_bytes(), &mut plain));
            let up: Vec<u8> = plain.iter().map(|b| b.to_ascii_uppercase()).collect();
            let aad = sess.tx_seq().to_be_bytes();
            let (seq, out) = ok(seal_payload(&mut sess, &aad, &up));
            let ct = out.get(HEADROOM..).unwrap_or_default();
            ok(write_tcp_frame(&mut w, cid, seq, ct).await);
        });

        let mut c = ok(ClientTransport::new(BIND, ok("127.0.0.1:9".parse()), tcp_addr, cid, pair().0, None));
        c.quality.note_blocked();
        assert!(ok(c.maybe_failover(&ek, &cfg).await));
        assert!(c.on_tcp());
        ok(c.send(b"hello").await);
        assert_eq!(ok(c.recv().await), b"HELLO");
        ok(server.await);
    }

    #[test]
    fn fec_reorder_and_burst_loss() {
        let (mut enc, mut dec) = (FecEncoder::default(), FecDecoder::default());
        let packets: Vec<Vec<u8>> = (0..8u64).map(|i| vec![i as u8 + 1; 64]).collect();
        let f = packets.iter().enumerate().find_map(|(i, p)| enc.push(i as u64, p)).expect("no fec");
        let h = parse_header(&f).expect("fec header");
        let (lens, xor) = (ok(parse_lens(&f, HEADER_LEN)), &f[HEADER_LEN + 16..]);
        // Reorder: deliver 6,2,0,4,7, then FEC, then 3; index 1 and 5 are lost.
        let feed = |d: &mut FecDecoder, i: usize| d.on_data(i as u64, &packets[i]);
        assert!([6, 2, 0, 4, 7].into_iter().all(|i| feed(&mut dec, i).is_none()));
        assert!(dec.on_fec(h.seq, lens, xor).is_none()); // two missing -> no recovery
        assert!(feed(&mut dec, 3).is_none());
        // Slots 1 and 5 remain missing: two losses are not recoverable.
        assert!(dec.on_data(3, &packets[3]).is_none());
        assert_eq!(dec.on_data(1, &packets[1]), Some((5, packets[5].clone())));
        let mut dec2 = FecDecoder::default();
        assert!([6, 2, 0, 4, 7, 3, 1].into_iter().all(|i| feed(&mut dec2, i).is_none()));
        assert_eq!(dec2.on_fec(h.seq, lens, xor).expect("single-loss recovery failed"), (5, packets[5].clone()));
    }

    #[tokio::test]
    async fn replayed_packet_cannot_hijack_address() {
        let cid = 0xC1C2C3C4C5C6C7C8u64;
        let (mut c, srv) = transports(cid);
        let hkey = c.epoch.keys.hdr;
        ok(c.send(b"legit").await);
        let (raw, from) = datagram(&srv).await;
        assert_eq!(ok(srv.handle_datagram(&raw, from)).len(), 1);
        let fake: SocketAddr = "127.0.0.1:54321".parse().unwrap_or_else(|_| unreachable!());
        let before = srv.addr_of(cid);
        let (h, _) = unmask_header(strip_hint(&raw).unwrap_or_default(), &hkey).expect("header");
        assert_eq!(data_aad(h), data_aad(h)); // AAD is address-independent (NAT-safe)
        assert!(matches!(srv.handle_datagram(&raw, fake), Err(TransportError::Crypto(kestrel_crypto::CryptoError::Replay))));
        assert_eq!(srv.addr_of(cid), before);
    }

    #[tokio::test]
    async fn spoofed_probe_without_valid_tag_is_not_answered() {
        let ((_, server_s), cid) = (pair(), 0x5151u64);
        let hkey = header_key(server_s.master_secret());
        let srv = server_peer(cid, server_s);
        let mut raw = vec![0u8; HEADER_LEN + 16];
        ok(write_header(&mut raw, UdpHeader { flags: FLAG_PROBE, conn_id: cid, seq: u64::MAX }));
        mask_raw(&mut raw, &hkey);
        assert!(ServerTransport::is_probe(strip_hint(&raw).unwrap_or_default(), &hkey).is_some());
        assert!(srv.check_probe(&raw).is_none());
    }

    #[tokio::test]
    async fn nat_rewritten_source_is_accepted_and_addr_updated_after_open() {
        let cid = 0x1234567887654321u64;
        let (c, srv) = transports(cid);
        let (srv_addr, stale) = (ok(srv.socket().local_addr()), ok("127.0.0.1:40000".parse()));
        ok(srv.peers.write()).get_mut(&cid).expect("peer").addr = stale;
        let nat_sock = ok(UdpSocket::bind("127.0.0.1:0").await);
        for first in [true, false] {
            let wire = packet(&mut c.session.lock().expect("session"), 0, cid, b"nat!");
            ok(nat_sock.send_to(&wire, srv_addr).await);
            let (raw, from) = datagram(&srv).await;
            let (id, addr, plain) = ok(srv.handle_datagram(&raw, from)).into_iter().next().expect("NAT packet rejected");
            assert_eq!(id, cid);
            assert_eq!(plain, b"nat!");
            assert_eq!(addr, if first { stale } else { from }); // two authenticated packets confirm roaming
            assert_ne!(from, stale);
        }
    }

    #[test]
    fn property_10k_mutated_packets() {
        let mut dec = FecDecoder::default();
        let mut state = 0xD1B54A32D192ED03u64;
        fn random(state: &mut u64) -> u64 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state
        }
        for i in 0..10_000u64 {
            let v: Vec<u8> = (0..(random(&mut state) as usize) % 2048).map(|_| random(&mut state) as u8).collect();
            let _ = parse_header(&v);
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
        }
    }

    #[tokio::test]
    async fn two_clients_isolation_and_full_failback() {
        let ((b_s, b_srv_s), ca, cb) = (pair(), 0xA000000000000001u64, 0xB000000000000002u64);
        let (mut a, srv) = transports(ca);
        let srv_addr = ok(srv.socket.local_addr());
        ok(srv.register(cb, srv_addr, b_srv_s));
        let srv = Arc::new(srv);
        let mut b = ok(ClientTransport::new(BIND, srv_addr, srv_addr, cb, b_s, None));
        ok(a.send(b"alpha").await);
        ok(b.send(b"beta").await);
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (raw, from) = datagram(&srv).await;
            seen.extend(ok(srv.handle_datagram(&raw, from)).into_iter().map(|out| out.2));
        }
        assert!(seen.contains(&b"alpha".to_vec()) && seen.contains(&b"beta".to_vec()));

        // TCP failover mock for client A.
        let (kp, listener) = (KemKeypair::generate(), ok(tokio::net::TcpListener::bind(BIND).await));
        let ek = kp.ek.clone();
        a.server_tcp = ok(listener.local_addr());
        tokio::spawn(async move {
            let (s, _sess) = accept_fallback(listener, kp, ca).await;
            let (r, _w) = s.into_split();
            assert!(matches!(spawn_tcp_reader(r).recv().await, Some(TcpMsg::Migration(..))));
        });

        let cfg = StealthConfig { stealth_psk: TEST_PSK, ..StealthConfig::default() };
        a.quality.note_blocked();
        assert!(ok(a.maybe_failover(&ek, &cfg).await));
        assert!(a.on_tcp());

        // UDP probe responder on the server side.
        let srv_probe = srv.clone();
        tokio::spawn(async move {
            for _ in 0..3 {
                let (raw, from) = datagram(&srv_probe).await;
                let h = srv_probe.check_probe(&raw).expect("probe");
                ok(srv_probe.reply_probe(h, from).await);
            }
        });

        ok(a.send_probes().await);
        let _ = tokio::time::timeout(Duration::from_millis(800), a.recv()).await;
        assert!(a.failback_done());
        assert!(!a.on_tcp());

        ok(a.send(b"after").await);
        let (raw, from) = datagram(&srv).await;
        for out in ok(srv.handle_datagram(&raw, from)) {
            assert_eq!(out.2, b"after");
        }
    }

    #[test]
    fn handshake_session_direction_roundtrip() {
        let (mut client_s, mut server_s) = pair();
        let plain = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0];
        let aad = data_aad(UdpHeader { flags: 0, conn_id: 42, seq: server_s.tx_seq() });
        let (seq, b) = ok(seal_payload(&mut server_s, &aad, &plain));
        let mut buf = BytesMut::from(&b[HEADROOM..]);
        ok(client_s.open_raw(seq, &aad, &mut buf));
        assert_eq!(buf.as_ref(), &plain);
    }

    #[tokio::test]
    async fn process_payload_returns_decrypted_ipv4() {
        let cid = 42u64;
        let (mut c, srv) = transports(cid);
        let sink = c.hopper.load(0).expect("primary");
        let payload = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0];
        ok(srv.send(cid, &payload).await);
        let mut raw = [0u8; 2048];
        let (n, _) = ok(sink.recv_from(&mut raw).await);
        let (hdr, p) = unmask_header(strip_hint(&raw[..n]).unwrap_or_default(), &c.epoch.keys.hdr).expect("bad header");
        let out = ok(c.process_payload(hdr, p, false).await).expect("no plaintext");
        assert_eq!(out.get(..2), Some(&[0x45, 0x00][..]));
        assert_eq!(out.as_slice(), &payload);
    }

    #[tokio::test]
    async fn rekey_datagram_rotates_server_epoch() {
        let (mut client, server) = pair();
        let (cid, addr) = (0xABCDEFu64, ([127, 0, 0, 1], 4242).into());
        let st = server_peer(cid, server);
        let old_key = ok(ok(st.epoch(cid)).lock()).keys.hdr;
        client.set_tx_seq(REKEY_THRESHOLD);
        let (frame, input) = ok(make_rekey_frame(&mut client, cid));
        let dg = ok(control_datagram(&frame, &old_key));
        ok(client.rekey(&input));
        assert_eq!(client.tx_seq(), 0);
        assert!(ok(st.handle_datagram(&dg, addr)).is_empty());
        let new_key = ok(ok(st.epoch(cid)).lock()).keys.hdr;
        assert_ne!(new_key, old_key);
    }

    #[test]
    fn fec_cross_direction_must_fail() {
        let m = [7u8; 32];
        let lens = [8u16; FEC_GROUP];
        let hdr = UdpHeader { flags: FLAG_FEC, conn_id: 1, seq: 0 };
        let (tx, rx) = (ok(fec_cipher(&m, true)), ok(fec_cipher(&m, false)));
        let (st, sr) = (fec_salt(&m, true), fec_salt(&m, false));
        for (cipher, salt, same) in [(&tx, &st, true), (&rx, &sr, false)] {
            let sealed = ok(seal_fec(cipher, salt, hdr, &lens, &[0xAA; 16]));
            assert_eq!(open_fec(&tx, &st, hdr, &sealed[HEADER_LEN..]).ok(), same.then_some((lens, vec![0xAA; 16])));
        }
    }

    #[test]
    fn header_mask_roundtrip() {
        let key = [7u8; 32];
        let hdr = data_aad(UdpHeader { flags: 0, conn_id: 42, seq: 9 });
        let mut raw = [hdr.as_slice(), &[0xAA; 32]].concat();
        mask_raw(&mut raw, &key);
        assert_ne!(raw.get(KEY_HINT_LEN..KEY_HINT_LEN + HEADER_LEN), Some(hdr.as_slice()));
        let (h, p) = unmask_header(strip_hint(&raw).expect("hint"), &key).expect("unmask");
        assert_eq!(h, UdpHeader { flags: 0, conn_id: 42, seq: 9 });
        assert_eq!(p, &[0xAA; 32]);
    }

    #[test]
    fn hop_port_schedule_is_deterministic() {
        let secret = [9u8; 32];
        let range = [30000u16, 30100];
        let a = derive_hop_port(&secret, 7, range);
        assert_eq!(a, derive_hop_port(&secret, 7, range));
        assert!((30000..=30100).contains(&a));
        assert!((30000..=30100).contains(&derive_hop_port(&secret, 8, range)));
    }

    #[test]
    fn header_roundtrip() {
        let h = UdpHeader { flags: 0, conn_id: 42, seq: 99 };
        let mut b = [0u8; HEADER_LEN];
        ok(write_header(&mut b, h));
        assert_eq!(parse_header(&b), Some(h));
        let mut bad = b;
        bad[0] |= 0x80;
        assert_eq!(parse_header(&bad), None);
    }
    #[test]
    fn rekey_grace_accepts_inflight_old_epoch_packet() {
        let (mut client, server) = pair();
        let mut epoch = ok(Epoch::new(&server));
        let shared = Mutex::new(server);
        let aad = data_aad(UdpHeader { flags: 0, conn_id: 7, seq: 1 });
        let (seq, b) = ok(seal_payload(&mut client, &aad, b"oldp"));
        ok(shared.lock()).set_tx_seq(REKEY_THRESHOLD);
        assert!(ok(epoch.poll(&shared, 7)).is_some());
        let mut buf = BytesMut::from(&b[HEADROOM..]);
        assert!(ok(shared.lock()).open_raw(seq, &aad, &mut buf.clone()).is_err());
        assert!(open_epoch(&shared, &epoch, seq, &aad, &mut buf).is_ok());
        assert_eq!(buf.as_ref(), b"oldp");
    }

    #[tokio::test]
    async fn server_rekey_reaches_client() {
        let cid = 0x52u64;
        let (mut cli, srv) = transports(cid);
        ok(srv.session(cid).expect("session").lock()).set_tx_seq(REKEY_THRESHOLD);
        ok(srv.send(cid, b"x").await);
        let want = *ok(ok(srv.session(cid).ok_or(TransportError::Length)).lock()).master_secret();
        for _ in 0..12 {
            let _ = cli.recv_once().await;
        }
        assert_eq!(*ok(cli.session.lock()).master_secret(), want);
    }

    fn epoch_control(epoch: &mut Epoch, session: &Mutex<Session>, frame: &[u8]) -> Result<Option<Vec<u8>>, TransportError> {
        let (h, ct) = frame_parts(frame).expect("control frame");
        epoch.control(session, h, ct, false)
    }

    #[tokio::test]
    async fn rekey_retries_lost_requests_and_ack() {
        for client_first in [true, false] {
            let (mut c, srv) = transports(7);
            let epoch = ok(srv.epoch(7));
            ok(if client_first { c.session.clone() } else { srv.session(7).expect("session") }.lock()).set_tx_seq(REKEY_THRESHOLD);
            let from = ([127, 0, 0, 1], c.probe_source_port()).into();
            let mut request = None;
            for attempt in 0..5 {
                // Lose three requests, then the first ACK.
                let wire = if client_first {
                    c.epoch.pending.iter_mut().for_each(|p| p.next = EpochInstant::now());
                    ok(c.maybe_rekey_send().await);
                    datagram(&srv).await.0
                } else {
                    ok(epoch.lock()).pending.iter_mut().for_each(|p| p.next = EpochInstant::now());
                    ok(srv.poll_control(7, false)).expect("request")
                };
                assert_eq!(&wire, request.get_or_insert_with(|| wire.clone()));
                if attempt < 3 {
                    continue;
                }
                let ack = if client_first {
                    ok(srv.handle_datagram(&wire, from));
                    srv.take_controls().pop().expect("ACK").1.to_vec()
                } else {
                    receive_control(&mut c, &wire).await;
                    datagram(&srv).await.0
                };
                if attempt == 3 {
                    continue;
                }
                let mut forged = ack.clone();
                *forged.last_mut().expect("tag") ^= 1;
                if client_first {
                    assert!(c.epoch.pending.is_some());
                    receive_control(&mut c, &forged).await;
                    assert!(c.epoch.pending.is_some());
                    receive_control(&mut c, &ack).await;
                    assert!(c.epoch.pending.is_none());
                } else {
                    assert!(srv.handle_datagram(&forged, from).is_err());
                    ok(srv.handle_datagram(&ack, from));
                    assert!(ok(epoch.lock()).pending.is_none());
                }
            }
            ok(c.send(b"recovered").await);
            let (wire, from) = datagram(&srv).await;
            assert_eq!(ok(srv.handle_datagram(&wire, from))[0].2, b"recovered");
            assert_eq!(*ok(c.session.lock()).master_secret(), *ok(srv.session(7).expect("session").lock()).master_secret());
        }
    }

    async fn receive_control(c: &mut ClientTransport, wire: &[u8]) {
        let key = if wire[..KEY_HINT_LEN] == key_hint(&c.epoch.keys.hdr) { c.epoch.keys.hdr } else { c.epoch.old.as_ref().expect("grace").keys.hdr };
        let (h, ct) = unmask_header(strip_hint(wire).expect("hint"), &key).expect("control header");
        assert!(matches!(h.flags, FLAG_REKEY | FLAG_REKEY_ACK));
        let _ = c.process_payload(h, ct, key != c.epoch.keys.hdr).await;
    }

    #[tokio::test]
    async fn rekey_in_tcp_preserves_fallback() {
        let (mut c, srv) = transports(0x7B);
        let (stream, peer) = tcp_pair().await;
        let (r, mut w) = peer.into_split();
        let mut rx = spawn_tcp_reader(r);
        let (r, w_client) = stream.into_split();
        c.install_tcp_fallback(r, w_client);
        for client_first in [true, false] {
            let shared = if client_first { c.session.clone() } else { srv.session(0x7B).expect("session") };
            ok(shared.lock()).set_tx_seq(REKEY_THRESHOLD);
            if !client_first {
                ok(ok(srv.epoch(0x7B)).lock()).old = None;
                c.epoch.old = None;
            }
            if client_first {
                ok(c.send(b"uninterrupted").await);
                let Some(TcpMsg::Control(h, ct)) = rx.recv().await else { panic!("0x52") };
                let ack = ok(srv.handle_control(h, &ct, false)).expect("ACK");
                ok(write_control(&mut w, &ack).await);
            } else {
                let frame = ok(srv.poll_control(0x7B, true)).expect("0x52");
                ok(write_control(&mut w, &frame).await);
            }
            for _ in 0..4 {
                let _ = c.recv_once().await;
            }
            if !client_first {
                let Some(TcpMsg::Control(h, ct)) = rx.recv().await else { panic!("ACK") };
                assert_eq!(h.flags, FLAG_REKEY_ACK);
                ok(srv.handle_control(h, &ct, false));
                ok(c.send(b"uninterrupted").await);
            }
            let fr = tcp_frame_msg(&mut rx).await;
            assert_eq!(ok(srv.open_tcp(fr.conn_id, fr.seq, &fr.ciphertext)), b"uninterrupted");
            assert_eq!(*ok(c.session.lock()).master_secret(), *ok(srv.session(0x7B).expect("session").lock()).master_secret());
            assert!(c.on_tcp());
            assert!(c.epoch.pending.is_none());
        }
    }

    #[tokio::test]
    async fn simultaneous_rekey_converges_and_expires() {
        for early in [true, false] {
            let (mut c, srv) = transports(7);
            for s in [&c.session, &srv.session(7).expect("session")] {
                ok(s.lock()).set_tx_seq(REKEY_THRESHOLD);
            }
            let (request, _) = ok(c.epoch.poll(&c.session, 7)).expect("client request");
            let losing = ok(srv.poll_control(7, true)).expect("server request");
            if early {
                assert!(ok(epoch_control(&mut c.epoch, &c.session, &losing)).is_none());
            }
            let (winner, body) = frame_parts(&request).expect("client frame");
            let ack = ok(srv.handle_control(winner, body, false)).expect("ACK");
            ok(epoch_control(&mut c.epoch, &c.session, &ack));
            for _ in 0..2 {
                assert!(ok(epoch_control(&mut c.epoch, &c.session, &losing)).is_none());
            }
            assert_eq!(*ok(c.session.lock()).master_secret(), *ok(srv.session(7).expect("session").lock()).master_secret());
            ok(c.send(b"converged").await);
            let (raw, from) = datagram(&srv).await;
            assert_eq!(ok(srv.handle_datagram(&raw, from))[0].2, b"converged");
            c.epoch.old.as_mut().expect("grace").until = EpochInstant::now() - Duration::from_secs(1);
            ok(c.epoch.poll(&c.session, 7));
            assert!(c.epoch.old.is_none());
            ok(c.session.lock()).set_tx_seq(REKEY_THRESHOLD);
            assert!(ok(c.epoch.poll(&c.session, 7)).is_some());
            c.epoch.old.as_mut().expect("pending grace").until = EpochInstant::now() - Duration::from_secs(1);
            assert!(matches!(c.epoch.poll(&c.session, 7), Err(TransportError::Timeout)));
        }
    }

    #[tokio::test]
    async fn server_rekey_reindex_hint() {
        let cid = 0x99u64;
        let (_c, st) = transports(cid);
        ok(st.session(cid).expect("session").lock()).set_tx_seq(REKEY_THRESHOLD);
        let old_hint = key_hint(&ok(ok(st.epoch(cid)).lock()).keys.hdr);
        ok(st.send(cid, b"x").await);
        let new_hint = key_hint(&ok(ok(st.epoch(cid)).lock()).keys.hdr);
        assert_ne!(old_hint, new_hint);
        let idx = ok(st.key_index.read());
        assert!(idx.contains_key(&old_hint), "grace hint missing");
        assert!(idx.contains_key(&new_hint));
        drop(idx);
        {
            let epoch = ok(st.epoch(cid));
            ok(epoch.lock()).old.as_mut().expect("old").until = EpochInstant::now();
            ok(epoch.lock()).pending = None;
        }
        ok(st.poll_control(cid, false));
        assert!(!ok(st.key_index.read()).contains_key(&old_hint), "expired hint still indexed");
        assert!(st.remove_if_inactive(cid, Duration::ZERO) && ok(st.key_index.read()).is_empty());
    }
    #[tokio::test]
    async fn udp_eperm_does_not_reconnect_while_tcp_alive() {
        let (mut c, _peer) = fallback_client(7).await;
        c.note_probe_blocked();
        assert!(!c.tcp_fallback_expired());
    }

    #[tokio::test]
    async fn after_backoff_expires_udp_resumes_with_same_ip() {
        let (mut c, _peer) = fallback_client(9).await;
        let cid = c.conn_id;
        c.note_probe_blocked();
        assert!(!c.tcp_fallback_expired()); // EPERM backoff still active
        c.tcp_since = Some(Instant::now() - Duration::from_secs(60));
        c.last_eperm = Some(Instant::now() - Duration::from_secs(10));
        assert!(c.tcp_fallback_expired());
        c.leave_tcp_fallback();
        assert_eq!(c.conn_id, cid);
    }
    #[tokio::test]
    async fn idle_tcp_fallback_does_not_emit_disconnect() {
        let (mut c, _peer) = fallback_client(11).await;
        assert!(c.tcp_fallback_expired());
        let ev = tokio::time::timeout(Duration::from_millis(200), c.recv_once()).await.ok().flatten();
        assert!(!matches!(ev, Some(Ok(RecvEvent::TcpDisconnected))));
        assert!(c.on_tcp()); // TCP path stays alive until Pong
    }
    #[tokio::test]
    async fn tcp_fallback_keepalive_refreshes_last_sent() {
        let (mut c, _peer) = fallback_client(13).await;
        c.last_data_sent = Instant::now() - Duration::from_secs(90);
        ok(c.maybe_keepalive().await);
        assert!(c.last_data_sent.elapsed() < Duration::from_secs(2));
    }
}
