#![forbid(unsafe_code)]

//! Kestrel crypto core: hybrid X25519 + ML-KEM-768, BLAKE3 KDF,
//! runtime-adaptive AEAD, in-place zero-copy framing, anti-replay.

use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use blake3::derive_key;
use bytes::BytesMut;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use inout::InOutBuf;
use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem768, Seed,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const HEADROOM: usize = 64;
pub const TAG_LEN: usize = 16;
/// Wire format version 2.0.0 — full-transcript binding, rekey epochs and EK rotation.
pub const WIRE_VERSION: u8 = 2;
/// Rekey after 2^20 packets on one directional key.
pub const REKEY_THRESHOLD: u64 = 1 << 20;
pub const REKEY_MAGIC: u8 = 0x52;
const KDF_CTX: &str = "Kestrel-v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    Length,
    Aead,
    Kem,
    Nonce,
    Replay,
    LowOrder,
}

/// Constant-time byte comparison (stealth tags, tokens).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Reject low-order / identity X25519 shares and all-zero shared secrets.
fn check_contributory(ss: &SharedSecret) -> Result<(), CryptoError> {
    if !ss.was_contributory() || ss.as_bytes().iter().all(|b| *b == 0) {
        return Err(CryptoError::LowOrder);
    }
    Ok(())
}

fn hw_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes") && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

#[derive(Debug, Clone)]
enum CipherAlg {
    Aes(Box<Aes256Gcm>),
    ChaCha(XChaCha20Poly1305),
}

/// AEAD key material is owned by a `Zeroizing` field, so it is wiped on drop.
#[derive(Debug, Clone)]
pub struct Cipher {
    key: Zeroizing<[u8; 32]>,
    alg: CipherAlg,
}

impl Cipher {
    pub fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        let key = Zeroizing::new(*key);
        let alg = if hw_aes() {
            CipherAlg::Aes(Box::new(Aes256Gcm::new_from_slice(&key[..]).map_err(|_| CryptoError::Aead)?))
        } else {
            CipherAlg::ChaCha(XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| CryptoError::Aead)?)
        };
        Ok(Self { key, alg })
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl ZeroizeOnDrop for Cipher {}

/// BytesMut with 64 bytes of reserved headroom; payload starts at HEADROOM.
pub fn alloc(len: usize) -> BytesMut {
    let body = match len.checked_add(HEADROOM) {
        Some(v) => v,
        None => return BytesMut::new(),
    };
    let total = match body.checked_add(TAG_LEN) {
        Some(v) => v,
        None => return BytesMut::new(),
    };
    if total > isize::MAX as usize {
        return BytesMut::new();
    }
    let mut b = BytesMut::with_capacity(total);
    b.resize(body, 0);
    b
}

fn aes_nonce(salt: &[u8; 16], seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&salt[..4]);
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

fn chacha_nonce(salt: &[u8; 16], seq: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(salt);
    n[16..24].copy_from_slice(&seq.to_be_bytes());
    n
}

/// In-place seal: ciphertext overwrites plaintext, tag appended. Headroom untouched.
pub fn seal(cipher: &Cipher, salt: &[u8; 16], seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
    if buf.len() < HEADROOM || buf.capacity() < buf.len() + TAG_LEN {
        return Err(CryptoError::Length);
    }
    let tag = {
        let (_, body) = buf.split_at_mut(HEADROOM);
        match &cipher.alg {
            CipherAlg::Aes(c) => {
                let n = aes_nonce(salt, seq);
                let nonce = aes_gcm::Nonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                c.encrypt_inout_detached(&nonce, aad, InOutBuf::from(body)).map_err(|_| CryptoError::Aead)?
            }
            CipherAlg::ChaCha(c) => {
                let n = chacha_nonce(salt, seq);
                let nonce = XNonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                c.encrypt_inout_detached(&nonce, aad, InOutBuf::from(body)).map_err(|_| CryptoError::Aead)?
            }
        }
    };
    buf.extend_from_slice(tag.as_slice());
    Ok(())
}

/// In-place open for buffers whose ciphertext starts at index 0.
pub fn open0(cipher: &Cipher, salt: &[u8; 16], seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
    if buf.len() < TAG_LEN {
        return Err(CryptoError::Length);
    }
    let tag_bytes = buf.split_off(buf.len() - TAG_LEN);
    let ok = match &cipher.alg {
        CipherAlg::Aes(c) => {
            let n = aes_nonce(salt, seq);
            let nonce = aes_gcm::Nonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
            let tag = aes_gcm::Tag::try_from(&tag_bytes[..]).map_err(|_| CryptoError::Aead)?;
            c.decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf.as_mut()), &tag).is_ok()
        }
        CipherAlg::ChaCha(c) => {
            let n = chacha_nonce(salt, seq);
            let nonce = XNonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
            let tag = chacha20poly1305::Tag::try_from(&tag_bytes[..]).map_err(|_| CryptoError::Aead)?;
            c.decrypt_inout_detached(&nonce, aad, InOutBuf::from(buf.as_mut()), &tag).is_ok()
        }
    };
    if !ok {
        return Err(CryptoError::Aead);
    }
    Ok(())
}

/// In-place open: tag stripped, plaintext left at HEADROOM. Zero-panic on short buffers.
pub fn open(cipher: &Cipher, salt: &[u8; 16], seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
    if buf.len() < HEADROOM + TAG_LEN {
        return Err(CryptoError::Length);
    }
    let split = buf.len() - TAG_LEN;
    let mut tag_bytes = [0u8; TAG_LEN];
    match buf.get(split..) {
        Some(t) => tag_bytes.copy_from_slice(t),
        None => return Err(CryptoError::Length),
    }
    {
        let (_, body) = buf.split_at_mut(HEADROOM);
        let ct = match body.get_mut(..split - HEADROOM) {
            Some(v) => v,
            None => return Err(CryptoError::Length),
        };
        match &cipher.alg {
            CipherAlg::Aes(c) => {
                let n = aes_nonce(salt, seq);
                let nonce = aes_gcm::Nonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                let tag = aes_gcm::Tag::try_from(&tag_bytes[..]).map_err(|_| CryptoError::Aead)?;
                c.decrypt_inout_detached(&nonce, aad, InOutBuf::from(ct), &tag).map_err(|_| CryptoError::Aead)?;
            }
            CipherAlg::ChaCha(c) => {
                let n = chacha_nonce(salt, seq);
                let nonce = XNonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                let tag = chacha20poly1305::Tag::try_from(&tag_bytes[..]).map_err(|_| CryptoError::Aead)?;
                c.decrypt_inout_detached(&nonce, aad, InOutBuf::from(ct), &tag).map_err(|_| CryptoError::Aead)?;
            }
        }
    }
    buf.truncate(split);
    Ok(())
}

/// Sliding anti-replay bitmap, 8192 packets with lazy word shifting.
pub const REPLAY_WINDOW: usize = 8192;
const REPLAY_WORDS: usize = REPLAY_WINDOW / 64;
#[derive(Debug)]
pub struct ReplayWindow {
    last: u64,
    bits: [u64; REPLAY_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self { last: 0, bits: [0; REPLAY_WORDS] }
    }
}

impl ReplayWindow {
    /// Read-only membership test. Nothing here consumes a sequence number.
    pub fn check(&self, seq: u64) -> bool {
        if seq > self.last {
            return true;
        }
        let diff = self.last - seq;
        if diff >= REPLAY_WINDOW as u64 {
            return false;
        }
        let d = diff as usize;
        self.bits.get(d / 64).copied().unwrap_or(0) & (1u64 << (d % 64)) == 0
    }

    /// Advance the window. Call only after the AEAD tag has verified.
    pub fn commit(&mut self, seq: u64) {
        if seq > self.last {
            let diff = seq - self.last;
            if diff >= REPLAY_WINDOW as u64 {
                self.bits.fill(0);
            } else {
                let d = diff as usize;
                let w = d / 64;
                let b = d % 64;
                if b == 0 {
                    for i in (w..REPLAY_WORDS).rev() {
                        self.bits[i] = self.bits[i - w];
                    }
                } else {
                    for i in (w + 1..REPLAY_WORDS).rev() {
                        self.bits[i] = (self.bits[i - w] << b) | (self.bits[i - w - 1] >> (64 - b));
                    }
                    self.bits[w] = self.bits[0] << b;
                }
                for word in self.bits.iter_mut().take(w) {
                    *word = 0;
                }
            }
            self.last = seq;
        }
        let diff = self.last - seq;
        if diff >= REPLAY_WINDOW as u64 {
            return;
        }
        let d = diff as usize;
        if let Some(word) = self.bits.get_mut(d / 64) {
            *word |= 1u64 << (d % 64);
        }
    }

    /// Test-only footgun: production must use `check → open → commit` so that
    /// a replay slot is never consumed by an unauthenticated packet.
    #[doc(hidden)]
    pub fn accept_unchecked_for_tests(&mut self, seq: u64) -> bool {
        if !self.check(seq) {
            return false;
        }
        self.commit(seq);
        true
    }
}

/// Established session with directional keys/salts, replay protection and epochs.
#[derive(Debug)]
pub struct Session {
    master: Zeroizing<[u8; 32]>,
    tx: Cipher,
    cipher_rx: Cipher,
    salt_tx: Zeroizing<[u8; 16]>,
    salt_rx: Zeroizing<[u8; 16]>,
    tx_seq: u64,
    rx: ReplayWindow,
    initiator: bool,
}

impl Session {
    /// Direction role used for FEC key separation (client = initiator).
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    pub fn seal(&mut self, aad: &[u8], buf: &mut BytesMut) -> Result<u64, CryptoError> {
        if self.tx_seq == u64::MAX {
            return Err(CryptoError::Nonce);
        }
        let seq = self.tx_seq;
        seal(&self.tx, &self.salt_tx, seq, aad, buf)?;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or(CryptoError::Nonce)?;
        Ok(seq)
    }

    pub fn open(&mut self, seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
        if !self.rx.check(seq) {
            return Err(CryptoError::Replay);
        }
        open(&self.cipher_rx, &self.salt_rx, seq, aad, buf)?;
        self.rx.commit(seq);
        Ok(())
    }

    /// Decrypt a buffer whose ciphertext starts at index 0.
    pub fn open_raw(&mut self, seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
        if !self.rx.check(seq) {
            return Err(CryptoError::Replay);
        }
        open0(&self.cipher_rx, &self.salt_rx, seq, aad, buf)?;
        self.rx.commit(seq);
        Ok(())
    }

    pub fn tx_seq(&self) -> u64 {
        self.tx_seq
    }
    /// Advance the counter (used by rekey testing and by sequence pre-allocation).
    pub fn set_tx_seq(&mut self, seq: u64) {
        self.tx_seq = self.tx_seq.max(seq);
    }
    pub fn master_secret(&self) -> &[u8; 32] {
        &self.master
    }
    pub fn needs_rekey(&self) -> bool {
        self.tx_seq >= REKEY_THRESHOLD
    }

    /// Enter the next epoch. `input` is the output of `rekey_input(old_master, seed)`.
    /// Old keys (including the AEAD key schedules) are dropped and zeroized.
    pub fn rekey(&mut self, input: &[u8; 32]) -> Result<(), CryptoError> {
        let master = Zeroizing::new(derive_key("Kestrel-v2/rekey", input));
        let (k_tx, k_rx, s_tx, s_rx) = directional_keys(&master, self.initiator);
        self.master = master;
        self.tx = Cipher::new(&k_tx)?;
        self.cipher_rx = Cipher::new(&k_rx)?;
        self.salt_tx = Zeroizing::new(s_tx);
        self.salt_rx = Zeroizing::new(s_rx);
        self.tx_seq = 0;
        self.rx = ReplayWindow::default();
        Ok(())
    }
}

/// AAD for a v2 `0x52` rekey frame: conn_id || seq.
pub fn rekey_aad(conn_id: u64, seq: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&conn_id.to_be_bytes());
    out[8..].copy_from_slice(&seq.to_be_bytes());
    out
}

/// Fresh random epoch seed (32 bytes).
pub fn rekey_seed() -> Result<[u8; 32], CryptoError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| CryptoError::Nonce)?;
    Ok(seed)
}

/// Mix a fresh seed into the current master to obtain the next epoch input.
pub fn rekey_input(old_master: &[u8; 32], seed: &[u8; 32]) -> [u8; 32] {
    let mut input = Zeroizing::new(Vec::with_capacity(64));
    input.extend_from_slice(old_master);
    input.extend_from_slice(seed);
    derive_key("Kestrel-v2/rekey-seed", &input)
}

/// Build `0x52 | conn_id(8) | len(2) | seq(8) | AEAD(seed)`.
/// Returns the frame and the new epoch input; apply `Session::rekey` after the
/// frame has been written to the peer.
pub fn make_rekey_frame(session: &mut Session, conn_id: u64) -> Result<(Vec<u8>, [u8; 32]), CryptoError> {
    let seed = rekey_seed()?;
    let input = rekey_input(session.master_secret(), &seed);
    let mut b = alloc(32);
    if let Some(p) = b.get_mut(HEADROOM..HEADROOM + 32) {
        p.copy_from_slice(&seed);
    }
    let seq = {
        let aad = rekey_aad(conn_id, session.tx_seq());
        session.seal(&aad, &mut b)?
    };
    let ct = b.get(HEADROOM..).ok_or(CryptoError::Length)?.to_vec();
    let len = u16::try_from(ct.len()).map_err(|_| CryptoError::Length)?;
    let mut out = Vec::with_capacity(19 + ct.len());
    out.push(REKEY_MAGIC);
    out.extend_from_slice(&conn_id.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ct);
    Ok((out, input))
}

/// Recover the new epoch input from a rekey frame ciphertext.
pub fn parse_rekey_frame(conn_id: u64, seq: u64, ct: &[u8], session: &mut Session) -> Result<[u8; 32], CryptoError> {
    if ct.len() != 32 + TAG_LEN {
        return Err(CryptoError::Length);
    }
    let mut b = BytesMut::from(ct);
    let aad = rekey_aad(conn_id, seq);
    session.open_raw(seq, &aad, &mut b)?;
    let seed: [u8; 32] = b.as_ref().try_into().map_err(|_| CryptoError::Length)?;
    Ok(rekey_input(session.master_secret(), &seed))
}

/// Time-bounded KEM key set: primary key plus 2–3 rotated encapsulation keys.
pub struct KemKeySet {
    keys: Vec<KeyEntry>,
}

struct KeyEntry {
    ek: Vec<u8>,
    dk: DecapsulationKey<MlKem768>,
    valid_from: u64,
    valid_until: u64,
}

impl KemKeySet {
    pub fn new(primary: KemKeypair) -> Self {
        Self { keys: vec![KeyEntry { ek: primary.ek, dk: primary.dk, valid_from: 0, valid_until: u64::MAX }] }
    }
    pub fn add(&mut self, seed: [u8; 64], valid_from: u64, valid_until: u64) -> Result<(), CryptoError> {
        if valid_from >= valid_until {
            return Err(CryptoError::Length);
        }
        let kp = KemKeypair::from_seed(seed)?;
        self.keys.push(KeyEntry { ek: kp.ek, dk: kp.dk, valid_from, valid_until });
        Ok(())
    }
    /// Short key identifier sent in the v2 ClientHello so the server knows
    /// which KEM key the client used (ML-KEM implicit rejection makes trial
    /// decapsulation impossible).
    pub fn id_of(ek: &[u8]) -> [u8; 4] {
        let h = blake3::hash(ek);
        let mut id = [0u8; 4];
        if let Some(v) = h.as_bytes().get(..4) {
            id.copy_from_slice(v);
        }
        id
    }
    pub fn active_eks(&self, now: u64) -> Vec<Vec<u8>> {
        self.keys.iter().filter(|k| now >= k.valid_from && now < k.valid_until).map(|k| k.ek.clone()).collect()
    }
    fn entry(&self, id: Option<[u8; 4]>, now: u64) -> Result<&KeyEntry, CryptoError> {
        match id {
            Some(id) => self.keys.iter().find(|k| Self::id_of(&k.ek) == id && now >= k.valid_from && now < k.valid_until).ok_or(CryptoError::Kem),
            None => self.keys.first().ok_or(CryptoError::Kem),
        }
    }
}

pub struct KemKeypair {
    pub dk: DecapsulationKey<MlKem768>,
    pub ek: Vec<u8>,
}

impl KemKeypair {
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        Self { dk, ek: ek.to_bytes().as_slice().to_vec() }
    }

    pub fn from_seed(seed: [u8; 64]) -> Result<Self, CryptoError> {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed));
        let ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        Ok(Self { dk, ek })
    }
}

pub struct Offer {
    secret: EphemeralSecret,
    pub x_pk: [u8; 32],
    pub kem_ct: Vec<u8>,
    pqss: Zeroizing<[u8; 32]>,
}

pub fn client_offer(server_ek: &[u8]) -> Result<Offer, CryptoError> {
    if server_ek.is_empty() {
        return Err(CryptoError::Length);
    }
    let secret = EphemeralSecret::random();
    let x_pk = PublicKey::from(&secret).to_bytes();
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(server_ek).map_err(|_| CryptoError::Kem)?;
    let (ct, ss) = ek.encapsulate();
    let mut pq = [0u8; 32];
    pq.copy_from_slice(ss.as_slice());
    Ok(Offer { secret, x_pk, kem_ct: ct.as_slice().to_vec(), pqss: Zeroizing::new(pq) })
}

pub struct Accepted {
    pub x_pk: [u8; 32],
    pub session: Session,
}

/// Everything the server needs to run a v2 hybrid handshake. The full wire
/// records are bound into the KDF, so any tampering with extension order,
/// ALPN or SNI changes the session key and breaks the assign frame.
pub struct HandshakeInput<'a> {
    pub ek_id: Option<[u8; 4]>,
    pub client_x_pk: &'a [u8],
    pub kem_ct: &'a [u8],
    pub client_hello: &'a [u8],
    pub server_hello: &'a [u8],
    pub now: u64,
}

/// Wire-v2 transcript: BLAKE3(full_client_hello || full_server_hello || kem_ct).
pub fn transcript_hash(client_hello: &[u8], server_hello: &[u8], kem_ct: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(client_hello);
    h.update(server_hello);
    h.update(kem_ct);
    *h.finalize().as_bytes()
}

/// Server ephemeral share. Created before the ServerHello so the full record
/// can be fed into the transcript hash.
pub struct ServerOffer {
    secret: EphemeralSecret,
    pub x_pk: [u8; 32],
}

pub fn server_offer() -> ServerOffer {
    let secret = EphemeralSecret::random();
    let x_pk = PublicKey::from(&secret).to_bytes();
    ServerOffer { secret, x_pk }
}

pub fn server_accept(offer: ServerOffer, kp: &KemKeySet, input: HandshakeInput<'_>) -> Result<Accepted, CryptoError> {
    if input.client_x_pk.len() != 32 || input.kem_ct.len() != 1088 {
        return Err(CryptoError::Length);
    }
    let mut cx = [0u8; 32];
    cx.copy_from_slice(input.client_x_pk);
    let ss_x = offer.secret.diffie_hellman(&PublicKey::from(cx));
    check_contributory(&ss_x)?;
    let x_pk = offer.x_pk;
    let entry = kp.entry(input.ek_id, input.now)?;
    let ss_pq = entry.dk.decapsulate_slice(input.kem_ct).map_err(|_| CryptoError::Kem)?;
    let mut pq = [0u8; 32];
    pq.copy_from_slice(ss_pq.as_slice());
    let th = transcript_hash(input.client_hello, input.server_hello, input.kem_ct);
    let session = derive(ss_x, &Zeroizing::new(pq), &th, false)?;
    Ok(Accepted { x_pk, session })
}

pub fn client_finish(offer: Offer, server_x_pk: &[u8], client_hello: &[u8], server_hello: &[u8]) -> Result<Session, CryptoError> {
    if server_x_pk.len() != 32 {
        return Err(CryptoError::Length);
    }
    let mut sx = [0u8; 32];
    sx.copy_from_slice(server_x_pk);
    let ss_x = offer.secret.diffie_hellman(&PublicKey::from(sx));
    check_contributory(&ss_x)?;
    let th = transcript_hash(client_hello, server_hello, &offer.kem_ct);
    derive(ss_x, &offer.pqss, &th, true)
}

fn directional_keys(master: &[u8; 32], initiator: bool) -> ([u8; 32], [u8; 32], [u8; 16], [u8; 16]) {
    let k_c2s = derive_key("Kestrel-v2/c2s", master);
    let k_s2c = derive_key("Kestrel-v2/s2c", master);
    let s_c2s = derive_key("Kestrel-v2/salt-c2s", master);
    let s_s2c = derive_key("Kestrel-v2/salt-s2c", master);
    let mut st = [0u8; 16];
    let mut sr = [0u8; 16];
    st.copy_from_slice(&s_c2s[..16]);
    sr.copy_from_slice(&s_s2c[..16]);
    if initiator { (k_c2s, k_s2c, st, sr) } else { (k_s2c, k_c2s, sr, st) }
}

fn derive(ss_x: SharedSecret, pqss: &Zeroizing<[u8; 32]>, transcript: &[u8], initiator: bool) -> Result<Session, CryptoError> {
    let mut input = Zeroizing::new(Vec::with_capacity(96));
    input.extend_from_slice(ss_x.as_bytes());
    input.extend_from_slice(&pqss[..]);
    input.extend_from_slice(transcript);
    let master = Zeroizing::new(derive_key(KDF_CTX, &input));
    let (tx_key, rx_key, salt_tx, salt_rx) = directional_keys(&master, initiator);
    Ok(Session {
        master,
        tx: Cipher::new(&tx_key)?,
        cipher_rx: Cipher::new(&rx_key)?,
        salt_tx: Zeroizing::new(salt_tx),
        salt_rx: Zeroizing::new(salt_rx),
        tx_seq: 0,
        rx: ReplayWindow::default(),
        initiator,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T>(r: Result<T, CryptoError>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => panic!("unexpected crypto error: {e:?}"),
        }
    }

    #[test]
    fn hybrid_exchange_both_directions() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let ct = offer.kem_ct.clone();
        let xc = offer.x_pk;
        let accepted = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &xc, kem_ct: &ct, client_hello: &[], server_hello: &[], now: 0 }));
        let mut client = ok(client_finish(offer, &accepted.x_pk, &[], &[]));
        let mut server = accepted.session;
        let mut b = alloc(24);
        b[HEADROOM..].copy_from_slice(b"client-to-server payload");
        let seq = ok(client.seal(b"aad", &mut b));
        ok(server.open(seq, b"aad", &mut b));
        assert_eq!(&b[HEADROOM..], b"client-to-server payload");
        let mut b2 = alloc(14);
        b2[HEADROOM..].copy_from_slice(b"server reply!!");
        let seq2 = ok(server.seal(b"aad", &mut b2));
        ok(client.open(seq2, b"aad", &mut b2));
        assert_eq!(&b2[HEADROOM..], b"server reply!!");
    }

    #[test]
    fn tamper_and_truncation_rejected() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let accepted =
            ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
        let mut client = ok(client_finish(offer, &accepted.x_pk, &[], &[]));
        let mut b = alloc(8);
        b[HEADROOM..].copy_from_slice(b"12345678");
        ok(client.seal(b"hdr", &mut b));
        let last = b.len() - 1;
        if let Some(v) = b.get_mut(last) {
            *v ^= 1;
        }
        assert!(client.open(0, b"hdr", &mut b).is_err());
        let mut short = BytesMut::from(&b"short"[..]);
        assert!(client.open(1, b"hdr", &mut short).is_err());
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::default();
        assert!(w.accept_unchecked_for_tests(1));
        assert!(!w.accept_unchecked_for_tests(1));
        assert!(w.accept_unchecked_for_tests(2));
        assert!(w.accept_unchecked_for_tests(1000));
        assert!(w.accept_unchecked_for_tests(500));
        assert!(!w.accept_unchecked_for_tests(500));
        assert!(w.accept_unchecked_for_tests(3000));
        assert!(!w.accept_unchecked_for_tests(2));
    }

    #[test]
    fn replay_window_rejects_forged_seq() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let acc = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
        let mut client = ok(client_finish(offer, &acc.x_pk, &[], &[]));
        let mut server = acc.session;
        let mut b = alloc(8);
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(b"legit123");
        }
        let seq = ok(client.seal(b"aad", &mut b));
        let mut forged = b.clone();
        let last_index = forged.len() - 1;
        if let Some(last) = forged.get_mut(last_index) {
            *last ^= 0xFF;
        }
        assert!(server.open(u64::MAX, b"aad", &mut forged).is_err());
        assert!(server.open(seq, b"aad", &mut b).is_ok());
        assert_eq!(&b[HEADROOM..], b"legit123");
    }

    #[test]
    fn replay_window_boundaries() {
        let mut w = ReplayWindow::default();
        assert!(w.accept_unchecked_for_tests(0));
        assert!(!w.accept_unchecked_for_tests(0));
        assert!(w.accept_unchecked_for_tests(8191));
        assert!(w.accept_unchecked_for_tests(1000));
        assert!(!w.accept_unchecked_for_tests(1000));
        assert!(w.accept_unchecked_for_tests(8192));
        assert!(!w.accept_unchecked_for_tests(0));
        assert!(w.accept_unchecked_for_tests(8193));
        assert!(!w.accept_unchecked_for_tests(1000));
    }

    #[test]
    fn replay_window_matches_naive_model() {
        let mut w = ReplayWindow::default();
        let mut seen = std::collections::HashSet::new();
        let mut max = 0u64;
        let mut st = 0x9E3779B97F4A7C15u64;
        for _ in 0..100_000 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            let seq = st % 16384;
            let want = seq > max || (max - seq < 8192 && !seen.contains(&seq));
            assert_eq!(w.accept_unchecked_for_tests(seq), want, "seq={seq} max={max}");
            if want {
                max = max.max(seq);
                seen.insert(seq);
                seen.retain(|s| max - *s < 8192);
            }
        }
    }

    #[test]
    fn nonce_exhaustion_is_an_error() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let acc = ok(server_accept(server_offer(), &KemKeySet::new(kp), HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
        let mut s = ok(client_finish(offer, &acc.x_pk, &[], &[]));
        s.tx_seq = u64::MAX - 1;
        let mut b = alloc(4);
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(b"last");
        }
        assert_eq!(ok(s.seal(b"aad", &mut b)), u64::MAX - 1);
        let mut b2 = alloc(4);
        if let Some(p) = b2.get_mut(HEADROOM..) {
            p.copy_from_slice(b"over");
        }
        assert_eq!(s.seal(b"aad", &mut b2), Err(CryptoError::Nonce));
    }

    #[test]
    fn open0_decrypts_without_headroom() {
        let salt = [7u8; 16];
        let cipher = ok(Cipher::new(&[9u8; 32]));
        let mut b = alloc(4);
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(b"ping");
        }
        let _ = seal(&cipher, &salt, 3, b"aad", &mut b);
        let raw = b.get(HEADROOM..).unwrap_or_default().to_vec();
        let mut buf = BytesMut::from(raw.as_slice());
        ok(open0(&cipher, &salt, 3, b"aad", &mut buf));
        assert_eq!(buf.as_ref(), b"ping");
    }

    #[test]
    fn open0_20byte_17byte_aad() {
        let salt = [7u8; 16];
        let cipher = ok(Cipher::new(&[9u8; 32]));
        let plain = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0];
        let aad = [0u8, 17, 34, 51, 68, 85, 102, 119, 136, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut b = alloc(plain.len());
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(&plain);
        }
        let _ = seal(&cipher, &salt, 0, &aad, &mut b);
        let raw = b.get(HEADROOM..).unwrap_or_default().to_vec();
        let mut buf = BytesMut::from(raw.as_slice());
        ok(open0(&cipher, &salt, 0, &aad, &mut buf));
        assert_eq!(buf.as_ref(), &plain);
    }

    #[test]
    fn wire_v2_transcript_binds_full_handshake_records() {
        let keys = KemKeySet::new(KemKeypair::generate());
        let ek = keys.active_eks(0).first().cloned().unwrap_or_default();
        let offer = ok(client_offer(&ek));
        let ch = b"full client hello v2";
        let sh = b"full server hello v2";
        let acc = ok(server_accept(server_offer(), &keys, HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: ch, server_hello: sh, now: 0 }));
        let mut client = ok(client_finish(offer, &acc.x_pk, ch, sh));
        let mut server = acc.session;
        let mut b = alloc(8);
        if let Some(p) = b.get_mut(HEADROOM..) {
            p.copy_from_slice(b"bound123");
        }
        let seq = ok(client.seal(b"aad", &mut b));
        ok(server.open(seq, b"aad", &mut b));

        // Any mutation of either wire record changes the transcript, hence the KDF.
        let mut bad_ch = ch.to_vec();
        if let Some(v) = bad_ch.first_mut() {
            *v ^= 1;
        }
        let mut bad_sh = sh.to_vec();
        if let Some(v) = bad_sh.first_mut() {
            *v ^= 1;
        }
        assert_ne!(transcript_hash(ch, sh, b"ct"), transcript_hash(&bad_ch, sh, b"ct"));
        assert_ne!(transcript_hash(ch, sh, b"ct"), transcript_hash(ch, &bad_sh, b"ct"));
    }

    #[test]
    fn wire_v2_rekey_resets_epoch_and_wipes_old_keys() {
        let keys = KemKeySet::new(KemKeypair::generate());
        let offer = ok(client_offer(&keys.active_eks(0).first().cloned().unwrap_or_default()));
        let acc = ok(server_accept(server_offer(), &keys, HandshakeInput { ek_id: None, client_x_pk: &offer.x_pk, kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 }));
        let mut client = ok(client_finish(offer, &acc.x_pk, &[], &[]));
        let mut server = acc.session;
        let mut old = alloc(8);
        if let Some(p) = old.get_mut(HEADROOM..) {
            p.copy_from_slice(b"prerekey");
        }
        let old_seq = ok(server.seal(b"aad", &mut old));
        let old_master = *server.master_secret();
        let seed = ok(rekey_seed());
        let input = rekey_input(&old_master, &seed);
        ok(client.rekey(&input));
        ok(server.rekey(&input));
        assert_eq!(server.tx_seq(), 0);
        assert!(client.open(old_seq, b"aad", &mut old).is_err());
        assert_ne!(*client.master_secret(), old_master);
    }

    #[test]
    fn wire_v2_key_rotation_selects_active_ek() {
        let mut keys = KemKeySet::new(KemKeypair::generate());
        let rotated_seed = [7u8; 64];
        ok(keys.add(rotated_seed, 100, 200));
        let rotated_ek = keys.active_eks(150).last().cloned().unwrap_or_default();
        let offer = ok(client_offer(&rotated_ek));
        let id = KemKeySet::id_of(&rotated_ek);
        fn hi<'a>(offer: &'a Offer, ek_id: Option<[u8; 4]>, ct: &'a [u8], now: u64) -> HandshakeInput<'a> {
            HandshakeInput { ek_id, client_x_pk: &offer.x_pk, kem_ct: ct, client_hello: &[], server_hello: &[], now }
        }
        let good = ok(server_accept(server_offer(), &keys, hi(&offer, Some(id), &offer.kem_ct, 150)));
        // Expired or unknown key ids are rejected outright.
        assert!(server_accept(server_offer(), &keys, hi(&offer, Some(id), &offer.kem_ct, 250)).is_err());
        assert!(server_accept(server_offer(), &keys, hi(&offer, Some([0u8; 4]), &offer.kem_ct, 150)).is_err());
        // A key id pointing at the primary key yields a different session key
        // (ML-KEM implicit rejection means decapsulation itself does not fail).
        let primary = keys.active_eks(0).first().cloned().unwrap_or_default();
        let primary_id = KemKeySet::id_of(&primary);
        let wrong = ok(server_accept(server_offer(), &keys, hi(&offer, Some(primary_id), &offer.kem_ct, 150)));
        assert_ne!(*good.session.master_secret(), *wrong.session.master_secret());
    }

    #[test]
    fn low_order_x25519_share_is_rejected() {
        let keys = KemKeySet::new(KemKeypair::generate());
        let ek = keys.active_eks(0).first().cloned().unwrap_or_default();
        let offer = ok(client_offer(&ek));
        let res = server_accept(server_offer(), &keys, HandshakeInput { ek_id: None, client_x_pk: &[0u8; 32], kem_ct: &offer.kem_ct, client_hello: &[], server_hello: &[], now: 0 });
        assert!(matches!(res, Err(CryptoError::LowOrder)));
    }

    #[test]
    fn alloc_overflow_is_checked() {
        assert!(alloc(usize::MAX).is_empty());
        assert!(alloc(usize::MAX - 1).is_empty());
        assert_eq!(alloc(4).len(), HEADROOM + 4);
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"a", b"aa"));
    }

    #[test]
    fn untrusted_input_never_panics() {
        let keys = KemKeySet::new(KemKeypair::generate());
        let cipher = ok(Cipher::new(&[7u8; 32]));
        for n in 0..40usize {
            let junk = vec![0xA5u8; n];
            let _ = client_offer(&junk);
            let _ = server_accept(server_offer(), &keys, HandshakeInput { ek_id: None, client_x_pk: &junk, kem_ct: &junk, client_hello: &junk, server_hello: &junk, now: 0 });
            let mut b = BytesMut::from(&junk[..]);
            let mut sess = ReplayWindow::default();
            let _ = sess.accept_unchecked_for_tests(n as u64);
            let _ = open(&cipher, &[0u8; 16], 0, b"", &mut b);
        }
    }
}
