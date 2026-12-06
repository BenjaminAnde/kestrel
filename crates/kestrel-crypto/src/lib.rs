#![forbid(unsafe_code)]

//! Kestrel crypto core: hybrid X25519 + ML-KEM-768, BLAKE3 KDF,
//! runtime-adaptive AEAD, in-place zero-copy framing, anti-replay.

use aes_gcm::{aead::{AeadInOut, KeyInit}, Aes256Gcm};
use inout::InOutBuf;
use blake3::derive_key;
use bytes::BytesMut;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
    DecapsulationKey, EncapsulationKey, MlKem768, Seed,
};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use zeroize::Zeroizing;

pub const HEADROOM: usize = 64;
pub const TAG_LEN: usize = 16;
const KDF_CTX: &str = "Kestrel-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError { Length, Aead, Kem, Nonce, Replay }

/// Constant-time byte comparison (stealth tags, tokens).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { bool::from(a.ct_eq(b)) }

fn hw_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    { std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") }
    #[cfg(target_arch = "aarch64")]
    { std::arch::is_aarch64_feature_detected!("aes") }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    { false }
}

#[derive(Debug)]
pub enum Cipher { Aes(Box<Aes256Gcm>), ChaCha(XChaCha20Poly1305) }

impl Cipher {
    pub fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        if hw_aes() {
            Ok(Self::Aes(Box::new(Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?)))
        } else {
            Ok(Self::ChaCha(XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::Aead)?))
        }
    }
}

/// BytesMut with 64 bytes of reserved headroom; payload starts at HEADROOM.
pub fn alloc(len: usize) -> BytesMut {
    let mut b = BytesMut::with_capacity(HEADROOM + len + TAG_LEN);
    b.resize(HEADROOM + len, 0);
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
pub fn seal(cipher: &Cipher, salt: &[u8; 16], seq: u64, aad: &[u8], buf: &mut BytesMut)
    -> Result<(), CryptoError>
{
    if buf.len() < HEADROOM || buf.capacity() < buf.len() + TAG_LEN { return Err(CryptoError::Length); }
    let tag = {
        let (_, body) = buf.split_at_mut(HEADROOM);
        match cipher {
            Cipher::Aes(c) => {
                let n = aes_nonce(salt, seq);
                let nonce = aes_gcm::Nonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                c.encrypt_inout_detached(&nonce, aad, InOutBuf::from(body))
                    .map_err(|_| CryptoError::Aead)?
            }
            Cipher::ChaCha(c) => {
                let n = chacha_nonce(salt, seq);
                let nonce = XNonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                c.encrypt_inout_detached(&nonce, aad, InOutBuf::from(body))
                    .map_err(|_| CryptoError::Aead)?
            }
        }
    };
    buf.extend_from_slice(tag.as_slice());
    Ok(())
}

/// In-place open for buffers whose ciphertext starts at index 0.
pub fn open0(cipher: &Cipher, salt: &[u8; 16], seq: u64, aad: &[u8], buf: &mut BytesMut)
    -> Result<(), CryptoError>
{
    if buf.len() < TAG_LEN { return Err(CryptoError::Length); }
    let split = buf.len() - TAG_LEN;
    let mut tag_bytes = [0u8; TAG_LEN];
    match buf.get(split..) {
        Some(t) => tag_bytes.copy_from_slice(t),
        None => return Err(CryptoError::Length),
    }
    let ct = match buf.get(..split) { Some(v) => v.to_vec(), None => return Err(CryptoError::Length) };
    let mut plain = vec![0u8; split];
    let ok = match cipher {
        Cipher::Aes(c) => {
            let n = aes_nonce(salt, seq);
            let nonce = match aes_gcm::Nonce::try_from(&n[..]) { Ok(v) => v, Err(_) => return Err(CryptoError::Aead) };
            let tag = match aes_gcm::Tag::try_from(&tag_bytes[..]) { Ok(v) => v, Err(_) => return Err(CryptoError::Aead) };
            match InOutBuf::new(&ct, &mut plain) {
                Ok(iob) => c.decrypt_inout_detached(&nonce, aad, iob, &tag).is_ok(),
                Err(_) => false,
            }
        }
        Cipher::ChaCha(c) => {
            let n = chacha_nonce(salt, seq);
            let nonce = match XNonce::try_from(&n[..]) { Ok(v) => v, Err(_) => return Err(CryptoError::Aead) };
            let tag = match chacha20poly1305::Tag::try_from(&tag_bytes[..]) { Ok(v) => v, Err(_) => return Err(CryptoError::Aead) };
            match InOutBuf::new(&ct, &mut plain) {
                Ok(iob) => c.decrypt_inout_detached(&nonce, aad, iob, &tag).is_ok(),
                Err(_) => false,
            }
        }
    };
    if !ok { return Err(CryptoError::Aead); }
    buf.clear();
    buf.extend_from_slice(&plain);
    Ok(())
}

/// In-place open: tag stripped, plaintext left at HEADROOM. Zero-panic on short buffers.
pub fn open(cipher: &Cipher, salt: &[u8; 16], seq: u64, aad: &[u8], buf: &mut BytesMut)
    -> Result<(), CryptoError>
{
    if buf.len() < HEADROOM + TAG_LEN { return Err(CryptoError::Length); }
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
        match cipher {
            Cipher::Aes(c) => {
                let n = aes_nonce(salt, seq);
                let nonce = aes_gcm::Nonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                let tag = aes_gcm::Tag::try_from(&tag_bytes[..]).map_err(|_| CryptoError::Aead)?;
                c.decrypt_inout_detached(&nonce, aad, InOutBuf::from(ct), &tag)
                    .map_err(|_| CryptoError::Aead)?;
            }
            Cipher::ChaCha(c) => {
                let n = chacha_nonce(salt, seq);
                let nonce = XNonce::try_from(&n[..]).map_err(|_| CryptoError::Aead)?;
                let tag = chacha20poly1305::Tag::try_from(&tag_bytes[..]).map_err(|_| CryptoError::Aead)?;
                c.decrypt_inout_detached(&nonce, aad, InOutBuf::from(ct), &tag)
                    .map_err(|_| CryptoError::Aead)?;
            }
        }
    }
    buf.truncate(split);
    Ok(())
}

/// Sliding anti-replay bitmap, 2048 packets.
#[derive(Debug, Default)]
pub struct ReplayWindow { last: u64, bits: [u64; 32] }

impl ReplayWindow {
    /// Read-only membership test. Nothing here consumes a sequence number.
    pub fn check(&self, seq: u64) -> bool {
        if seq > self.last { return true; }
        let diff = self.last - seq;
        if diff >= 2048 { return false; }
        let d = diff as usize;
        self.bits.get(d / 64).copied().unwrap_or(0) & (1u64 << (d % 64)) == 0
    }

    /// Advance the window. Call only after the AEAD tag has verified.
    pub fn commit(&mut self, seq: u64) {
        if seq > self.last {
            let diff = seq - self.last;
            if diff >= 2048 {
                self.bits.fill(0);
            } else {
                let d = diff as usize;
                let w = d / 64;
                let b = d % 64;
                if b == 0 {
                    for i in (w..32).rev() { self.bits[i] = self.bits[i - w]; }
                } else {
                    for i in (w + 1..32).rev() {
                        self.bits[i] = (self.bits[i - w] << b) | (self.bits[i - w - 1] >> (64 - b));
                    }
                    self.bits[w] <<= b;
                }
                for word in self.bits.iter_mut().take(w) { *word = 0; }
            }
            self.last = seq;
        }
        let diff = self.last - seq;
        if diff >= 2048 { return; }
        let d = diff as usize;
        if let Some(word) = self.bits.get_mut(d / 64) { *word |= 1u64 << (d % 64); }
    }

    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.check(seq) { return false; }
        self.commit(seq);
        true
    }
}

/// Established session with directional keys/salts and replay protection.
#[derive(Debug)]
pub struct Session {
    master: Zeroizing<[u8; 32]>,
    tx: Cipher,
    cipher_rx: Cipher,
    salt_tx: Zeroizing<[u8; 16]>,
    salt_rx: Zeroizing<[u8; 16]>,
    tx_seq: u64,
    rx: ReplayWindow,
}

impl Session {
    pub fn seal(&mut self, aad: &[u8], buf: &mut BytesMut) -> Result<u64, CryptoError> {
        if self.tx_seq == u64::MAX { return Err(CryptoError::Nonce); }
        let seq = self.tx_seq;
        seal(&self.tx, &self.salt_tx, seq, aad, buf)?;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or(CryptoError::Nonce)?;
        Ok(seq)
    }

    pub fn open(&mut self, seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
        if !self.rx.check(seq) { return Err(CryptoError::Replay); }
        open(&self.cipher_rx, &self.salt_rx, seq, aad, buf)?;
        self.rx.commit(seq);
        Ok(())
    }

    /// Decrypt a buffer whose ciphertext starts at index 0.
    pub fn open_raw(&mut self, seq: u64, aad: &[u8], buf: &mut BytesMut) -> Result<(), CryptoError> {
        if !self.rx.check(seq) { return Err(CryptoError::Replay); }
        open0(&self.cipher_rx, &self.salt_rx, seq, aad, buf)?;
        self.rx.commit(seq);
        Ok(())
    }

    pub fn tx_seq(&self) -> u64 { self.tx_seq }
    /// Session master secret: source of the v1.1 header-mask and hop keys.
    pub fn master_secret(&self) -> &[u8; 32] { &self.master }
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

    pub fn seed(&self) -> Result<[u8; 64], CryptoError> {
        match self.dk.to_seed() {
            Some(s) => {
                let mut out = [0u8; 64];
                out.copy_from_slice(s.as_slice());
                Ok(out)
            }
            None => Err(CryptoError::Kem),
        }
    }
}

pub struct Offer {
    secret: EphemeralSecret,
    pub x_pk: [u8; 32],
    pub kem_ct: Vec<u8>,
    pqss: Zeroizing<[u8; 32]>,
}

pub fn client_offer(server_ek: &[u8]) -> Result<Offer, CryptoError> {
    if server_ek.is_empty() { return Err(CryptoError::Length); }
    let secret = EphemeralSecret::random();
    let x_pk = PublicKey::from(&secret).to_bytes();
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(server_ek)
        .map_err(|_| CryptoError::Kem)?;
    let (ct, ss) = ek.encapsulate();
    let mut pq = [0u8; 32];
    pq.copy_from_slice(ss.as_slice());
    Ok(Offer { secret, x_pk, kem_ct: ct.as_slice().to_vec(), pqss: Zeroizing::new(pq) })
}

pub struct Accepted { pub x_pk: [u8; 32], pub session: Session }

pub fn server_accept(kp: &KemKeypair, client_x_pk: &[u8], kem_ct: &[u8])
    -> Result<Accepted, CryptoError>
{
    if client_x_pk.len() != 32 || kem_ct.is_empty() { return Err(CryptoError::Length); }
    let mut cx = [0u8; 32];
    cx.copy_from_slice(client_x_pk);
    let es = EphemeralSecret::random();
    let x_pk = PublicKey::from(&es).to_bytes();
    let ss_x = es.diffie_hellman(&PublicKey::from(cx));
    let ss_pq = kp.dk.decapsulate_slice(kem_ct).map_err(|_| CryptoError::Kem)?;
    let mut pq = [0u8; 32];
    pq.copy_from_slice(ss_pq.as_slice());
    let mut transcript = Vec::with_capacity(32 + 32 + kem_ct.len());
    transcript.extend_from_slice(client_x_pk);
    transcript.extend_from_slice(&x_pk);
    transcript.extend_from_slice(kem_ct);
    let th = blake3::hash(&transcript);
    let session = derive(ss_x, &Zeroizing::new(pq), th.as_bytes(), false)?;
    Ok(Accepted { x_pk, session })
}

pub fn client_finish(offer: Offer, server_x_pk: &[u8]) -> Result<Session, CryptoError> {
    if server_x_pk.len() != 32 { return Err(CryptoError::Length); }
    let mut sx = [0u8; 32];
    sx.copy_from_slice(server_x_pk);
    let ss_x = offer.secret.diffie_hellman(&PublicKey::from(sx));
    let mut transcript = Vec::with_capacity(32 + 32 + offer.kem_ct.len());
    transcript.extend_from_slice(&offer.x_pk);
    transcript.extend_from_slice(server_x_pk);
    transcript.extend_from_slice(&offer.kem_ct);
    let th = blake3::hash(&transcript);
    derive(ss_x, &offer.pqss, th.as_bytes(), true)
}

fn derive(ss_x: SharedSecret, pqss: &Zeroizing<[u8; 32]>, transcript: &[u8], initiator: bool)
    -> Result<Session, CryptoError>
{
    let mut input = Zeroizing::new(Vec::with_capacity(96));
    input.extend_from_slice(ss_x.as_bytes());
    input.extend_from_slice(&pqss[..]);
    input.extend_from_slice(transcript);
    let master = Zeroizing::new(derive_key(KDF_CTX, &input));
    let k_c2s = derive_key("Kestrel-v1/c2s", &master[..]);
    let k_s2c = derive_key("Kestrel-v1/s2c", &master[..]);
    let s_c2s = derive_key("Kestrel-v1/salt-c2s", &master[..]);
    let s_s2c = derive_key("Kestrel-v1/salt-s2c", &master[..]);
    let (tx_key, rx_key, st, sr) = if initiator {
        (k_c2s, k_s2c, s_c2s, s_s2c)
    } else {
        (k_s2c, k_c2s, s_s2c, s_c2s)
    };
    let mut salt_tx = [0u8; 16];
    let mut salt_rx = [0u8; 16];
    salt_tx.copy_from_slice(&st[..16]);
    salt_rx.copy_from_slice(&sr[..16]);
    Ok(Session {
        master: Zeroizing::new(*master),
        tx: Cipher::new(&tx_key)?,
        cipher_rx: Cipher::new(&rx_key)?,
        salt_tx: Zeroizing::new(salt_tx), salt_rx: Zeroizing::new(salt_rx),
        tx_seq: 0, rx: ReplayWindow::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T>(r: Result<T, CryptoError>) -> T {
        match r { Ok(v) => v, Err(e) => panic!("unexpected crypto error: {e:?}") }
    }

    #[test]
    fn hybrid_exchange_both_directions() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let ct = offer.kem_ct.clone();
        let xc = offer.x_pk;
        let accepted = ok(server_accept(&kp, &xc, &ct));
        let mut client = ok(client_finish(offer, &accepted.x_pk));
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
        let accepted = ok(server_accept(&kp, &offer.x_pk, &offer.kem_ct));
        let mut client = ok(client_finish(offer, &accepted.x_pk));
        let mut b = alloc(8);
        b[HEADROOM..].copy_from_slice(b"12345678");
        ok(client.seal(b"hdr", &mut b));
        let last = b.len() - 1;
        if let Some(v) = b.get_mut(last) { *v ^= 1; }
        assert!(client.open(0, b"hdr", &mut b).is_err());
        let mut short = BytesMut::from(&b"short"[..]);
        assert!(client.open(1, b"hdr", &mut short).is_err());
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(1));
        assert!(!w.accept(1));
        assert!(w.accept(2));
        assert!(w.accept(1000));
        assert!(w.accept(500));
        assert!(!w.accept(500));
        assert!(w.accept(3000));
        assert!(!w.accept(2));
    }

    #[test]
    fn replay_window_rejects_forged_seq() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let acc = ok(server_accept(&kp, &offer.x_pk, &offer.kem_ct));
        let mut client = ok(client_finish(offer, &acc.x_pk));
        let mut server = acc.session;
        let mut b = alloc(8);
        if let Some(p) = b.get_mut(HEADROOM..) { p.copy_from_slice(b"legit123"); }
        let seq = ok(client.seal(b"aad", &mut b));
        let mut forged = b.clone();
        let last_index = forged.len() - 1;
        if let Some(last) = forged.get_mut(last_index) { *last ^= 0xFF; }
        assert!(server.open(u64::MAX, b"aad", &mut forged).is_err());
        assert!(server.open(seq, b"aad", &mut b).is_ok());
        assert_eq!(&b[HEADROOM..], b"legit123");
    }

    #[test]
    fn replay_window_boundaries() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(2047));
        assert!(w.accept(1000));
        assert!(!w.accept(1000));
        assert!(w.accept(2048));
        assert!(!w.accept(0));
        assert!(w.accept(2049));
        assert!(!w.accept(1000));
    }

    #[test]
    fn nonce_exhaustion_is_an_error() {
        let kp = KemKeypair::generate();
        let offer = ok(client_offer(&kp.ek));
        let acc = ok(server_accept(&kp, &offer.x_pk, &offer.kem_ct));
        let mut s = ok(client_finish(offer, &acc.x_pk));
        s.tx_seq = u64::MAX - 1;
        let mut b = alloc(4);
        if let Some(p) = b.get_mut(HEADROOM..) { p.copy_from_slice(b"last"); }
        assert_eq!(ok(s.seal(b"aad", &mut b)), u64::MAX - 1);
        let mut b2 = alloc(4);
        if let Some(p) = b2.get_mut(HEADROOM..) { p.copy_from_slice(b"over"); }
        assert_eq!(s.seal(b"aad", &mut b2), Err(CryptoError::Nonce));
    }

    #[test]
    fn open0_decrypts_without_headroom() {
        let salt = [7u8; 16];
        let cipher = ok(Cipher::new(&[9u8; 32]));
        let mut b = alloc(4);
        if let Some(p) = b.get_mut(HEADROOM..) { p.copy_from_slice(b"ping"); }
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
        if let Some(p) = b.get_mut(HEADROOM..) { p.copy_from_slice(&plain); }
        let _ = seal(&cipher, &salt, 0, &aad, &mut b);
        let raw = b.get(HEADROOM..).unwrap_or_default().to_vec();
        let mut buf = BytesMut::from(raw.as_slice());
        ok(open0(&cipher, &salt, 0, &aad, &mut buf));
        assert_eq!(buf.as_ref(), &plain);
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"a", b"aa"));
    }

    #[test]
    fn untrusted_input_never_panics() {
        let kp = KemKeypair::generate();
        let cipher = ok(Cipher::new(&[7u8; 32]));
        for n in 0..40usize {
            let junk = vec![0xA5u8; n];
            let _ = client_offer(&junk);
            let _ = server_accept(&kp, &junk, &junk);
            let mut b = BytesMut::from(&junk[..]);
            let mut sess = ReplayWindow::default();
            let _ = sess.accept(n as u64);
            let _ = open(&cipher, &[0u8; 16], 0, b"", &mut b);
        }
    }
}
