use core::fmt;

use ring::aead::{self, LessSafeKey, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, EcdsaKeyPair, RsaKeyPair};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::msgs::{
    CipherSuite, NamedGroup, SIG_ECDSA_P256_SHA256, SIG_ECDSA_P384_SHA384, SIG_RSA_PSS_SHA256,
    SIG_RSA_PSS_SHA384, SIG_RSA_PSS_SHA512,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Self::Sha256 => hkdf::HKDF_SHA256,
            Self::Sha384 => hkdf::HKDF_SHA384,
        }
    }

    fn hmac(self) -> ring::hmac::Algorithm {
        match self {
            Self::Sha256 => ring::hmac::HMAC_SHA256,
            Self::Sha384 => ring::hmac::HMAC_SHA384,
        }
    }

    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Sha256 => &ring::digest::SHA256,
            Self::Sha384 => &ring::digest::SHA384,
        };
        ring::digest::digest(alg, data).as_ref().to_vec()
    }
}

/// A TLS 1.3 AEAD cipher suite this crate can negotiate.
///
/// Unlike rustls, this is a concrete value rather than a CryptoProvider
/// object. [`Self::suite`] returns the IANA identifier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupportedCipherSuite {
    suite: CipherSuite,
    aead: &'static aead::Algorithm,
    key_len: usize,
    pub(crate) hash: HashAlg,
}

impl SupportedCipherSuite {
    pub const TLS13_AES_128_GCM_SHA256: Self = Self {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        aead: &aead::AES_128_GCM,
        key_len: 16,
        hash: HashAlg::Sha256,
    };
    pub const TLS13_AES_256_GCM_SHA384: Self = Self {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        aead: &aead::AES_256_GCM,
        key_len: 32,
        hash: HashAlg::Sha384,
    };
    pub const TLS13_CHACHA20_POLY1305_SHA256: Self = Self {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        aead: &aead::CHACHA20_POLY1305,
        key_len: 32,
        hash: HashAlg::Sha256,
    };

    pub const fn suite(self) -> CipherSuite {
        self.suite
    }
}

impl fmt::Debug for SupportedCipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.suite)
    }
}

impl fmt::Display for SupportedCipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.suite)
    }
}

pub(crate) fn default_suites() -> Vec<SupportedCipherSuite> {
    vec![
        SupportedCipherSuite::TLS13_AES_128_GCM_SHA256,
        SupportedCipherSuite::TLS13_AES_256_GCM_SHA384,
        SupportedCipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ]
}

pub(crate) fn default_groups() -> Vec<NamedGroup> {
    vec![
        NamedGroup::X25519MLKEM768,
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ]
}

struct OkmLen(usize);
impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) fn hkdf_expand_label(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let prk = hkdf::Prk::new_less_safe(alg.hkdf(), secret);
    expand_prk(&prk, label, context, out_len)
}

fn expand_prk(prk: &hkdf::Prk, label: &[u8], context: &[u8], out_len: usize) -> Result<Vec<u8>> {
    if out_len > u16::MAX as usize {
        return Err(Error::General("HKDF length too large".into()));
    }
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);
    if full_label.len() > 255 || context.len() > 255 {
        return Err(Error::General("HKDF label too long".into()));
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let info_parts = [info.as_slice()];
    let okm = prk
        .expand(&info_parts, OkmLen(out_len))
        .map_err(|_| Error::General("HKDF-Expand failed".into()))?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out)
        .map_err(|_| Error::General("HKDF-Expand failed".into()))?;
    Ok(out)
}

fn derive_secret_prk(
    prk: &hkdf::Prk,
    alg: HashAlg,
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    expand_prk(prk, label, transcript_hash, alg.len())
}

pub(crate) struct KeySchedule {
    alg: HashAlg,
    master: Option<hkdf::Prk>,
    pub(crate) client_hs: Zeroizing<Vec<u8>>,
    pub(crate) server_hs: Zeroizing<Vec<u8>>,
}

impl KeySchedule {
    pub(crate) fn from_shared(alg: HashAlg, shared: &[u8], ch_sh_hash: &[u8]) -> Result<Self> {
        let zeros = vec![0u8; alg.len()];
        let early = hkdf::Salt::new(alg.hkdf(), &zeros).extract(&zeros);
        let empty = alg.hash(b"");
        let derived = derive_secret_prk(&early, alg, b"derived", &empty)?;
        let handshake = hkdf::Salt::new(alg.hkdf(), &derived).extract(shared);
        let client_hs = derive_secret_prk(&handshake, alg, b"c hs traffic", ch_sh_hash)?;
        let server_hs = derive_secret_prk(&handshake, alg, b"s hs traffic", ch_sh_hash)?;
        let derived2 = derive_secret_prk(&handshake, alg, b"derived", &empty)?;
        let master = hkdf::Salt::new(alg.hkdf(), &derived2).extract(&zeros);
        Ok(Self {
            alg,
            master: Some(master),
            client_hs: Zeroizing::new(client_hs),
            server_hs: Zeroizing::new(server_hs),
        })
    }

    /// Application traffic secrets and the exporter secret.
    /// `transcript_hash` covers ClientHello through the server Finished.
    pub(crate) fn derive_application(&mut self, transcript_hash: &[u8]) -> Result<AppSecrets> {
        let master = self
            .master
            .take()
            .ok_or_else(|| Error::General("application secrets already derived".into()))?;
        let client = derive_secret_prk(&master, self.alg, b"c ap traffic", transcript_hash)?;
        let server = derive_secret_prk(&master, self.alg, b"s ap traffic", transcript_hash)?;
        let exporter = derive_secret_prk(&master, self.alg, b"exp master", transcript_hash)?;
        Ok(AppSecrets {
            client: Zeroizing::new(client),
            server: Zeroizing::new(server),
            exporter: Zeroizing::new(exporter),
        })
    }

    pub(crate) fn finished_verify_data(
        &self,
        base: &[u8],
        transcript_hash: &[u8],
    ) -> Result<Vec<u8>> {
        let key = hkdf_expand_label(self.alg, base, b"finished", b"", self.alg.len())?;
        let mac = ring::hmac::Key::new(self.alg.hmac(), &key);
        Ok(ring::hmac::sign(&mac, transcript_hash).as_ref().to_vec())
    }
}

pub(crate) struct AppSecrets {
    pub(crate) client: Zeroizing<Vec<u8>>,
    pub(crate) server: Zeroizing<Vec<u8>>,
    pub(crate) exporter: Zeroizing<Vec<u8>>,
}

pub(crate) fn export_keying_material(
    alg: HashAlg,
    exporter_secret: &[u8],
    label: &[u8],
    context: Option<&[u8]>,
    out: &mut [u8],
) -> Result<()> {
    if out.is_empty() {
        return Err(Error::General("empty exporter output".into()));
    }
    let empty_hash = alg.hash(b"");
    let secret = hkdf_expand_label(alg, exporter_secret, label, &empty_hash, alg.len())?;
    let ctx_hash = alg.hash(context.unwrap_or(b""));
    let derived = hkdf_expand_label(alg, &secret, b"exporter", &ctx_hash, out.len())?;
    out.copy_from_slice(&derived);
    Ok(())
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub(crate) struct TrafficKey {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKey {
    pub(crate) fn from_secret(suite: SupportedCipherSuite, secret: &[u8]) -> Result<Self> {
        let key = hkdf_expand_label(suite.hash, secret, b"key", b"", suite.key_len)?;
        let iv = hkdf_expand_label(suite.hash, secret, b"iv", b"", 12)?;
        let unbound = UnboundKey::new(suite.aead, &key).map_err(|_| Error::EncryptError)?;
        let mut iv_bytes = [0u8; 12];
        iv_bytes.copy_from_slice(&iv);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv: iv_bytes,
            seq: 0,
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        nonce
    }

    pub(crate) fn open(&mut self, header: &[u8], payload: &mut [u8]) -> Result<usize> {
        if payload.len() < 16 {
            return Err(Error::DecryptError);
        }
        let nonce = aead::Nonce::assume_unique_for_key(self.nonce());
        let plain = self
            .key
            .open_in_place(nonce, aead::Aad::from(header), payload)
            .map_err(|_| Error::DecryptError)?;
        let len = plain.len();
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::General("record sequence overflow".into()))?;
        Ok(len)
    }

    pub(crate) fn seal(&mut self, content_type: u8, content: &[u8]) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(content.len() + 1 + 16);
        body.extend_from_slice(content);
        body.push(content_type);
        let ct_len = (body.len() + 16) as u16;
        let header = [23, 0x03, 0x03, (ct_len >> 8) as u8, (ct_len & 0xff) as u8];
        let nonce = aead::Nonce::assume_unique_for_key(self.nonce());
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(&header), &mut body)
            .map_err(|_| Error::EncryptError)?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::General("record sequence overflow".into()))?;
        let mut record = Vec::with_capacity(5 + body.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&body);
        Ok(record)
    }
}

pub(crate) fn unpad(plain: &[u8]) -> Result<(&[u8], u8)> {
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(Error::Decode("empty inner plaintext"));
    }
    let content_type = plain[end - 1];
    Ok((&plain[..end - 1], content_type))
}

pub(crate) fn plaintext_records(content_type: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let chunks = if content.is_empty() {
        vec![content]
    } else {
        content.chunks(16384).collect()
    };
    for chunk in chunks {
        let len = chunk.len() as u16;
        out.push(content_type);
        out.extend_from_slice(&0x0303u16.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| Error::FailedToGetRandom)
}

pub(crate) fn random_vec(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    fill_random(&mut buf)?;
    Ok(buf)
}

fn x25519_keypair() -> Result<(EphemeralPrivateKey, Vec<u8>)> {
    let rng = SystemRandom::new();
    let secret = EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| Error::FailedToGetRandom)?;
    let public = secret
        .compute_public_key()
        .map_err(|_| Error::FailedToGetRandom)?;
    Ok((secret, public.as_ref().to_vec()))
}

fn p256_keypair() -> Result<(EphemeralPrivateKey, Vec<u8>)> {
    nist_keypair(&agreement::ECDH_P256)
}

fn p384_keypair() -> Result<(EphemeralPrivateKey, Vec<u8>)> {
    nist_keypair(&agreement::ECDH_P384)
}

fn nist_keypair(alg: &'static agreement::Algorithm) -> Result<(EphemeralPrivateKey, Vec<u8>)> {
    let rng = SystemRandom::new();
    let secret = EphemeralPrivateKey::generate(alg, &rng).map_err(|_| Error::FailedToGetRandom)?;
    let public = secret
        .compute_public_key()
        .map_err(|_| Error::FailedToGetRandom)?;
    Ok((secret, public.as_ref().to_vec()))
}

fn agree(
    secret: EphemeralPrivateKey,
    alg: &'static agreement::Algorithm,
    peer: &[u8],
) -> Result<Vec<u8>> {
    let peer_key = agreement::UnparsedPublicKey::new(alg, peer);
    agreement::agree_ephemeral(secret, &peer_key, |shared| shared.to_vec())
        .map_err(|_| Error::PeerMisbehaved("key agreement failed"))
}

fn nist_respond(
    alg: &'static agreement::Algorithm,
    len: usize,
    client_share: &[u8],
    name: &str,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if client_share.len() != len || client_share.first() != Some(&0x04) {
        return Err(Error::PeerMisbehaved("NIST share"));
    }
    let (secret, public) = nist_keypair(alg)?;
    let shared = agree(secret, alg, client_share).map_err(|_| {
        Error::PeerMisbehaved(if name == "P-384" {
            "P-384 key agreement failed"
        } else {
            "P-256 key agreement failed"
        })
    })?;
    reject_zero(&shared)?;
    Ok((public, Zeroizing::new(shared)))
}

fn nist_finish(
    secret: EphemeralPrivateKey,
    alg: &'static agreement::Algorithm,
    len: usize,
    server_share: &[u8],
    name: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if server_share.len() != len || server_share.first() != Some(&0x04) {
        return Err(Error::PeerMisbehaved(if name == "P-384" {
            "P-384 server share"
        } else {
            "P-256 server share"
        }));
    }
    let shared = agree(secret, alg, server_share)?;
    reject_zero(&shared)?;
    Ok(Zeroizing::new(shared))
}

fn reject_zero(shared: &[u8]) -> Result<()> {
    if shared.iter().all(|b| *b == 0) {
        return Err(Error::PeerMisbehaved("all-zero shared secret"));
    }
    Ok(())
}

pub(crate) enum KxSecret {
    X25519(EphemeralPrivateKey),
    P256(EphemeralPrivateKey),
    P384(EphemeralPrivateKey),
    Hybrid {
        dk: Zeroizing<Vec<u8>>,
        x25519: EphemeralPrivateKey,
    },
}

pub(crate) struct ClientShare {
    pub(crate) group: NamedGroup,
    pub(crate) secret: KxSecret,
    pub(crate) public: Vec<u8>,
}

pub(crate) fn offer_share(group: NamedGroup) -> Result<ClientShare> {
    match group {
        NamedGroup::X25519 => {
            let (secret, public) = x25519_keypair()?;
            Ok(ClientShare {
                group,
                secret: KxSecret::X25519(secret),
                public,
            })
        }
        NamedGroup::SECP256R1 => {
            let (secret, public) = p256_keypair()?;
            Ok(ClientShare {
                group,
                secret: KxSecret::P256(secret),
                public,
            })
        }
        NamedGroup::SECP384R1 => {
            let (secret, public) = p384_keypair()?;
            Ok(ClientShare {
                group,
                secret: KxSecret::P384(secret),
                public,
            })
        }
        NamedGroup::X25519MLKEM768 => {
            let (ek, dk) = qum::mlkem::keygen().map_err(|_| Error::FailedToGetRandom)?;
            let (x_secret, x_public) = x25519_keypair()?;
            let mut public = Vec::with_capacity(qum::mlkem::EK_LEN + 32);
            public.extend_from_slice(&ek);
            public.extend_from_slice(&x_public);
            Ok(ClientShare {
                group,
                secret: KxSecret::Hybrid {
                    dk: Zeroizing::new(dk.to_vec()),
                    x25519: x_secret,
                },
                public,
            })
        }
        _ => Err(Error::General(format!(
            "unsupported group {}",
            group.name()
        ))),
    }
}

/// Server encapsulation / DH. Returns `(server_share, shared_secret)`.
pub(crate) fn respond(
    group: NamedGroup,
    client_share: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    match group {
        NamedGroup::X25519 => {
            if client_share.len() != 32 {
                return Err(Error::PeerMisbehaved("X25519 share length"));
            }
            let (secret, public) = x25519_keypair()?;
            let shared = agree(secret, &agreement::X25519, client_share)?;
            reject_zero(&shared)?;
            Ok((public, Zeroizing::new(shared)))
        }
        NamedGroup::SECP256R1 => nist_respond(&agreement::ECDH_P256, 65, client_share, "P-256"),
        NamedGroup::SECP384R1 => nist_respond(&agreement::ECDH_P384, 97, client_share, "P-384"),
        NamedGroup::X25519MLKEM768 => hybrid_respond(client_share),
        _ => Err(Error::PeerMisbehaved("unsupported group")),
    }
}

fn hybrid_respond(client_share: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if client_share.len() != qum::mlkem::EK_LEN + 32 {
        return Err(Error::PeerMisbehaved("X25519MLKEM768 client share length"));
    }
    let mut ek = [0u8; qum::mlkem::EK_LEN];
    ek.copy_from_slice(&client_share[..qum::mlkem::EK_LEN]);
    let x_peer = &client_share[qum::mlkem::EK_LEN..];
    let (mut mlkem_ss, ct) = qum::mlkem::encaps(&ek).map_err(|err| match err {
        qum::Error::InvalidKey => Error::PeerMisbehaved("ML-KEM encapsulation key rejected"),
        qum::Error::Rng => Error::FailedToGetRandom,
        _ => Error::General("ML-KEM encapsulation failed".into()),
    })?;
    let (x_secret, x_public) = x25519_keypair()?;
    let x_ss = agree(x_secret, &agreement::X25519, x_peer)?;
    reject_zero(&x_ss)?;
    let mut server_share = Vec::with_capacity(qum::mlkem::CT_LEN + 32);
    server_share.extend_from_slice(&ct);
    server_share.extend_from_slice(&x_public);
    let mut shared = Vec::with_capacity(64);
    shared.extend_from_slice(&mlkem_ss);
    shared.extend_from_slice(&x_ss);
    mlkem_ss.zeroize();
    Ok((server_share, Zeroizing::new(shared)))
}

pub(crate) fn finish_share(secret: KxSecret, server_share: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match secret {
        KxSecret::X25519(sk) => {
            if server_share.len() != 32 {
                return Err(Error::PeerMisbehaved("X25519 server share length"));
            }
            let shared = agree(sk, &agreement::X25519, server_share)?;
            reject_zero(&shared)?;
            Ok(Zeroizing::new(shared))
        }
        KxSecret::P256(sk) => nist_finish(sk, &agreement::ECDH_P256, 65, server_share, "P-256"),
        KxSecret::P384(sk) => nist_finish(sk, &agreement::ECDH_P384, 97, server_share, "P-384"),
        KxSecret::Hybrid { dk, x25519 } => finish_hybrid(dk, x25519, server_share),
    }
}

fn finish_hybrid(
    dk: Zeroizing<Vec<u8>>,
    x25519: EphemeralPrivateKey,
    server_share: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if server_share.len() != qum::mlkem::CT_LEN + 32 {
        return Err(Error::PeerMisbehaved("X25519MLKEM768 server share length"));
    }
    if dk.len() != qum::mlkem::DK_LEN {
        return Err(Error::General("ML-KEM decapsulation key length".into()));
    }
    let mut ct = [0u8; qum::mlkem::CT_LEN];
    ct.copy_from_slice(&server_share[..qum::mlkem::CT_LEN]);
    let mut dk_arr = [0u8; qum::mlkem::DK_LEN];
    dk_arr.copy_from_slice(&dk);
    let mut mlkem_ss = qum::mlkem::decaps(&dk_arr, &ct)
        .map_err(|_| Error::General("ML-KEM decapsulation failed".into()))?;
    dk_arr.zeroize();
    let x_ss = agree(
        x25519,
        &agreement::X25519,
        &server_share[qum::mlkem::CT_LEN..],
    )?;
    reject_zero(&x_ss)?;
    let mut shared = Vec::with_capacity(64);
    shared.extend_from_slice(&mlkem_ss);
    shared.extend_from_slice(&x_ss);
    mlkem_ss.zeroize();
    Ok(Zeroizing::new(shared))
}

pub(crate) enum SignerKind {
    EcdsaP256(EcdsaKeyPair),
    EcdsaP384(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl SignerKind {
    pub(crate) fn schemes(&self) -> &'static [u16] {
        match self {
            Self::EcdsaP256(_) => &[SIG_ECDSA_P256_SHA256],
            Self::EcdsaP384(_) => &[SIG_ECDSA_P384_SHA384],
            Self::Rsa(_) => &[SIG_RSA_PSS_SHA256, SIG_RSA_PSS_SHA384, SIG_RSA_PSS_SHA512],
        }
    }

    pub(crate) fn sign(&self, scheme: u16, message: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        match self {
            Self::EcdsaP256(key) if scheme == SIG_ECDSA_P256_SHA256 => {
                let sig = key
                    .sign(&rng, message)
                    .map_err(|_| Error::General("ECDSA sign failed".into()))?;
                Ok(sig.as_ref().to_vec())
            }
            Self::EcdsaP384(key) if scheme == SIG_ECDSA_P384_SHA384 => {
                let sig = key
                    .sign(&rng, message)
                    .map_err(|_| Error::General("ECDSA sign failed".into()))?;
                Ok(sig.as_ref().to_vec())
            }
            Self::Rsa(key) => {
                let padding = match scheme {
                    SIG_RSA_PSS_SHA256 => &signature::RSA_PSS_SHA256,
                    SIG_RSA_PSS_SHA384 => &signature::RSA_PSS_SHA384,
                    SIG_RSA_PSS_SHA512 => &signature::RSA_PSS_SHA512,
                    _ => return Err(Error::PeerIncompatible("RSA signature scheme")),
                };
                let mut sig = vec![0u8; key.public().modulus_len()];
                key.sign(padding, &rng, message, &mut sig)
                    .map_err(|_| Error::General("RSA-PSS sign failed".into()))?;
                Ok(sig)
            }
            _ => Err(Error::PeerIncompatible(
                "signature scheme does not match key",
            )),
        }
    }
}

pub(crate) fn cert_verify_message(hash: HashAlg, transcript: &[u8], server: bool) -> Vec<u8> {
    let mut msg = vec![0x20u8; 64];
    let label: &[u8] = if server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };
    msg.extend_from_slice(label);
    msg.push(0);
    msg.extend(hash.hash(transcript));
    msg
}

pub(crate) fn load_signer(key: &rustls_pki_types::PrivateKeyDer<'_>) -> Result<SignerKind> {
    match key {
        rustls_pki_types::PrivateKeyDer::Pkcs8(der) => load_pkcs8(der.secret_pkcs8_der()),
        rustls_pki_types::PrivateKeyDer::Pkcs1(der) => {
            let key = RsaKeyPair::from_der(der.secret_pkcs1_der())
                .map_err(|_| Error::General("invalid PKCS#1 RSA key".into()))?;
            Ok(SignerKind::Rsa(key))
        }
        rustls_pki_types::PrivateKeyDer::Sec1(der) => {
            let pkcs8 = sec1_to_pkcs8(der.secret_sec1_der())?;
            load_pkcs8(&pkcs8)
        }
        _ => Err(Error::General("unsupported private key format".into())),
    }
}

fn load_pkcs8(der: &[u8]) -> Result<SignerKind> {
    if let Ok(key) = RsaKeyPair::from_pkcs8(der) {
        return Ok(SignerKind::Rsa(key));
    }
    let rng = SystemRandom::new();
    if let Ok(key) = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der, &rng)
    {
        return Ok(SignerKind::EcdsaP256(key));
    }
    if let Ok(key) = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, der, &rng)
    {
        return Ok(SignerKind::EcdsaP384(key));
    }
    Err(Error::General(
        "unsupported or invalid private key (want PKCS#8/PKCS#1 RSA or P-256/P-384 ECDSA)".into(),
    ))
}

fn sec1_to_pkcs8(sec1: &[u8]) -> Result<Vec<u8>> {
    const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let curve = if find_subslice(sec1, P256).is_some() {
        P256
    } else if find_subslice(sec1, P384).is_some() {
        P384
    } else {
        // Named curve is optional in SEC1. Try P-256 first at the call site by wrapping P-256,
        // then P-384 if PKCS#8 parsing fails. Here we default to P-256 and the caller retries.
        P256
    };
    Ok(wrap_sec1(sec1, curve))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn wrap_sec1(sec1: &[u8], curve_oid: &[u8]) -> Vec<u8> {
    const EC_PUB: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let mut alg = Vec::new();
    alg.extend_from_slice(EC_PUB);
    alg.extend_from_slice(curve_oid);
    let alg = der_tlv(0x30, &alg);
    let version = der_tlv(0x02, &[0x00]);
    let private = der_tlv(0x04, sec1);
    let mut seq = Vec::new();
    seq.extend_from_slice(&version);
    seq.extend_from_slice(&alg);
    seq.extend_from_slice(&private);
    der_tlv(0x30, &seq)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8448_key_schedule_and_record() {
        let ch = include_bytes!("../testdata/rfc8448_ch.bin");
        let sh = include_bytes!("../testdata/rfc8448_sh.bin");
        let shared = include_bytes!("../testdata/rfc8448_shared.bin");
        let record = include_bytes!("../testdata/rfc8448_server_hs_record.bin");
        let mut transcript = Vec::new();
        transcript.extend_from_slice(ch);
        transcript.extend_from_slice(sh);
        let hash = HashAlg::Sha256.hash(&transcript);
        assert_eq!(
            hash,
            hex("86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8")
        );
        let ks = KeySchedule::from_shared(HashAlg::Sha256, shared, &hash).unwrap();
        assert_eq!(
            ks.client_hs.as_slice(),
            hex("b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e 2d 8f 3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21")
        );
        assert_eq!(
            ks.server_hs.as_slice(),
            hex("b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38")
        );
        let mut key = TrafficKey::from_secret(
            SupportedCipherSuite::TLS13_AES_128_GCM_SHA256,
            &ks.server_hs,
        )
        .unwrap();
        assert_eq!(record.len(), 679);
        assert_eq!(&record[..3], &[0x17, 0x03, 0x03]);
        let mut payload = record[5..].to_vec();
        let n = key.open(&record[..5], &mut payload).unwrap();
        let (content, ct) = unpad(&payload[..n]).unwrap();
        assert_eq!(ct, 22);
        assert_eq!(content.len(), 657);
        assert_eq!(&content[..4], &[0x08, 0x00, 0x00, 0x24]);
        transcript.extend_from_slice(content);
        let full_hash = HashAlg::Sha256.hash(&transcript);
        assert_eq!(
            full_hash,
            hex("96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a 00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13")
        );
        let mut ks = ks;
        let app = ks.derive_application(&full_hash).unwrap();
        assert_eq!(
            app.server.as_slice(),
            hex("a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32 82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43")
        );
        assert_eq!(
            app.client.as_slice(),
            hex("9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52 87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5")
        );
        assert_eq!(
            app.exporter.as_slice(),
            hex("fe 22 f8 81 17 6e da 18 eb 8f 44 52 9e 67 92 c5 0c 9a 3f 89 45 2f 68 d8 ae 31 1b 43 09 d3 cf 50")
        );
        let verify = KeySchedule::from_shared(HashAlg::Sha256, shared, &hash)
            .unwrap()
            .finished_verify_data(
                &hex("b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38"),
                &HashAlg::Sha256.hash(&transcript[..transcript.len() - 36]),
            )
            .unwrap();
        assert_eq!(
            verify,
            hex("9b 9b 14 1d 90 63 37 fb d2 cb dc e7 1d f4 de da 4a b4 2c 30 95 72 cb 7f ff ee 54 54 b7 8f 07 18")
        );
    }

    #[test]
    fn x25519mlkem768_share_roundtrip() {
        let offer = offer_share(NamedGroup::X25519MLKEM768).unwrap();
        assert_eq!(offer.public.len(), 1216);
        let (server_share, server_ss) = respond(NamedGroup::X25519MLKEM768, &offer.public).unwrap();
        assert_eq!(server_share.len(), 1120);
        assert_eq!(server_ss.len(), 64);
        let client_ss = finish_share(offer.secret, &server_share).unwrap();
        assert_eq!(client_ss.as_slice(), server_ss.as_slice());
    }

    #[test]
    fn rejects_noncanonical_mlkem_encapsulation_key() {
        let mut share = offer_share(NamedGroup::X25519MLKEM768).unwrap().public;
        share[0] = 0xff;
        share[1] |= 0x0f;
        let err = respond(NamedGroup::X25519MLKEM768, &share).unwrap_err();
        assert!(matches!(err, Error::PeerMisbehaved(_)));
    }
}
