//! Pure-Rust IKEv1 / IKEv2 cryptographic primitives, PRF+, and Diffie-Hellman.

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as GcmKeyInit, Nonce};
use hmac::{Hmac, Mac};
use ring::agreement::{
    ECDH_P256, ECDH_P384, EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral,
};
use ring::rand::{SecureRandom, SystemRandom};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::ServiceError;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    pub fn from_name(s: &str) -> Self {
        match s {
            "sha1" => Self::Sha1,
            "sha512" => Self::Sha512,
            _ => Self::Sha256,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    pub fn icv_len(self) -> usize {
        match self {
            Self::Sha1 => 12,
            Self::Sha256 => 16,
            Self::Sha512 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncAlg {
    Aes128Cbc,
    Aes256Cbc,
    Aes256Gcm16,
}

impl EncAlg {
    pub fn from_name(s: &str) -> Self {
        match s {
            "aes128" => Self::Aes128Cbc,
            "aes256gcm16" => Self::Aes256Gcm16,
            _ => Self::Aes256Cbc,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc => 16,
            Self::Aes256Cbc => 32,
            Self::Aes256Gcm16 => 36, // 32-byte key + 4-byte salt
        }
    }

    pub fn is_aead(self) -> bool {
        matches!(self, Self::Aes256Gcm16)
    }
}

pub fn random_bytes(out: &mut [u8]) -> Result<(), ServiceError> {
    SystemRandom::new()
        .fill(out)
        .map_err(|_| ServiceError::Config("CSPRNG failure".into()))
}

pub fn prf(alg: HashAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => {
            let mut m = <HmacSha1 as Mac>::new_from_slice(key).expect("hmac key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        HashAlg::Sha256 => {
            let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        HashAlg::Sha512 => {
            let mut m = <HmacSha512 as Mac>::new_from_slice(key).expect("hmac key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// RFC 7296 Section 2.13 `prf+` key expansion.
pub fn prf_plus(alg: HashAlg, key: &[u8], seed: &[u8], needed: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(needed + alg.key_len());
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < needed {
        let mut input = Vec::with_capacity(prev.len() + seed.len() + 1);
        input.extend_from_slice(&prev);
        input.extend_from_slice(seed);
        input.push(counter);
        prev = prf(alg, key, &input);
        out.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    out.truncate(needed);
    out
}

/// Derived IKEv2 SA key material (RFC 7296 Section 2.14).
#[derive(Debug, Clone)]
pub struct Ikev2Keys {
    pub sk_d: Vec<u8>,
    pub sk_ai: Vec<u8>,
    pub sk_ar: Vec<u8>,
    pub sk_ei: Vec<u8>,
    pub sk_er: Vec<u8>,
    pub sk_pi: Vec<u8>,
    pub sk_pr: Vec<u8>,
}

pub fn derive_ikev2_keys(
    alg: HashAlg,
    enc: EncAlg,
    ni: &[u8],
    nr: &[u8],
    g_ir: &[u8],
    spi_i: [u8; 8],
    spi_r: [u8; 8],
) -> Ikev2Keys {
    let mut nonces = Vec::with_capacity(ni.len() + nr.len());
    nonces.extend_from_slice(ni);
    nonces.extend_from_slice(nr);
    let skeyseed = prf(alg, &nonces, g_ir);

    derive_ikev2_keys_from_skeyseed(alg, enc, &skeyseed, &nonces, spi_i, spi_r)
}

/// RFC 7296 Section 2.18: derive new IKE SA keys when rekeying an existing IKE SA.
/// `SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr)`
pub fn derive_rekeyed_ikev2_keys(
    old_alg: HashAlg,
    new_alg: HashAlg,
    enc: EncAlg,
    sk_d_old: &[u8],
    g_ir_new: &[u8],
    ni: &[u8],
    nr: &[u8],
    spi_i: [u8; 8],
    spi_r: [u8; 8],
) -> Ikev2Keys {
    let mut prf_in = Vec::with_capacity(g_ir_new.len() + ni.len() + nr.len());
    prf_in.extend_from_slice(g_ir_new);
    prf_in.extend_from_slice(ni);
    prf_in.extend_from_slice(nr);
    // RFC 7296 §2.18: SKEYSEED is computed using the *old* IKE SA's PRF and SK_d.
    let skeyseed = prf(old_alg, sk_d_old, &prf_in);

    let mut nonces = Vec::with_capacity(ni.len() + nr.len());
    nonces.extend_from_slice(ni);
    nonces.extend_from_slice(nr);
    derive_ikev2_keys_from_skeyseed(new_alg, enc, &skeyseed, &nonces, spi_i, spi_r)
}

fn derive_ikev2_keys_from_skeyseed(
    alg: HashAlg,
    enc: EncAlg,
    skeyseed: &[u8],
    nonces: &[u8],
    spi_i: [u8; 8],
    spi_r: [u8; 8],
) -> Ikev2Keys {
    let mut seed = Vec::with_capacity(nonces.len() + 16);
    seed.extend_from_slice(nonces);
    seed.extend_from_slice(&spi_i);
    seed.extend_from_slice(&spi_r);

    let k_prf = alg.key_len();
    let k_auth = if enc.is_aead() { 0 } else { alg.key_len() };
    let k_enc = enc.key_len();
    let total = k_prf + 2 * k_auth + 2 * k_enc + 2 * k_prf;
    let mat = prf_plus(alg, skeyseed, &seed, total);

    let mut off = 0;
    let take = |off: &mut usize, n: usize| -> Vec<u8> {
        let s = mat[*off..*off + n].to_vec();
        *off += n;
        s
    };

    Ikev2Keys {
        sk_d: take(&mut off, k_prf),
        sk_ai: take(&mut off, k_auth),
        sk_ar: take(&mut off, k_auth),
        sk_ei: take(&mut off, k_enc),
        sk_er: take(&mut off, k_enc),
        sk_pi: take(&mut off, k_prf),
        sk_pr: take(&mut off, k_prf),
    }
}

/// RFC 7296 Section 2.15 PSK AUTH payload computation.
pub fn compute_ikev2_psk_auth(
    alg: HashAlg,
    psk: &[u8],
    init_pkt: &[u8],
    peer_nonce: &[u8],
    id_payload_body: &[u8],
    sk_p: &[u8],
) -> Vec<u8> {
    let mac_id = prf(alg, sk_p, id_payload_body);
    let mut signed = Vec::with_capacity(init_pkt.len() + peer_nonce.len() + mac_id.len());
    signed.extend_from_slice(init_pkt);
    signed.extend_from_slice(peer_nonce);
    signed.extend_from_slice(&mac_id);
    let keypad = prf(alg, psk, b"Key Pad for IKEv2");
    prf(alg, &keypad, &signed)
}

/// Derive IKEv2 Child SA (ESP) key material: `(ei, ai, er, ar)`.
pub fn derive_child_sa_keys(
    alg: HashAlg,
    enc: EncAlg,
    sk_d: &[u8],
    ni: &[u8],
    nr: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    derive_child_sa_keys_pfs(alg, enc, alg, sk_d, None, ni, nr)
}

/// RFC 7296 Section 2.17: derive Child SA (ESP) key material with optional PFS DH shared secret.
/// `KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr)`
pub fn derive_child_sa_keys_pfs(
    ike_alg: HashAlg,
    esp_enc: EncAlg,
    esp_hash: HashAlg,
    sk_d: &[u8],
    g_ir_new: Option<&[u8]>,
    ni: &[u8],
    nr: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut seed = Vec::with_capacity(g_ir_new.map_or(0, <[u8]>::len) + ni.len() + nr.len());
    if let Some(g) = g_ir_new {
        seed.extend_from_slice(g);
    }
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);
    let k_enc = esp_enc.key_len();
    let k_auth = if esp_enc.is_aead() {
        0
    } else {
        esp_hash.key_len()
    };
    let mat = prf_plus(ike_alg, sk_d, &seed, 2 * (k_enc + k_auth));
    let mut off = 0;
    let ei = mat[off..off + k_enc].to_vec();
    off += k_enc;
    let ai = mat[off..off + k_auth].to_vec();
    off += k_auth;
    let er = mat[off..off + k_enc].to_vec();
    off += k_enc;
    let ar = mat[off..off + k_auth].to_vec();
    (ei, ai, er, ar)
}

/// Encrypt an IKEv2 SK payload body (returns `iv || ciphertext || icv` or `iv_8 || ciphertext_tag`).
pub fn encrypt_sk_payload(
    enc: EncAlg,
    hash: HashAlg,
    sk_e: &[u8],
    sk_a: &[u8],
    aad_header_prefix: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    match enc {
        EncAlg::Aes128Cbc | EncAlg::Aes256Cbc => {
            let mut iv = [0u8; 16];
            random_bytes(&mut iv)?;
            let pad_len = 15 - (plaintext.len() % 16);
            let mut padded = Vec::with_capacity(plaintext.len() + pad_len + 1);
            padded.extend_from_slice(plaintext);
            padded.resize(plaintext.len() + pad_len, 0);
            padded.push(pad_len as u8);

            if enc == EncAlg::Aes128Cbc {
                let mut enc_buf = padded.clone();
                cbc::Encryptor::<aes::Aes128>::new_from_slices(sk_e, &iv)
                    .map_err(|e| ServiceError::Config(format!("aes128-cbc key: {e}")))?
                    .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(
                        &mut enc_buf,
                        padded.len(),
                    )
                    .map_err(|e| ServiceError::Config(format!("aes128-cbc enc: {e}")))?;
                padded = enc_buf;
            } else {
                let mut enc_buf = padded.clone();
                cbc::Encryptor::<aes::Aes256>::new_from_slices(sk_e, &iv)
                    .map_err(|e| ServiceError::Config(format!("aes256-cbc key: {e}")))?
                    .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(
                        &mut enc_buf,
                        padded.len(),
                    )
                    .map_err(|e| ServiceError::Config(format!("aes256-cbc enc: {e}")))?;
                padded = enc_buf;
            }

            let mut mac_input = Vec::with_capacity(aad_header_prefix.len() + 16 + padded.len());
            mac_input.extend_from_slice(aad_header_prefix);
            mac_input.extend_from_slice(&iv);
            mac_input.extend_from_slice(&padded);
            let full_mac = prf(hash, sk_a, &mac_input);
            let icv = &full_mac[..hash.icv_len()];

            let mut out = Vec::with_capacity(16 + padded.len() + icv.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&padded);
            out.extend_from_slice(icv);
            Ok(out)
        }
        EncAlg::Aes256Gcm16 => {
            let mut iv8 = [0u8; 8];
            random_bytes(&mut iv8)?;
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[..4].copy_from_slice(&sk_e[32..36]);
            nonce_bytes[4..12].copy_from_slice(&iv8);

            let pad_len = 3 - (plaintext.len() % 4);
            let mut padded = Vec::with_capacity(plaintext.len() + pad_len + 1);
            padded.extend_from_slice(plaintext);
            padded.resize(plaintext.len() + pad_len, 0);
            padded.push(pad_len as u8);

            let cipher = Aes256Gcm::new_from_slice(&sk_e[..32])
                .map_err(|e| ServiceError::Config(format!("aes256-gcm key: {e}")))?;
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &padded,
                        aad: aad_header_prefix,
                    },
                )
                .map_err(|e| ServiceError::Config(format!("aes256-gcm enc: {e}")))?;

            let mut out = Vec::with_capacity(8 + ct.len());
            out.extend_from_slice(&iv8);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Decrypt and verify an IKEv2 SK payload body.
pub fn decrypt_sk_payload(
    enc: EncAlg,
    hash: HashAlg,
    sk_e: &[u8],
    sk_a: &[u8],
    aad_header_prefix: &[u8],
    sk_body: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    match enc {
        EncAlg::Aes128Cbc | EncAlg::Aes256Cbc => {
            let icv_len = hash.icv_len();
            if sk_body.len() < 16 + 16 + icv_len {
                return Err(ServiceError::Config("SK payload too short".into()));
            }
            let (iv_ct, icv) = sk_body.split_at(sk_body.len() - icv_len);
            let mut mac_input = Vec::with_capacity(aad_header_prefix.len() + iv_ct.len());
            mac_input.extend_from_slice(aad_header_prefix);
            mac_input.extend_from_slice(iv_ct);
            let expected = prf(hash, sk_a, &mac_input);
            if expected[..icv_len] != *icv {
                return Err(ServiceError::Config("IKEv2 ICV verification failed".into()));
            }
            let (iv, ct) = iv_ct.split_at(16);
            if ct.len() % 16 != 0 {
                return Err(ServiceError::Config("SK ciphertext not block-aligned".into()));
            }
            let mut pt = ct.to_vec();
            let pt_len = pt.len();
            if enc == EncAlg::Aes128Cbc {
                cbc::Decryptor::<aes::Aes128>::new_from_slices(sk_e, iv)
                    .map_err(|e| ServiceError::Config(format!("aes128-cbc key: {e}")))?
                    .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut pt)
                    .map_err(|e| ServiceError::Config(format!("aes128-cbc dec: {e}")))?;
            } else {
                cbc::Decryptor::<aes::Aes256>::new_from_slices(sk_e, iv)
                    .map_err(|e| ServiceError::Config(format!("aes256-cbc key: {e}")))?
                    .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut pt)
                    .map_err(|e| ServiceError::Config(format!("aes256-cbc dec: {e}")))?;
            }
            let pad_len = usize::from(*pt.last().unwrap_or(&0));
            if pad_len + 1 > pt_len {
                return Err(ServiceError::Config("invalid SK padding length".into()));
            }
            pt.truncate(pt_len - pad_len - 1);
            Ok(pt)
        }
        EncAlg::Aes256Gcm16 => {
            if sk_body.len() < 8 + 16 {
                return Err(ServiceError::Config("AEAD SK payload too short".into()));
            }
            let (iv8, ct) = sk_body.split_at(8);
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[..4].copy_from_slice(&sk_e[32..36]);
            nonce_bytes[4..12].copy_from_slice(iv8);
            let cipher = Aes256Gcm::new_from_slice(&sk_e[..32])
                .map_err(|e| ServiceError::Config(format!("aes256-gcm key: {e}")))?;
            let mut pt = cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: ct,
                        aad: aad_header_prefix,
                    },
                )
                .map_err(|_| ServiceError::Config("IKEv2 AEAD tag mismatch".into()))?;
            let pad_len = usize::from(*pt.last().unwrap_or(&0));
            if pad_len + 1 > pt.len() {
                return Err(ServiceError::Config("invalid AEAD SK padding".into()));
            }
            pt.truncate(pt.len() - pad_len - 1);
            Ok(pt)
        }
    }
}

/// Ephemeral IKEv2 Diffie-Hellman keypair supporting DH group 19 (ECP-256),
/// group 20 (ECP-384), and group 31 (Curve25519 / X25519).
pub struct DhKeypair {
    pub group: u16,
    priv_key: EphemeralPrivateKey,
    pub pub_bytes: Vec<u8>,
}

impl DhKeypair {
    pub fn generate(group: u16) -> Result<Self, ServiceError> {
        let alg = match group {
            19 => &ECDH_P256,
            20 => &ECDH_P384,
            31 => &X25519,
            _ => {
                return Err(ServiceError::Config(format!(
                    "unsupported IKEv2 DH group {group} (supported: 19, 20, 31)"
                )));
            }
        };
        let rng = SystemRandom::new();
        let priv_key = EphemeralPrivateKey::generate(alg, &rng)
            .map_err(|_| ServiceError::Config(format!("DH group {group} keygen failed")))?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| ServiceError::Config(format!("DH group {group} pubkey failed")))?;
        let raw = pub_key.as_ref();
        // RFC 5903 §7: IKEv2 KE payload for ECP-256 / ECP-384 omits the leading 0x04 byte.
        // RFC 8031: X25519 KE payload is the raw 32-byte key.
        let pub_bytes = match group {
            19 if raw.len() == 65 && raw[0] == 0x04 => raw[1..].to_vec(),
            20 if raw.len() == 97 && raw[0] == 0x04 => raw[1..].to_vec(),
            _ => raw.to_vec(),
        };
        Ok(Self {
            group,
            priv_key,
            pub_bytes,
        })
    }

    pub fn agree(self, peer_raw: &[u8]) -> Result<Vec<u8>, ServiceError> {
        let (alg, key_bytes) = match self.group {
            19 => {
                let mut buf = Vec::with_capacity(65);
                if peer_raw.len() == 64 {
                    buf.push(0x04);
                }
                buf.extend_from_slice(peer_raw);
                (&ECDH_P256, buf)
            }
            20 => {
                let mut buf = Vec::with_capacity(97);
                if peer_raw.len() == 96 {
                    buf.push(0x04);
                }
                buf.extend_from_slice(peer_raw);
                (&ECDH_P384, buf)
            }
            31 => (&X25519, peer_raw.to_vec()),
            other => {
                return Err(ServiceError::Config(format!(
                    "unsupported IKEv2 DH group {other}"
                )));
            }
        };
        let peer_pub = UnparsedPublicKey::new(alg, key_bytes);
        agree_ephemeral(self.priv_key, &peer_pub, |shared| Ok(shared.to_vec()))
            .map_err(|_| ServiceError::Config(format!("DH group {} agreement failed", self.group)))?
    }
}

/// Ephemeral ECDH P-256 (IKE DH group 19) keypair.
pub struct DhP256Keypair;

impl DhP256Keypair {
    pub fn generate() -> Result<DhKeypair, ServiceError> {
        DhKeypair::generate(19)
    }
}
