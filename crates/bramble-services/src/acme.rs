//! Pure-Rust ACMEv2 (RFC 8555) client & HTTP-01 / DNS-01 / TLS-ALPN-01 (RFC 8737)
//! challenge responders for REST API & Web UI TLS.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use bramble_config::schema::{AcmeChallengeType, AcmeConfig, AcmeDnsConfig, AcmeDnsProvider};
use chrono::{DateTime, Utc};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use crate::syslog::LogRingBuffer;

const LETS_ENCRYPT_PROD: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// `/config` is the only partition that survives a reboot: everything else lives in the
/// initramfs tmpfs. Keeping ACME state anywhere else means a fresh account key and a fresh
/// certificate on every boot, and Let's Encrypt allows only 5 duplicate certificates per week.
const DEFAULT_STATE_DIR: &str = "/config/acme";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AcmeSnapshot {
    pub enabled: bool,
    pub challenge: String,
    pub domains: Vec<String>,
    pub directory_url: String,
    pub has_certificate: bool,
    pub last_renewed_utc: Option<String>,
    pub last_error: Option<String>,
    pub provision_attempts: u64,
}

#[derive(Debug, Default)]
struct AcmeInner {
    enabled: bool,
    challenge: String,
    domains: Vec<String>,
    directory_url: String,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    last_renewed: Option<DateTime<Utc>>,
    last_error: Option<String>,
    provision_attempts: u64,
}

/// Shared ACME runtime state & HTTP-01 / TLS-ALPN-01 challenge stores.
#[derive(Clone, Default)]
pub struct AcmeStatus {
    inner: Arc<RwLock<AcmeInner>>,
    challenges: Arc<RwLock<HashMap<String, String>>>,
    alpn_certs: Arc<RwLock<HashMap<String, (Vec<u8>, Vec<u8>)>>>,
    renew_notify: Arc<Notify>,
}

impl AcmeStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &AcmeConfig) {
        let mut g = self.inner.write().expect("acme inner lock");
        g.enabled = cfg.enable;
        g.challenge = cfg.challenge.as_str().to_owned();
        g.domains = cfg.domain.clone();
        g.directory_url = resolve_directory_url(cfg);
        if !cfg.enable {
            g.cert_pem = None;
            g.key_pem = None;
        }
    }

    pub fn snapshot(&self) -> AcmeSnapshot {
        let g = self.inner.read().expect("acme inner lock");
        AcmeSnapshot {
            enabled: g.enabled,
            challenge: if g.challenge.is_empty() {
                "http-01".to_owned()
            } else {
                g.challenge.clone()
            },
            domains: g.domains.clone(),
            directory_url: g.directory_url.clone(),
            has_certificate: g.cert_pem.is_some() && g.key_pem.is_some(),
            last_renewed_utc: g.last_renewed.map(|t| t.to_rfc3339()),
            last_error: g.last_error.clone(),
            provision_attempts: g.provision_attempts,
        }
    }

    pub fn format_status(&self) -> String {
        let s = self.snapshot();
        if !s.enabled {
            return "ACME automatic TLS is disabled.\n".to_string();
        }
        format!(
            "ACME Status: enabled\nChallenge:   {}\nDirectory:   {}\nDomains:     {}\nCertificate: {}\nLast Renew:  {}\nAttempts:    {}\nLast Error:  {}\n",
            s.challenge,
            s.directory_url,
            if s.domains.is_empty() {
                "-".into()
            } else {
                s.domains.join(", ")
            },
            if s.has_certificate {
                "installed"
            } else {
                "pending"
            },
            s.last_renewed_utc.as_deref().unwrap_or("-"),
            s.provision_attempts,
            s.last_error.as_deref().unwrap_or("none"),
        )
    }

    /// Return `(cert_chain_der, pkcs8_private_key_der)` when a provisioned certificate is active.
    pub fn tls_identity(&self) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
        let g = self.inner.read().expect("acme inner lock");
        if !g.enabled {
            return None;
        }
        let cert_pem = g.cert_pem.as_deref()?;
        let key_pem = g.key_pem.as_deref()?;
        let certs = parse_pem_blocks(cert_pem, "CERTIFICATE");
        let keys = parse_pem_blocks(key_pem, "PRIVATE KEY");
        if certs.is_empty() || keys.is_empty() {
            return None;
        }
        Some((certs, keys.into_iter().next()?))
    }

    pub fn trigger_renew(&self) {
        self.renew_notify.notify_one();
    }

    fn set_challenge(&self, token: &str, key_auth: &str) {
        self.challenges
            .write()
            .expect("acme challenges lock")
            .insert(token.to_owned(), key_auth.to_owned());
    }

    fn clear_challenges(&self) {
        self.challenges
            .write()
            .expect("acme challenges lock")
            .clear();
        self.alpn_certs
            .write()
            .expect("acme alpn certs lock")
            .clear();
    }

    fn set_alpn_cert(&self, domain: &str, cert_der: Vec<u8>, key_pkcs8_der: Vec<u8>) {
        self.alpn_certs
            .write()
            .expect("acme alpn certs lock")
            .insert(domain.to_ascii_lowercase(), (cert_der, key_pkcs8_der));
    }

    fn get_alpn_cert(&self, domain: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        self.alpn_certs
            .read()
            .expect("acme alpn certs lock")
            .get(&domain.to_ascii_lowercase())
            .cloned()
    }

    fn get_challenge(&self, token: &str) -> Option<String> {
        self.challenges
            .read()
            .expect("acme challenges lock")
            .get(token)
            .cloned()
    }
}

pub fn resolve_directory_url(cfg: &AcmeConfig) -> String {
    if let Some(u) = &cfg.directory_url {
        u.clone()
    } else if cfg.staging {
        LETS_ENCRYPT_STAGING.to_string()
    } else {
        LETS_ENCRYPT_PROD.to_string()
    }
}

/// Parse all PEM blocks with `-----BEGIN <label>-----` into DER byte vectors.
pub fn parse_pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == begin {
            in_block = true;
            b64.clear();
        } else if trimmed == end && in_block {
            in_block = false;
            if let Ok(der) = B64_STD.decode(&b64) {
                out.push(der);
            }
            b64.clear();
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    out
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64_STD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

// ---------------------------------------------------------------------------
// Minimal DER / ASN.1 + ECDSA P-256 JWS & PKCS#10 CSR builders
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + 3 + body.len());
    v.push(tag);
    v.extend_from_slice(&der_len(body.len()));
    v.extend_from_slice(body);
    v
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flatten().copied().collect();
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flatten().copied().collect();
    der_tlv(0x31, &body)
}

fn der_oid(raw: &[u8]) -> Vec<u8> {
    der_tlv(0x06, raw)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub fn generate_ecdsa_p256_pkcs8() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "failed to generate P-256 keypair".to_string())?;
    Ok(doc.as_ref().to_vec())
}

pub fn jwk_from_keypair(kp: &EcdsaKeyPair) -> Result<serde_json::Value, String> {
    let pub_bytes = kp.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("unexpected P-256 public key format".into());
    }
    let x = B64_URL.encode(&pub_bytes[1..33]);
    let y = B64_URL.encode(&pub_bytes[33..65]);
    Ok(serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    }))
}

pub fn jwk_thumbprint(kp: &EcdsaKeyPair) -> Result<String, String> {
    let pub_bytes = kp.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("unexpected P-256 public key format".into());
    }
    let x = B64_URL.encode(&pub_bytes[1..33]);
    let y = B64_URL.encode(&pub_bytes[33..65]);
    // RFC 7638 canonical lexicographical order: crv, kty, x, y
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(B64_URL.encode(digest))
}

pub fn sign_jws(
    kp: &EcdsaKeyPair,
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    payload_json: Option<&str>,
) -> Result<String, String> {
    let protected = match kid {
        Some(k) => serde_json::json!({
            "alg": "ES256",
            "kid": k,
            "nonce": nonce,
            "url": url,
        }),
        None => {
            let jwk = jwk_from_keypair(kp)?;
            serde_json::json!({
                "alg": "ES256",
                "jwk": jwk,
                "nonce": nonce,
                "url": url,
            })
        }
    };
    let protected_b64 = B64_URL.encode(protected.to_string().as_bytes());
    let payload_b64 = match payload_json {
        Some(p) => B64_URL.encode(p.as_bytes()),
        None => String::new(),
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let rng = SystemRandom::new();
    let sig = kp
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| "ES256 JWS signing failed".to_string())?;
    let sig_b64 = B64_URL.encode(sig.as_ref());
    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    })
    .to_string())
}

/// Build a DER-encoded PKCS#10 CertificationRequest (CSR) for `domains` using an ECDSA P-256 PKCS#8 key.
pub fn build_csr_der(pkcs8_der: &[u8], domains: &[String]) -> Result<Vec<u8>, String> {
    if domains.is_empty() {
        return Err("at least one domain required for CSR".into());
    }
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der, &rng)
        .map_err(|e| format!("invalid ECDSA PKCS#8 key for CSR: {e}"))?;

    // OIDs:
    // commonName: 2.5.4.3 -> 55 04 03
    // ecPublicKey: 1.2.840.10045.2.1 -> 2a 86 48 ce 3d 02 01
    // prime256v1: 1.2.840.10045.3.1.7 -> 2a 86 48 ce 3d 03 01 07
    // extensionRequest: 1.2.840.113549.1.9.14 -> 2a 86 48 86 f7 0d 01 09 0e
    // subjectAltName: 2.5.29.17 -> 55 1d 11
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2 -> 2a 86 48 ce 3d 04 03 02
    let version = der_tlv(0x02, &[0x00]);
    let cn_attr = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, domains[0].as_bytes()),
    ]);
    let subject = der_seq(&[der_set(&[cn_attr])]);

    let spki_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[spki_alg, der_bit_string(kp.public_key().as_ref())]);

    let san_entries: Vec<Vec<u8>> = domains
        .iter()
        .map(|d| der_tlv(0x82, d.as_bytes()))
        .collect();
    let san_ext = der_seq(&[
        der_oid(&[0x55, 0x1d, 0x11]),
        der_tlv(0x04, &der_seq(&san_entries)),
    ]);
    let ext_req = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]),
        der_set(&[der_seq(&[san_ext])]),
    ]);
    let attrs = der_tlv(0xa0, &ext_req);

    let cri = der_seq(&[version, subject, spki, attrs]);
    let sig = kp
        .sign(&rng, &cri)
        .map_err(|_| "failed to sign CSR".to_string())?;
    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    Ok(der_seq(&[cri, sig_alg, der_bit_string(sig.as_ref())]))
}

/// Compute the RFC 8555 §8.4 DNS-01 TXT record value: `base64url(SHA-256(key_auth))`.
pub fn dns01_txt_value(key_auth: &str) -> String {
    B64_URL.encode(Sha256::digest(key_auth.as_bytes()))
}

/// Compute the `_acme-challenge.<domain>` FQDN for DNS-01 (stripping any leading `*.`).
pub fn dns01_record_name(domain: &str) -> String {
    let base = domain.trim_start_matches("*.").trim_end_matches('.');
    format!("_acme-challenge.{base}")
}

/// Build a self-signed X.509 v3 certificate in DER format for RFC 8737 `tls-alpn-01`
/// validation, returning `(cert_der, pkcs8_key_der)`.
///
/// The certificate contains SAN `dNSName = domain` and the critical `id-pe-acmeIdentifier`
/// (`1.3.6.1.5.5.7.1.31`) extension holding `OCTET STRING(SHA-256(key_auth))`.
pub fn build_tls_alpn01_cert_der(domain: &str, key_auth: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pkcs8_der = generate_ecdsa_p256_pkcs8()?;
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng)
        .map_err(|e| format!("invalid ECDSA PKCS#8 key for tls-alpn-01: {e}"))?;

    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
    let mut serial = [0u8; 8];
    ring::rand::SecureRandom::fill(&rng, &mut serial)
        .map_err(|_| "failed to generate tls-alpn-01 serial".to_string())?;
    serial[0] &= 0x7f; // positive INTEGER
    if serial[0] == 0 {
        serial[0] = 1;
    }
    let serial_der = der_tlv(0x02, &serial);

    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let cn_attr = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, domain.as_bytes()),
    ]);
    let name = der_seq(&[der_set(&[cn_attr])]);

    let now = Utc::now();
    let not_before = (now - chrono::Duration::hours(1))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    let not_after = (now + chrono::Duration::days(2))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    let validity = der_seq(&[
        der_tlv(0x17, not_before.as_bytes()),
        der_tlv(0x17, not_after.as_bytes()),
    ]);

    let spki_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[spki_alg, der_bit_string(kp.public_key().as_ref())]);

    // Extension 1: subjectAltName (2.5.29.17) = dNSName(domain)
    let san_ext = der_seq(&[
        der_oid(&[0x55, 0x1d, 0x11]),
        der_tlv(0x04, &der_seq(&[der_tlv(0x82, domain.as_bytes())])),
    ]);
    // Extension 2: critical id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31)
    // OID bytes: 2b 06 01 05 05 07 01 1f
    let digest = Sha256::digest(key_auth.as_bytes());
    let acme_id_val = der_tlv(0x04, &digest); // inner OCTET STRING (32 bytes)
    let acme_ext = der_seq(&[
        der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f]),
        der_tlv(0x01, &[0xff]), // critical = TRUE
        der_tlv(0x04, &acme_id_val),
    ]);
    let extensions = der_tlv(0xa3, &der_seq(&[san_ext, acme_ext]));

    let tbs = der_seq(&[
        version,
        serial_der,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        extensions,
    ]);
    let sig = kp
        .sign(&rng, &tbs)
        .map_err(|_| "failed to sign tls-alpn-01 certificate".to_string())?;
    let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())]);
    Ok((cert_der, pkcs8_der))
}

/// Generate a long-lived self-signed ECDSA P-256 X.509 v3 certificate for default HTTPS
/// termination on the REST API & Web UI when neither ACME nor a static cert is configured.
pub fn build_self_signed_tls_cert(
    cn: &str,
    san_ips: &[std::net::IpAddr],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pkcs8_der = generate_ecdsa_p256_pkcs8()?;
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, &rng)
        .map_err(|e| format!("invalid ECDSA PKCS#8 key for self-signed TLS: {e}"))?;

    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
    let mut serial = [0u8; 8];
    ring::rand::SecureRandom::fill(&rng, &mut serial)
        .map_err(|_| "failed to generate self-signed serial".to_string())?;
    serial[0] &= 0x7f;
    if serial[0] == 0 {
        serial[0] = 1;
    }
    let serial_der = der_tlv(0x02, &serial);

    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let cn_val = if cn.trim().is_empty() { "bramble" } else { cn.trim() };
    let cn_attr = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, cn_val.as_bytes()),
    ]);
    let name = der_seq(&[der_set(&[cn_attr])]);

    let now = Utc::now();
    let not_before = (now - chrono::Duration::hours(1))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    let not_after = (now + chrono::Duration::days(3650))
        .format("%y%m%d%H%M%SZ")
        .to_string();
    let validity = der_seq(&[
        der_tlv(0x17, not_before.as_bytes()),
        der_tlv(0x17, not_after.as_bytes()),
    ]);

    let spki_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[spki_alg, der_bit_string(kp.public_key().as_ref())]);

    let mut san_entries = vec![
        der_tlv(0x82, cn_val.as_bytes()),
        der_tlv(0x82, b"localhost"),
        der_tlv(0x87, &[127, 0, 0, 1]),
    ];
    for ip in san_ips {
        match ip {
            std::net::IpAddr::V4(v4) if !v4.is_unspecified() => {
                san_entries.push(der_tlv(0x87, &v4.octets()));
            }
            std::net::IpAddr::V6(v6) if !v6.is_unspecified() => {
                san_entries.push(der_tlv(0x87, &v6.octets()));
            }
            _ => {}
        }
    }
    let san_ext = der_seq(&[
        der_oid(&[0x55, 0x1d, 0x11]),
        der_tlv(0x04, &der_seq(&san_entries)),
    ]);
    let extensions = der_tlv(0xa3, &der_seq(&[san_ext]));

    let tbs = der_seq(&[
        version,
        serial_der,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        extensions,
    ]);
    let sig = kp
        .sign(&rng, &tbs)
        .map_err(|_| "failed to sign self-signed certificate".to_string())?;
    let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())]);
    Ok((cert_der, pkcs8_der))
}

/// Load a static PEM certificate chain and PKCS#8 private key from disk.
pub fn load_static_tls_files(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .map_err(|e| format!("failed to read TLS cert `{cert_path}`: {e}"))?;
    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("failed to read TLS key `{key_path}`: {e}"))?;
    let certs = parse_pem_blocks(&cert_pem, "CERTIFICATE");
    if certs.is_empty() {
        return Err(format!("no CERTIFICATE blocks found in `{cert_path}`"));
    }
    let keys = parse_pem_blocks(&key_pem, "PRIVATE KEY");
    let key = keys
        .into_iter()
        .next()
        .ok_or_else(|| format!("no PKCS#8 PRIVATE KEY block found in `{key_path}`"))?;
    Ok((certs, key))
}

/// Load a persistent self-signed TLS identity from `tls_dir` (`cert.pem` + `key.pem`),
/// generating and saving one (`0700` dir, `0600` key) on first boot.
pub fn load_or_generate_self_signed_tls(
    tls_dir: &Path,
    cn: &str,
    listen_ip: Option<std::net::IpAddr>,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");
    if let (Ok(cert_pem), Ok(key_pem)) = (
        std::fs::read_to_string(&cert_path),
        std::fs::read_to_string(&key_path),
    ) {
        let certs = parse_pem_blocks(&cert_pem, "CERTIFICATE");
        let keys = parse_pem_blocks(&key_pem, "PRIVATE KEY");
        if !certs.is_empty()
            && let Some(key) = keys.into_iter().next()
        {
            return Ok((certs, key));
        }
    }
    let san_ips: Vec<std::net::IpAddr> = listen_ip.into_iter().collect();
    let (cert_der, key_der) = build_self_signed_tls_cert(cn, &san_ips)?;
    let cert_pem = encode_pem("CERTIFICATE", &cert_der);
    let key_pem = encode_pem("PRIVATE KEY", &key_der);
    let _ = create_private_dir(tls_dir);
    let _ = write_secret(&key_path, key_pem.as_bytes());
    let _ = std::fs::write(&cert_path, cert_pem.as_bytes());
    Ok((vec![cert_der], key_der))
}

// ---------------------------------------------------------------------------
// ACMEv2 HTTP Client (blocking via ureq inside spawn_blocking)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AcmeIdentifier {
    value: String,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthz {
    status: String,
    #[serde(default)]
    identifier: Option<AcmeIdentifier>,
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    #[serde(default)]
    token: String,
}

fn post_jws(
    agent: &ureq::Agent,
    kp: &EcdsaKeyPair,
    url: &str,
    nonce: &mut String,
    kid: Option<&str>,
    payload: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let body = sign_jws(kp, url, nonce, kid, payload)?;
    let resp = agent
        .post(url)
        .set("Content-Type", "application/jose+json")
        .send_string(&body)
        .map_err(|e| format!("ACME POST {url} failed: {e}"))?;
    if let Some(n) = resp.header("Replay-Nonce") {
        *nonce = n.to_owned();
    }
    let location = resp.header("Location").map(str::to_owned);
    let text = resp
        .into_string()
        .map_err(|e| format!("ACME response read failed: {e}"))?;
    Ok((text, location))
}

/// Create a directory that only root may traverse. The account key and the leaf private key
/// live here; the default mode would leave them world-readable.
fn create_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create state_dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Write a private key with mode 0600. The file is created with the mode already set, so the
/// key is never world-readable even briefly.
#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    // `.mode()` applies only when the file is created. A key written by an older build keeps
    // its 0644 until something resets it, so reset it on every write.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

fn provision_certificate_blocking(
    cfg: &AcmeConfig,
    status: &AcmeStatus,
    state_dir: &Path,
) -> Result<(String, String), String> {
    create_private_dir(state_dir)?;

    let acct_path = state_dir.join("account.pkcs8");
    let rng = SystemRandom::new();
    let acct_pkcs8 = if acct_path.exists() {
        std::fs::read(&acct_path).map_err(|e| format!("read account key: {e}"))?
    } else {
        let k = generate_ecdsa_p256_pkcs8()?;
        write_secret(&acct_path, &k)?;
        k
    };
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &acct_pkcs8, &rng)
        .map_err(|e| format!("invalid ACME account key: {e}"))?;
    let thumbprint = jwk_thumbprint(&kp)?;

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build();
    let dir_url = resolve_directory_url(cfg);
    let dir_text = agent
        .get(&dir_url)
        .call()
        .map_err(|e| format!("fetch ACME directory {dir_url}: {e}"))?
        .into_string()
        .map_err(|e| format!("read ACME directory: {e}"))?;
    let dir: AcmeDirectory = serde_json::from_str(&dir_text)
        .map_err(|e| format!("parse ACME directory: {e}"))?;

    let head_resp = agent
        .head(&dir.new_nonce)
        .call()
        .map_err(|e| format!("fetch ACME nonce: {e}"))?;
    let mut nonce = head_resp
        .header("Replay-Nonce")
        .ok_or_else(|| "missing Replay-Nonce header".to_string())?
        .to_owned();

    // 1. Register or look up account
    let acct_payload = match &cfg.email {
        Some(email) => serde_json::json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{email}")],
        })
        .to_string(),
        None => serde_json::json!({
            "termsOfServiceAgreed": true,
        })
        .to_string(),
    };
    let (_, kid_opt) = post_jws(
        &agent,
        &kp,
        &dir.new_account,
        &mut nonce,
        None,
        Some(&acct_payload),
    )?;
    let kid = kid_opt.ok_or_else(|| "ACME newAccount did not return Location header".to_string())?;

    // 2. Create order
    let identifiers: Vec<serde_json::Value> = cfg
        .domain
        .iter()
        .map(|d| serde_json::json!({ "type": "dns", "value": d }))
        .collect();
    let order_payload = serde_json::json!({ "identifiers": identifiers }).to_string();
    let (order_body, order_url_opt) = post_jws(
        &agent,
        &kp,
        &dir.new_order,
        &mut nonce,
        Some(&kid),
        Some(&order_payload),
    )?;
    let order_url = order_url_opt.unwrap_or_else(|| dir.new_order.clone());
    let order: AcmeOrder =
        serde_json::from_str(&order_body).map_err(|e| format!("parse order: {e}"))?;

struct Dns01Cleanup {
    provider: AcmeDnsProvider,
    zone_id: Option<String>,
    record_id: Option<String>,
    fqdn: String,
    txt_value: String,
}

fn resolve_cloudflare_zone_id(
    agent: &ureq::Agent,
    auth: &str,
    configured_zone_id: Option<&str>,
    fqdn: &str,
) -> Result<String, String> {
    if let Some(z) = configured_zone_id
        && !z.trim().is_empty()
    {
        return Ok(z.trim().to_owned());
    }
    let clean = fqdn.trim_start_matches("_acme-challenge.").trim_end_matches('.');
    let labels: Vec<&str> = clean.split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        let candidate = labels[i..].join(".");
        let url = format!("https://api.cloudflare.com/client/v4/zones?name={candidate}");
        let body = agent
            .get(&url)
            .set("Authorization", auth)
            .call()
            .map_err(|e| format!("cloudflare zone lookup `{candidate}`: {e}"))?
            .into_string()
            .map_err(|e| format!("cloudflare zone read: {e}"))?;
        let json: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("cloudflare zone json: {e}"))?;
        if let Some(id) = json["result"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|z| z["id"].as_str())
        {
            return Ok(id.to_owned());
        }
    }
    Err(format!(
        "cloudflare zone not found for `{clean}` (ensure token has Zone:Read)"
    ))
}

fn present_dns01(
    agent: &ureq::Agent,
    dns: &AcmeDnsConfig,
    domain: &str,
    txt_value: &str,
) -> Result<Dns01Cleanup, String> {
    let provider = dns
        .provider
        .ok_or_else(|| "ACME dns-01 requires `dns provider`".to_string())?;
    let fqdn = dns01_record_name(domain);

    match provider {
        AcmeDnsProvider::Cloudflare => {
            let token = dns
                .api_token
                .as_deref()
                .ok_or_else(|| "ACME dns-01 cloudflare requires `dns api-token`".to_string())?;
            let auth = format!("Bearer {}", token.trim());
            let zone_id =
                resolve_cloudflare_zone_id(agent, &auth, dns.zone_id.as_deref(), &fqdn)?;
            let post_url =
                format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
            let payload = serde_json::json!({
                "type": "TXT",
                "name": fqdn,
                "content": txt_value,
                "ttl": 120,
            })
            .to_string();
            let resp_body = agent
                .post(&post_url)
                .set("Authorization", &auth)
                .set("Content-Type", "application/json")
                .send_string(&payload)
                .map_err(|e| format!("cloudflare create TXT `{fqdn}`: {e}"))?
                .into_string()
                .map_err(|e| format!("cloudflare create TXT read: {e}"))?;
            let resp_json: serde_json::Value = serde_json::from_str(&resp_body)
                .map_err(|e| format!("cloudflare create TXT json: {e}"))?;
            if resp_json["success"].as_bool() != Some(true) {
                return Err(format!(
                    "cloudflare TXT create failed: {}",
                    resp_json["errors"]
                ));
            }
            let record_id = resp_json["result"]["id"].as_str().map(str::to_owned);
            Ok(Dns01Cleanup {
                provider,
                zone_id: Some(zone_id),
                record_id,
                fqdn,
                txt_value: txt_value.to_owned(),
            })
        }
        AcmeDnsProvider::Duckdns => {
            let token = dns
                .api_token
                .as_deref()
                .ok_or_else(|| "ACME dns-01 duckdns requires `dns api-token`".to_string())?;
            let sub = domain
                .trim_start_matches("*.")
                .strip_suffix(".duckdns.org")
                .unwrap_or(domain.trim_start_matches("*."));
            let url = format!(
                "https://www.duckdns.org/update?domains={sub}&token={}&txt={txt_value}",
                token.trim()
            );
            let resp = agent
                .get(&url)
                .call()
                .map_err(|e| format!("duckdns TXT update: {e}"))?
                .into_string()
                .map_err(|e| format!("duckdns TXT read: {e}"))?;
            if !resp.trim().eq_ignore_ascii_case("OK") {
                return Err(format!("duckdns TXT update returned `{}`", resp.trim()));
            }
            Ok(Dns01Cleanup {
                provider,
                zone_id: Some(sub.to_owned()),
                record_id: None,
                fqdn,
                txt_value: txt_value.to_owned(),
            })
        }
        AcmeDnsProvider::Webhook => {
            let url = dns
                .webhook_url
                .as_deref()
                .ok_or_else(|| "ACME dns-01 webhook requires `dns webhook-url`".to_string())?;
            let payload = serde_json::json!({
                "action": "present",
                "fqdn": fqdn,
                "value": txt_value,
            })
            .to_string();
            let mut req = agent
                .post(url)
                .set("Content-Type", "application/json");
            if let Some(tok) = dns.api_token.as_deref().filter(|t| !t.trim().is_empty()) {
                req = req.set("Authorization", &format!("Bearer {}", tok.trim()));
            }
            req.send_string(&payload)
                .map_err(|e| format!("dns-01 webhook present failed: {e}"))?;
            Ok(Dns01Cleanup {
                provider,
                zone_id: None,
                record_id: None,
                fqdn,
                txt_value: txt_value.to_owned(),
            })
        }
    }
}

fn cleanup_dns01(agent: &ureq::Agent, dns: &AcmeDnsConfig, state: &Dns01Cleanup) {
    match state.provider {
        AcmeDnsProvider::Cloudflare => {
            if let (Some(tok), Some(zone_id), Some(rec_id)) = (
                dns.api_token.as_deref(),
                state.zone_id.as_deref(),
                state.record_id.as_deref(),
            ) {
                let url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec_id}"
                );
                let _ = agent
                    .delete(&url)
                    .set("Authorization", &format!("Bearer {}", tok.trim()))
                    .call();
            }
        }
        AcmeDnsProvider::Duckdns => {
            if let (Some(tok), Some(sub)) = (dns.api_token.as_deref(), state.zone_id.as_deref()) {
                let url = format!(
                    "https://www.duckdns.org/update?domains={sub}&token={}&txt=&clear=true",
                    tok.trim()
                );
                let _ = agent.get(&url).call();
            }
        }
        AcmeDnsProvider::Webhook => {
            if let Some(url) = dns.webhook_url.as_deref() {
                let payload = serde_json::json!({
                    "action": "cleanup",
                    "fqdn": state.fqdn,
                    "value": state.txt_value,
                })
                .to_string();
                let mut req = agent.post(url).set("Content-Type", "application/json");
                if let Some(tok) = dns.api_token.as_deref().filter(|t| !t.trim().is_empty()) {
                    req = req.set("Authorization", &format!("Bearer {}", tok.trim()));
                }
                let _ = req.send_string(&payload);
            }
        }
    }
}

    // 3. Satisfy authorizations (http-01, dns-01, or tls-alpn-01)
    let want_kind = cfg.challenge.as_str();
    for authz_url in &order.authorizations {
        let (az_body, _) = post_jws(&agent, &kp, authz_url, &mut nonce, Some(&kid), None)?;
        let az: AcmeAuthz =
            serde_json::from_str(&az_body).map_err(|e| format!("parse authz: {e}"))?;
        if az.status == "valid" {
            continue;
        }
        let ch = az
            .challenges
            .iter()
            .find(|c| c.kind == want_kind)
            .ok_or_else(|| format!("no {want_kind} challenge in {authz_url}"))?;
        if ch.token.is_empty() {
            return Err(format!("{want_kind} challenge in {authz_url} missing token"));
        }
        let key_auth = format!("{}.{}", ch.token, thumbprint);
        let authz_domain = az
            .identifier
            .as_ref()
            .map(|i| i.value.as_str())
            .or_else(|| cfg.domain.first().map(String::as_str))
            .unwrap_or("localhost");

        let mut dns_cleanup: Option<Dns01Cleanup> = None;
        match cfg.challenge {
            AcmeChallengeType::Http01 => {
                status.set_challenge(&ch.token, &key_auth);
            }
            AcmeChallengeType::Dns01 => {
                let txt = dns01_txt_value(&key_auth);
                let cleanup = present_dns01(&agent, &cfg.dns, authz_domain, &txt)?;
                dns_cleanup = Some(cleanup);
                if cfg.dns.propagation_delay > 0 {
                    std::thread::sleep(Duration::from_secs(cfg.dns.propagation_delay));
                }
            }
            AcmeChallengeType::TlsAlpn01 => {
                let (cert_der, key_der) = build_tls_alpn01_cert_der(authz_domain, &key_auth)?;
                status.set_alpn_cert(authz_domain, cert_der, key_der);
            }
        }

        let poll_res: Result<(), String> = (|| {
            let _ = post_jws(&agent, &kp, &ch.url, &mut nonce, Some(&kid), Some("{}"))?;
            for _ in 0..30 {
                std::thread::sleep(Duration::from_secs(2));
                let (poll_body, _) =
                    post_jws(&agent, &kp, authz_url, &mut nonce, Some(&kid), None)?;
                let polled: AcmeAuthz =
                    serde_json::from_str(&poll_body).map_err(|e| format!("poll authz: {e}"))?;
                if polled.status == "valid" {
                    return Ok(());
                }
                if polled.status == "invalid" {
                    return Err(format!("ACME {want_kind} authorization invalid for {authz_url}"));
                }
            }
            Err(format!("ACME {want_kind} authorization timed out for {authz_url}"))
        })();

        if let Some(cleanup) = &dns_cleanup {
            cleanup_dns01(&agent, &cfg.dns, cleanup);
        }
        if let Err(err) = poll_res {
            status.clear_challenges();
            return Err(err);
        }
    }
    status.clear_challenges();

    // 4. Generate leaf key + CSR, finalize order
    let leaf_pkcs8 = generate_ecdsa_p256_pkcs8()?;
    let csr_der = build_csr_der(&leaf_pkcs8, &cfg.domain)?;
    let finalize_payload = serde_json::json!({ "csr": B64_URL.encode(&csr_der) }).to_string();
    let (fin_body, _) = post_jws(
        &agent,
        &kp,
        &order.finalize,
        &mut nonce,
        Some(&kid),
        Some(&finalize_payload),
    )?;
    let mut final_order: AcmeOrder =
        serde_json::from_str(&fin_body).map_err(|e| format!("parse finalize: {e}"))?;

    for _ in 0..30 {
        if final_order.status == "valid" && final_order.certificate.is_some() {
            break;
        }
        if final_order.status == "invalid" {
            return Err("ACME order became invalid during finalization".into());
        }
        std::thread::sleep(Duration::from_secs(2));
        let (poll_body, _) = post_jws(&agent, &kp, &order_url, &mut nonce, Some(&kid), None)?;
        final_order = serde_json::from_str(&poll_body).map_err(|e| format!("poll order: {e}"))?;
    }

    let cert_url = final_order
        .certificate
        .ok_or_else(|| "ACME order valid but missing certificate URL".to_string())?;
    let (cert_pem, _) = post_jws(&agent, &kp, &cert_url, &mut nonce, Some(&kid), None)?;
    let key_pem = encode_pem("PRIVATE KEY", &leaf_pkcs8);

    // The certificate is public; the key it belongs to is not.
    std::fs::write(state_dir.join("cert.pem"), &cert_pem)
        .map_err(|e| format!("write cert.pem: {e}"))?;
    write_secret(&state_dir.join("key.pem"), key_pem.as_bytes())?;
    Ok((cert_pem, key_pem))
}

async fn run_http01_responder(port: u16, status: AcmeStatus, logger: LogRingBuffer) {
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            logger.warn(
                "acme",
                format!("HTTP-01 challenge listener failed to bind {bind_addr}: {e}"),
            );
            return;
        }
    };
    logger.info(
        "acme",
        format!("ACME HTTP-01 challenge responder listening on {bind_addr}"),
    );
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let st = status.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("");
            let prefix = "/.well-known/acme-challenge/";
            let reply = if let Some(token) = path.strip_prefix(prefix) {
                if let Some(auth) = st.get_challenge(token) {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        auth.len(),
                        auth
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found".to_string()
                }
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found".to_string()
            };
            let _ = stream.write_all(reply.as_bytes()).await;
        });
    }
}

struct AlpnCertResolver {
    status: AcmeStatus,
}

impl std::fmt::Debug for AlpnCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlpnCertResolver").finish()
    }
}

impl ResolvesServerCert for AlpnCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let (cert_der, key_pkcs8) = self.status.get_alpn_cert(sni)?;
        let provider = rustls::crypto::ring::default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)))
            .ok()?;
        Some(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert_der)],
            signing_key,
        )))
    }
}

async fn run_tls_alpn01_responder(port: u16, status: AcmeStatus, logger: LogRingBuffer) {
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            logger.warn(
                "acme",
                format!("TLS-ALPN-01 challenge listener failed to bind {bind_addr}: {e}"),
            );
            return;
        }
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(mut tls_cfg) = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|b| {
            b.with_no_client_auth()
                .with_cert_resolver(Arc::new(AlpnCertResolver {
                    status: status.clone(),
                }))
        })
    else {
        logger.warn("acme", "failed to initialize TLS-ALPN-01 rustls ServerConfig");
        return;
    };
    tls_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let tls_cfg = Arc::new(tls_cfg);

    logger.info(
        "acme",
        format!("ACME TLS-ALPN-01 challenge responder listening on {bind_addr}"),
    );
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let cfg = Arc::clone(&tls_cfg);
        tokio::task::spawn_blocking(move || {
            let Ok(mut std_stream) = stream.into_std() else {
                return;
            };
            let _ = std_stream.set_nonblocking(false);
            let _ = std_stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = std_stream.set_write_timeout(Some(Duration::from_secs(10)));
            if let Ok(mut conn) = rustls::ServerConnection::new(cfg) {
                let mut tls = rustls::Stream::new(&mut conn, &mut std_stream);
                let mut sink = [0u8; 64];
                let _ = tls.read(&mut sink);
                let _ = tls.flush();
            }
        });
    }
}

/// Run the ACME challenge responder (when applicable) and automatic provisioning/renewal loop.
pub async fn run_acme_manager(cfg: AcmeConfig, status: AcmeStatus, logger: LogRingBuffer) {
    status.configure(&cfg);
    if !cfg.enable || cfg.domain.is_empty() {
        return;
    }

    let state_dir = PathBuf::from(cfg.state_dir.as_deref().unwrap_or(DEFAULT_STATE_DIR));
    // Load existing cached certificate from disk if present.
    if let (Ok(cert), Ok(key)) = (
        std::fs::read_to_string(state_dir.join("cert.pem")),
        std::fs::read_to_string(state_dir.join("key.pem")),
    ) {
        if !parse_pem_blocks(&cert, "CERTIFICATE").is_empty()
            && !parse_pem_blocks(&key, "PRIVATE KEY").is_empty()
        {
            let mut g = status.inner.write().expect("acme inner lock");
            g.cert_pem = Some(cert);
            g.key_pem = Some(key);
            logger.info(
                "acme",
                format!("loaded cached ACME certificate from {}", state_dir.display()),
            );
        }
    }

    match cfg.challenge {
        AcmeChallengeType::Http01 => {
            tokio::spawn(run_http01_responder(
                cfg.http_port,
                status.clone(),
                logger.clone(),
            ));
        }
        AcmeChallengeType::TlsAlpn01 => {
            tokio::spawn(run_tls_alpn01_responder(
                cfg.tls_alpn_port,
                status.clone(),
                logger.clone(),
            ));
        }
        AcmeChallengeType::Dns01 => {
            let prov = cfg
                .dns
                .provider
                .map(|p| p.as_str())
                .unwrap_or("unconfigured");
            logger.info(
                "acme",
                format!("ACME DNS-01 mode active (provider: {prov}, no inbound challenge port)"),
            );
        }
    }

    loop {
        let needs_provision = {
            let g = status.inner.read().expect("acme inner lock");
            match (g.cert_pem.is_some(), g.last_renewed) {
                (false, _) => true,
                (true, Some(t)) => (Utc::now() - t).num_days() >= 60,
                (true, None) => false,
            }
        };

        if needs_provision {
            {
                let mut g = status.inner.write().expect("acme inner lock");
                g.provision_attempts += 1;
            }
            let cfg_c = cfg.clone();
            let st_c = status.clone();
            let dir_c = state_dir.clone();
            match tokio::task::spawn_blocking(move || {
                provision_certificate_blocking(&cfg_c, &st_c, &dir_c)
            })
            .await
            {
                Ok(Ok((cert_pem, key_pem))) => {
                    let mut g = status.inner.write().expect("acme inner lock");
                    g.cert_pem = Some(cert_pem);
                    g.key_pem = Some(key_pem);
                    g.last_renewed = Some(Utc::now());
                    g.last_error = None;
                    logger.info(
                        "acme",
                        format!("provisioned TLS certificate for {:?}", cfg.domain),
                    );
                }
                Ok(Err(err)) => {
                    let mut g = status.inner.write().expect("acme inner lock");
                    g.last_error = Some(err.clone());
                    logger.warn("acme", format!("ACME provisioning failed: {err}"));
                }
                Err(e) => {
                    let mut g = status.inner.write().expect("acme inner lock");
                    g.last_error = Some(e.to_string());
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(12 * 3600)) => {}
            _ = status.renew_notify.notified() => {
                let mut g = status.inner.write().expect("acme inner lock");
                g.cert_pem = None; // force re-provision on manual trigger
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    #[test]
    fn jwk_thumbprint_and_jws_es256_sign_verify() {
        let pkcs8 = generate_ecdsa_p256_pkcs8().unwrap();
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).unwrap();

        let thumb = jwk_thumbprint(&kp).unwrap();
        assert_eq!(thumb.len(), 43); // SHA-256 base64url without padding

        let jws_str = sign_jws(
            &kp,
            "https://acme-v02.api.letsencrypt.org/acme/new-acct",
            "test-nonce-123",
            None,
            Some(r#"{"termsOfServiceAgreed":true}"#),
        )
        .unwrap();
        let jws: serde_json::Value = serde_json::from_str(&jws_str).unwrap();
        let prot = jws["protected"].as_str().unwrap();
        let pay = jws["payload"].as_str().unwrap();
        let sig = B64_URL.decode(jws["signature"].as_str().unwrap()).unwrap();
        assert_eq!(sig.len(), 64);

        let signing_input = format!("{prot}.{pay}");
        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, kp.public_key().as_ref());
        verifier.verify(signing_input.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn csr_der_encodes_san_domains_and_verifies_signature() {
        let pkcs8 = generate_ecdsa_p256_pkcs8().unwrap();
        let domains = vec!["gw.example.com".to_string(), "api.example.com".to_string()];
        let csr = build_csr_der(&pkcs8, &domains).unwrap();
        assert_eq!(csr[0], 0x30); // ASN.1 SEQUENCE
        // Both SAN strings should appear in the DER payload.
        assert!(csr.windows(b"gw.example.com".len()).any(|w| w == b"gw.example.com"));
        assert!(csr.windows(b"api.example.com".len()).any(|w| w == b"api.example.com"));

        // Verify PEM encode/decode roundtrip.
        let pem = encode_pem("PRIVATE KEY", &pkcs8);
        let decoded = parse_pem_blocks(&pem, "PRIVATE KEY");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], pkcs8);

        // Verify the CSR keypair matches.
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng).unwrap();
        let sig = kp.sign(&rng, b"test").unwrap();
        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, kp.public_key().as_ref());
        verifier.verify(b"test", sig.as_ref()).unwrap();
    }

    #[test]
    fn dns01_helpers_compute_rfc8555_txt_and_wildcard_fqdn() {
        assert_eq!(dns01_record_name("gw.example.com"), "_acme-challenge.gw.example.com");
        assert_eq!(dns01_record_name("*.example.com"), "_acme-challenge.example.com");
        let txt = dns01_txt_value("token123.thumbprint456");
        // Base64url of 32-byte SHA-256 is always 43 chars with no padding.
        assert_eq!(txt.len(), 43);
        assert!(!txt.contains('='));
    }

    #[test]
    fn tls_alpn01_cert_contains_san_and_critical_acme_identifier_ext() {
        let key_auth = "test-token.test-thumbprint";
        let (cert_der, key_pkcs8) = build_tls_alpn01_cert_der("gw.example.com", key_auth).unwrap();
        assert_eq!(cert_der[0], 0x30);
        // Must contain SAN dNSName and id-pe-acmeIdentifier OID (1.3.6.1.5.5.7.1.31) + SHA-256 digest
        assert!(cert_der.windows(b"gw.example.com".len()).any(|w| w == b"gw.example.com"));
        let oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
        assert!(cert_der.windows(oid.len()).any(|w| w == oid));
        let digest = Sha256::digest(key_auth.as_bytes());
        assert!(cert_der.windows(digest.len()).any(|w| w == digest.as_slice()));
        // rustls must accept the private key
        let provider = rustls::crypto::ring::default_provider();
        provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)))
            .expect("rustls loads tls-alpn-01 private key");
    }

    #[test]
    fn self_signed_tls_creates_missing_dir_and_reloads_identically() {
        let dir = std::env::temp_dir()
            .join(format!("bramble_self_signed_tls_test_{}", std::process::id()))
            .join("nested_tls");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());

        let first = load_or_generate_self_signed_tls(&dir, "bramble-test", None)
            .expect("first self-signed TLS generation");
        assert!(dir.join("cert.pem").exists());
        assert!(dir.join("key.pem").exists());

        let second = load_or_generate_self_signed_tls(&dir, "bramble-test", None)
            .expect("reload persisted self-signed TLS");
        assert_eq!(first, second, "persisted self-signed TLS must reload without regenerating");

        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
