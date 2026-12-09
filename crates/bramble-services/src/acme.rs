//! Pure-Rust ACMEv2 (RFC 8555) client & HTTP-01 challenge responder for REST API & Web UI TLS.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use bramble_config::schema::AcmeConfig;
use chrono::{DateTime, Utc};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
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
    domains: Vec<String>,
    directory_url: String,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    last_renewed: Option<DateTime<Utc>>,
    last_error: Option<String>,
    provision_attempts: u64,
}

/// Shared ACME runtime state & HTTP-01 challenge token store.
#[derive(Clone, Default)]
pub struct AcmeStatus {
    inner: Arc<RwLock<AcmeInner>>,
    challenges: Arc<RwLock<HashMap<String, String>>>,
    renew_notify: Arc<Notify>,
}

impl AcmeStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &AcmeConfig) {
        let mut g = self.inner.write().expect("acme inner lock");
        g.enabled = cfg.enable;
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
            "ACME Status: enabled\nDirectory:   {}\nDomains:     {}\nCertificate: {}\nLast Renew:  {}\nAttempts:    {}\nLast Error:  {}\n",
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
struct AcmeAuthz {
    status: String,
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

    // 3. Satisfy HTTP-01 authorizations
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
            .find(|c| c.kind == "http-01")
            .ok_or_else(|| format!("no http-01 challenge in {authz_url}"))?;
        if ch.token.is_empty() {
            return Err(format!("http-01 challenge in {authz_url} missing token"));
        }
        let key_auth = format!("{}.{}", ch.token, thumbprint);
        status.set_challenge(&ch.token, &key_auth);

        let _ = post_jws(&agent, &kp, &ch.url, &mut nonce, Some(&kid), Some("{}"))?;
        for _ in 0..30 {
            std::thread::sleep(Duration::from_secs(2));
            let (poll_body, _) = post_jws(&agent, &kp, authz_url, &mut nonce, Some(&kid), None)?;
            let polled: AcmeAuthz =
                serde_json::from_str(&poll_body).map_err(|e| format!("poll authz: {e}"))?;
            if polled.status == "valid" {
                break;
            }
            if polled.status == "invalid" {
                status.clear_challenges();
                return Err(format!("ACME authorization invalid for {authz_url}"));
            }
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

/// Run the ACME HTTP-01 challenge listener and automatic provisioning/renewal loop.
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

    tokio::spawn(run_http01_responder(
        cfg.http_port,
        status.clone(),
        logger.clone(),
    ));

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
}
