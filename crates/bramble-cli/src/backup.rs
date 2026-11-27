//! Remote config backup and restore over HTTPS / WebDAV (with optional passphrase encryption).

use std::fs;
use std::io::Read;
use std::time::Duration;

use argon2::Argon2;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BackupAuth {
    #[default]
    None,
    Basic {
        username: String,
        password: String,
    },
    Bearer(String),
}

impl BackupAuth {
    pub fn header_value(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::Basic { username, password } => {
                Some(format!("Basic {}", B64.encode(format!("{username}:{password}"))))
            }
            Self::Bearer(tok) => Some(format!("Bearer {tok}")),
        }
    }
}

/// Extract `scheme://user:pass@host/...` into `(clean_url, BackupAuth::Basic)` if present.
pub fn split_url_credentials(url: &str) -> (String, BackupAuth) {
    let Some((scheme, rest)) = url.split_once("://") else {
        return (url.to_owned(), BackupAuth::None);
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some((userinfo, host_port)) = authority.rsplit_once('@') else {
        return (url.to_owned(), BackupAuth::None);
    };
    let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let clean = format!("{scheme}://{host_port}{}", &rest[authority_end..]);
    (
        clean,
        BackupAuth::Basic {
            username: username.to_owned(),
            password: password.to_owned(),
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedBackupEnvelope {
    bramble_backup_v1: bool,
    salt: String,
    nonce: String,
    ciphertext: String,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypt a JSON config string using Argon2id + ChaCha20-Poly1305.
pub fn encrypt_config_json(json: &str, passphrase: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key_bytes = derive_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), json.as_bytes())
        .map_err(|e| format!("encryption failed: {e}"))?;

    let env = EncryptedBackupEnvelope {
        bramble_backup_v1: true,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ciphertext),
    };
    serde_json::to_string_pretty(&env).map_err(|e| format!("serialization failed: {e}"))
}

/// Decrypt an encrypted backup envelope, or pass through plain JSON if unencrypted.
pub fn decode_backup_payload(raw: &str, passphrase: Option<&str>) -> Result<String, String> {
    if let Ok(env) = serde_json::from_str::<EncryptedBackupEnvelope>(raw)
        && env.bramble_backup_v1
    {
        let pass = passphrase.ok_or_else(|| {
            "backup is encrypted; provide `passphrase <secret>` to restore".to_owned()
        })?;
        let salt = B64
            .decode(&env.salt)
            .map_err(|e| format!("invalid backup salt: {e}"))?;
        let nonce_bytes = B64
            .decode(&env.nonce)
            .map_err(|e| format!("invalid backup nonce: {e}"))?;
        if nonce_bytes.len() != 12 {
            return Err("invalid backup nonce length".into());
        }
        let ciphertext = B64
            .decode(&env.ciphertext)
            .map_err(|e| format!("invalid backup ciphertext: {e}"))?;

        let key_bytes = derive_key(pass, &salt)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| "decryption failed (wrong passphrase or corrupted backup)".to_owned())?;
        return String::from_utf8(plaintext)
            .map_err(|e| format!("decrypted backup is not valid UTF-8: {e}"));
    }
    Ok(raw.to_owned())
}

/// Upload a backup payload to `http(s)://` (PUT for WebDAV/HTTPS) or local file path.
pub fn write_backup_target(target: &str, payload: &str, auth: &BackupAuth) -> Result<(), String> {
    if target.starts_with("http://") || target.starts_with("https://") {
        let (clean_url, url_auth) = split_url_credentials(target);
        let eff_auth = if matches!(auth, BackupAuth::None) {
            &url_auth
        } else {
            auth
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_write(Duration::from_secs(20))
            .timeout_read(Duration::from_secs(20))
            .build();
        let mut req = agent
            .put(&clean_url)
            .set("Content-Type", "application/json");
        if let Some(hdr) = eff_auth.header_value() {
            req = req.set("Authorization", &hdr);
        }
        let resp = req
            .send_string(payload)
            .map_err(|e| format!("backup upload to `{clean_url}` failed: {e}"))?;
        let _ = resp.into_string();
        return Ok(());
    }
    let path = target.strip_prefix("file://").unwrap_or(target);
    fs::write(path, format!("{payload}\n"))
        .map_err(|e| format!("failed to write backup `{path}`: {e}"))
}

/// Download a backup payload from `http(s)://` or read from local file path.
pub fn read_backup_source(source: &str, auth: &BackupAuth) -> Result<String, String> {
    if source.starts_with("http://") || source.starts_with("https://") {
        let (clean_url, url_auth) = split_url_credentials(source);
        let eff_auth = if matches!(auth, BackupAuth::None) {
            &url_auth
        } else {
            auth
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(20))
            .build();
        let mut req = agent.get(&clean_url);
        if let Some(hdr) = eff_auth.header_value() {
            req = req.set("Authorization", &hdr);
        }
        let resp = req
            .call()
            .map_err(|e| format!("backup download from `{clean_url}` failed: {e}"))?;
        let mut buf = String::new();
        resp.into_reader()
            .take(16 * 1024 * 1024)
            .read_to_string(&mut buf)
            .map_err(|e| format!("backup read from `{clean_url}` failed: {e}"))?;
        return Ok(buf);
    }
    let path = source.strip_prefix("file://").unwrap_or(source);
    fs::read_to_string(path).map_err(|e| format!("failed to read backup `{path}`: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_config_backup_roundtrip() {
        let sample = "{\"system\":{\"host_name\":\"zimabramble\"}}";
        let encrypted = encrypt_config_json(sample, "hunter2").unwrap();
        assert!(!encrypted.contains("zimabramble"));

        // Missing or wrong passphrase must fail
        assert!(decode_backup_payload(&encrypted, None).is_err());
        assert!(decode_backup_payload(&encrypted, Some("wrong")).is_err());

        // Correct passphrase restores exact JSON
        let decrypted = decode_backup_payload(&encrypted, Some("hunter2")).unwrap();
        assert_eq!(decrypted, sample);
    }

    #[test]
    fn extracts_url_credentials_and_formats_auth_headers() {
        let (clean, auth) = split_url_credentials("https://alice:s3cr3t@dav.example.com/bramble.json");
        assert_eq!(clean, "https://dav.example.com/bramble.json");
        assert_eq!(
            auth.header_value().as_deref(),
            Some("Basic YWxpY2U6czNjcjN0")
        );

        let bearer = BackupAuth::Bearer("tok123".into());
        assert_eq!(bearer.header_value().as_deref(), Some("Bearer tok123"));
    }
}
