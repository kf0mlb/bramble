//! WireGuard configuration validation and interface management.

use bramble_config::Config;

use crate::ServiceError;

/// Validate WireGuard interface and peer key formats in `config`.
pub fn validate_wireguard(config: &Config) -> Result<(), ServiceError> {
    for (ifname, wg) in &config.interfaces.wireguard {
        if let Some(pk) = &wg.private_key
            && !looks_like_wg_key(pk)
        {
            return Err(ServiceError::Config(format!(
                "wireguard `{ifname}` private-key must be a 44-char base64 key"
            )));
        }
        for (peer_name, peer) in &wg.peer {
            if let Some(pub_k) = &peer.public_key
                && !looks_like_wg_key(pub_k)
            {
                return Err(ServiceError::Config(format!(
                    "wireguard `{ifname}` peer `{peer_name}` public-key must be a 44-char base64 key"
                )));
            }
        }
    }
    Ok(())
}

fn looks_like_wg_key(s: &str) -> bool {
    s.len() == 44 && s.ends_with('=')
}
