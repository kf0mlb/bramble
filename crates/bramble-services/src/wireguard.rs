//! WireGuard configuration validation and Linux kernel netlink management.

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

/// Reconcile WireGuard interfaces, keys, listen ports, and peers with the kernel.
pub async fn reconcile_wireguard(config: &Config) -> Result<(), ServiceError> {
    validate_wireguard(config)?;

    #[cfg(target_os = "linux")]
    {
        linux::apply_wireguard(config).await?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
    }

    Ok(())
}

fn looks_like_wg_key(s: &str) -> bool {
    s.len() == 44 && s.ends_with('=')
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::IpAddr;

    use base64::Engine;
    use bramble_config::Config;
    use wireguard_uapi::WgSocket;
    use wireguard_uapi::set::{AllowedIp, Device, Peer};
    use wireguard_uapi::Interface;

    use crate::ServiceError;

    fn decode_key(b64: &str) -> Result<[u8; 32], ServiceError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| ServiceError::Config(format!("invalid wireguard base64 key: {e}")))?;
        bytes
            .try_into()
            .map_err(|_| ServiceError::Config("wireguard key must decode to 32 bytes".into()))
    }

    pub async fn apply_wireguard(config: &Config) -> Result<(), ServiceError> {
        if config.interfaces.wireguard.is_empty() {
            return Ok(());
        }

        let mut wg_sock = WgSocket::connect()
            .map_err(|e| ServiceError::Config(format!("open wireguard netlink: {e}")))?;

        for (ifname, wg) in &config.interfaces.wireguard {
            let private_key = match &wg.private_key {
                Some(pk) => Some(decode_key(pk)?),
                None => None,
            };

            let mut peers = Vec::new();
            let mut decoded_pubkeys: Vec<[u8; 32]> = Vec::with_capacity(wg.peer.len());
            for peer_cfg in wg.peer.values() {
                if let Some(pub_b64) = &peer_cfg.public_key {
                    decoded_pubkeys.push(decode_key(pub_b64)?);
                }
            }

            let mut pk_idx = 0usize;
            for peer_cfg in wg.peer.values() {
                if peer_cfg.public_key.is_none() {
                    continue;
                }
                let mut peer = Peer::from_public_key(&decoded_pubkeys[pk_idx]);
                pk_idx += 1;

                if let Some(ep_str) = &peer_cfg.endpoint
                    && let Ok(ep) = ep_str.parse()
                {
                    peer.endpoint = Some(ep);
                }

                let mut allowed = Vec::new();
                for cidr in &peer_cfg.allowed_ips {
                    if let Some((ip_s, pfx_s)) = cidr.split_once('/')
                        && let (Ok(ip), Ok(cidr_mask)) = (ip_s.parse::<IpAddr>(), pfx_s.parse::<u8>())
                    {
                        allowed.push(AllowedIp { ipaddr: ip, cidr_mask });
                    }
                }
                peer.allowed_ips = allowed;
                peers.push(peer);
            }

            let mut dev = Device::from_ifname(Interface::Name(ifname));
            if let Some(ref pk) = private_key {
                dev.private_key = Some(pk);
            }
            dev.listen_port = wg.listen_port;
            dev.flags.push(wireguard_uapi::set::DeviceFlags::ReplacePeers);
            dev.peers = peers;

            wg_sock
                .set_device(dev)
                .map_err(|e| ServiceError::Config(format!("set wireguard `{ifname}`: {e}")))?;
        }

        Ok(())
    }
}
