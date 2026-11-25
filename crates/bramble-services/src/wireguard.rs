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
    use std::net::{IpAddr, SocketAddr};

    use base64::Engine;
    use bramble_config::Config;
    use wireguard_uapi::WgSocket;
    use wireguard_uapi::set::{AllowedIp, Device, Peer};

    use crate::ServiceError;

    fn decode_key(b64: &str) -> Result<[u8; 32], ServiceError> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| ServiceError::Config(format!("invalid wireguard base64 key: {e}")))?;
        bytes
            .try_into()
            .map_err(|_| ServiceError::Config("wireguard key must decode to 32 bytes".into()))
    }

    struct OwnedPeerData {
        pub_key: [u8; 32],
        endpoint: Option<SocketAddr>,
        allowed_ips: Vec<(IpAddr, u8)>,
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

            let mut owned_peers = Vec::new();
            for peer_cfg in wg.peer.values() {
                let Some(pub_b64) = &peer_cfg.public_key else {
                    continue;
                };
                let pub_key = decode_key(pub_b64)?;
                let endpoint = peer_cfg
                    .endpoint
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok());
                let allowed_ips = peer_cfg
                    .allowed_ips
                    .iter()
                    .filter_map(|cidr| {
                        let (ip_s, pfx_s) = cidr.split_once('/')?;
                        let ip = ip_s.parse::<IpAddr>().ok()?;
                        let mask = pfx_s.parse::<u8>().ok()?;
                        Some((ip, mask))
                    })
                    .collect();
                owned_peers.push(OwnedPeerData {
                    pub_key,
                    endpoint,
                    allowed_ips,
                });
            }

            let mut peers = Vec::with_capacity(owned_peers.len());
            for op in &owned_peers {
                let mut peer = Peer::from_public_key(&op.pub_key);
                peer.endpoint = op.endpoint.as_ref();
                peer.allowed_ips = op
                    .allowed_ips
                    .iter()
                    .map(|(ip, mask)| AllowedIp {
                        ipaddr: ip,
                        cidr_mask: Some(*mask),
                    })
                    .collect();
                peers.push(peer);
            }

            let mut dev = Device::from_ifname(ifname);
            if let Some(ref pk) = private_key {
                dev.private_key = Some(pk);
            }
            dev.listen_port = wg.listen_port;
            dev.peers = peers;

            wg_sock
                .set_device(dev)
                .map_err(|e| ServiceError::Config(format!("set wireguard `{ifname}`: {e}")))?;
        }

        Ok(())
    }
}
