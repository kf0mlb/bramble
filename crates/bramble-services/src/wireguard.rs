//! WireGuard configuration validation, pure-Rust X25519 keygen, and Linux netlink management.

use base64::Engine;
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
            if let Some(psk) = &peer.preshared_key
                && !looks_like_wg_key(psk)
            {
                return Err(ServiceError::Config(format!(
                    "wireguard `{ifname}` peer `{peer_name}` preshared-key must be a 44-char base64 key"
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

/// Query live WireGuard interface and peer status from the kernel.
pub fn query_wireguard_status(config: &Config) -> Result<String, ServiceError> {
    #[cfg(target_os = "linux")]
    {
        linux::status_wireguard(config)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Ok("WireGuard status is only available on Linux.\n".to_string())
    }
}

/// Generate a fresh WireGuard `(private_key, public_key)` base64 keypair in pure Rust.
pub fn generate_wireguard_keypair() -> Result<(String, String), ServiceError> {
    let mut sk = [0u8; 32];
    fill_random_bytes(&mut sk)?;
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    let pk = x25519_base(&sk);
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok((b64.encode(sk), b64.encode(pk)))
}

fn looks_like_wg_key(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && base64::engine::general_purpose::STANDARD
            .decode(s)
            .map(|b| b.len() == 32)
            .unwrap_or(false)
}

fn fill_random_bytes(buf: &mut [u8; 32]) -> Result<(), ServiceError> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| ServiceError::Config(format!("open /dev/urandom: {e}")))?;
        f.read_exact(buf)
            .map_err(|e| ServiceError::Config(format!("read /dev/urandom: {e}")))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use sha2::{Digest, Sha256};
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use std::time::{SystemTime, UNIX_EPOCH};

        let mut hasher = Sha256::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        hasher.update(now.to_le_bytes());
        for _ in 0..4 {
            let mut h = RandomState::new().build_hasher();
            h.write_u128(now);
            hasher.update(h.finish().to_le_bytes());
        }
        buf.copy_from_slice(&hasher.finalize());
        Ok(())
    }
}

// Pure-Rust Curve25519 (RFC 7748) Montgomery ladder for X25519 basepoint scalar multiplication.
type Fe = [i64; 16];

fn fe_zero() -> Fe {
    [0; 16]
}

fn fe_one() -> Fe {
    let mut out = [0; 16];
    out[0] = 1;
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0i64; 16];
    for i in 0..16 {
        out[i] = a[i] + b[i];
    }
    out
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0i64; 16];
    for i in 0..16 {
        out[i] = a[i] - b[i];
    }
    out
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut out = [0i64; 16];
    out.copy_from_slice(&t[..16]);
    fe_carry(&mut out);
    fe_carry(&mut out);
    out
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(a: &Fe) -> Fe {
    let mut c = *a;
    for b in (0..=253).rev() {
        c = fe_sq(&c);
        if b != 2 && b != 4 {
            c = fe_mul(&c, a);
        }
    }
    c
}

fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: i64) {
    let mask = -swap;
    for i in 0..16 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn fe_from_bytes(src: &[u8; 32]) -> Fe {
    let mut out = [0i64; 16];
    for i in 0..16 {
        out[i] = i64::from(src[2 * i]) + (i64::from(src[2 * i + 1]) << 8);
    }
    out[15] &= 0x7fff;
    out
}

fn fe_to_bytes(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    for _ in 0..2 {
        let mut m = [0i64; 16];
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let borrow = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - borrow);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = fe_from_bytes(u_bytes);
    let mut x2 = fe_one();
    let mut z2 = fe_zero();
    let mut x3 = x1;
    let mut z3 = fe_one();
    let mut swap = 0i64;

    let mut a24 = fe_zero();
    a24[0] = 0xdb41;
    a24[1] = 1; // 121665 = 0x1db41

    for pos in (0..255).rev() {
        let bit = i64::from((k[pos >> 3] >> (pos & 7)) & 1);
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);

        let sum = fe_add(&da, &cb);
        x3 = fe_sq(&sum);
        let diff = fe_sub(&da, &cb);
        z3 = fe_mul(&x1, &fe_sq(&diff));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);

    fe_to_bytes(&fe_mul(&x2, &fe_inv(&z2)))
}

fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fmt::Write;
    use std::net::{IpAddr, SocketAddr};
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::Engine;
    use bramble_config::Config;
    use wireguard_uapi::set::{AllowedIp, Device, Peer, WgDeviceF, WgPeerF};
    use wireguard_uapi::{DeviceInterface, WgSocket};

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
        psk: Option<[u8; 32]>,
        endpoint: Option<SocketAddr>,
        keepalive: Option<u16>,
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
                let psk = match &peer_cfg.preshared_key {
                    Some(k) => Some(decode_key(k)?),
                    None => None,
                };
                let endpoint = match peer_cfg.endpoint.as_deref() {
                    Some(s) => tokio::net::lookup_host(s)
                        .await
                        .ok()
                        .and_then(|mut it| it.next()),
                    None => None,
                };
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
                    psk,
                    endpoint,
                    keepalive: peer_cfg.persistent_keepalive,
                    allowed_ips,
                });
            }

            let mut peers = Vec::with_capacity(owned_peers.len());
            for op in &owned_peers {
                let mut peer = Peer::from_public_key(&op.pub_key)
                    .flags(vec![WgPeerF::ReplaceAllowedIps]);
                if let Some(ref psk) = op.psk {
                    peer.preshared_key = Some(psk);
                }
                peer.endpoint = op.endpoint.as_ref();
                peer.persistent_keepalive_interval = op.keepalive;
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

            let mut dev = Device::from_ifname(ifname).flags(vec![WgDeviceF::ReplacePeers]);
            if let Some(ref pk) = private_key {
                dev.private_key = Some(pk);
            }
            dev.listen_port = wg.listen_port;
            dev.peers = peers;

            wg_sock
                .set_device(dev)
                .map_err(|e| ServiceError::Config(format!("set wireguard `{ifname}`: {e}")))?;

            // Install kernel device routes for peer `allowed-ips` (excluding default 0.0.0.0/0
            // and ::/0 so we don't clobber the main default route without a policy routing table).
            if let Ok((conn, handle, _)) = rtnetlink::new_connection() {
                tokio::spawn(conn);
                let c_if = std::ffi::CString::new(ifname.as_str()).unwrap_or_default();
                let idx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                if idx > 0 {
                    for op in &owned_peers {
                        for &(ip, mask) in &op.allowed_ips {
                            if mask == 0 {
                                continue;
                            }
                            match ip {
                                IpAddr::V4(v4) => {
                                    let _ = handle
                                        .route()
                                        .add()
                                        .v4()
                                        .destination_prefix(v4, mask)
                                        .output_interface(idx)
                                        .replace()
                                        .execute()
                                        .await;
                                }
                                IpAddr::V6(v6) => {
                                    let _ = handle
                                        .route()
                                        .add()
                                        .v6()
                                        .destination_prefix(v6, mask)
                                        .output_interface(idx)
                                        .replace()
                                        .execute()
                                        .await;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn format_bytes(bytes: u64) -> String {
        if bytes >= 1024 * 1024 * 1024 {
            format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
        } else if bytes >= 1024 * 1024 {
            format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
        } else if bytes >= 1024 {
            format!("{:.2} KiB", bytes as f64 / 1024.0)
        } else {
            format!("{bytes} B")
        }
    }

    pub fn status_wireguard(config: &Config) -> Result<String, ServiceError> {
        if config.interfaces.wireguard.is_empty() {
            return Ok("No WireGuard interfaces configured.\n".to_string());
        }

        let mut wg_sock = WgSocket::connect()
            .map_err(|e| ServiceError::Config(format!("open wireguard netlink: {e}")))?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut out = String::new();
        for ifname in config.interfaces.wireguard.keys() {
            let dev = match wg_sock.get_device(DeviceInterface::from_name(ifname.as_str())) {
                Ok(d) => d,
                Err(e) => {
                    writeln!(out, "interface: {ifname} (error: {e})").ok();
                    continue;
                }
            };
            writeln!(out, "interface: {}", dev.ifname).ok();
            if let Some(pk) = dev.public_key {
                writeln!(out, "  public key: {}", b64.encode(pk)).ok();
            }
            if dev.listen_port > 0 {
                writeln!(out, "  listening port: {}", dev.listen_port).ok();
            }
            for peer in &dev.peers {
                writeln!(out, "  peer: {}", b64.encode(peer.public_key)).ok();
                if peer.preshared_key != [0u8; 32] {
                    writeln!(out, "    preshared key: (hidden)").ok();
                }
                if let Some(ep) = peer.endpoint {
                    writeln!(out, "    endpoint: {ep}").ok();
                }
                if !peer.allowed_ips.is_empty() {
                    let ips: Vec<String> = peer
                        .allowed_ips
                        .iter()
                        .map(|a| format!("{}/{}", a.ipaddr, a.cidr_mask))
                        .collect();
                    writeln!(out, "    allowed ips: {}", ips.join(", ")).ok();
                }
                let hs_secs = peer.last_handshake_time.as_secs();
                if hs_secs > 0 {
                    let ago = now_secs.saturating_sub(hs_secs);
                    writeln!(out, "    latest handshake: {ago} seconds ago").ok();
                }
                writeln!(
                    out,
                    "    transfer: {} received, {} sent",
                    format_bytes(peer.rx_bytes),
                    format_bytes(peer.tx_bytes)
                )
                .ok();
                if peer.persistent_keepalive_interval > 0 {
                    writeln!(
                        out,
                        "    persistent keepalive: every {} seconds",
                        peer.persistent_keepalive_interval
                    )
                    .ok();
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_x25519_vector() {
        // RFC 7748 Section 6.1: Alice's private key -> Alice's public key
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let expected_pub: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        assert_eq!(x25519_base(&alice_priv), expected_pub);
    }

    #[test]
    fn generate_keypair_produces_valid_44_char_keys() {
        let (sk, pk) = generate_wireguard_keypair().expect("keygen");
        assert!(looks_like_wg_key(&sk), "bad sk: {sk}");
        assert!(looks_like_wg_key(&pk), "bad pk: {pk}");
        assert_ne!(sk, pk);
    }
}
