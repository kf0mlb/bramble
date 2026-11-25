//! Built-in DNS forwarder with automatic DHCP lease hostname resolution.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use bramble_config::Config;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::ServiceError;
use crate::lease::LeaseTable;

/// Extract the queried QNAME (e.g. `nas.home.arpa`) and QTYPE from a raw DNS packet.
pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if i + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[i..i + len]).into_owned());
        i += len;
    }
    if i + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    let q_end = i + 4;
    Some((labels.join("."), qtype, q_end))
}

/// Build an A-record DNS response for `query` pointing to `ip`.
pub fn build_a_response(query: &[u8], q_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&query[..q_end]);
    // Set QR=1 (response), AA=1 (authoritative), keep RD, set RA=1
    resp[2] = (query[2] & 0x01) | 0x84;
    resp[3] = 0x80;
    // ANCOUNT = 1
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    // Answer: pointer to QNAME at offset 12 (0xC00C), TYPE A (1), CLASS IN (1), TTL 60s, RDLENGTH 4
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Try to resolve a DNS query locally from active DHCP leases.
pub fn resolve_local(
    query: &[u8],
    domain: Option<&str>,
    leases: &LeaseTable,
) -> Option<Vec<u8>> {
    let (qname, qtype, q_end) = parse_dns_question(query)?;
    // Only answer A (1) queries locally.
    if qtype != 1 {
        return None;
    }
    let short_name = match domain {
        Some(d) => qname
            .strip_suffix(&format!(".{d}"))
            .unwrap_or(qname.as_str()),
        None => qname.as_str(),
    };
    let ip = leases.find_by_hostname(short_name)?;
    Some(build_a_response(query, q_end, ip))
}

/// Run the DNS forwarder on the configured listen addresses.
pub async fn run_dns_forwarder(config: &Config, leases: LeaseTable) -> Result<(), ServiceError> {
    let dns = &config.service.dns_forwarder;
    if dns.listen_address.is_empty() || dns.upstream.is_empty() {
        return Ok(());
    }

    let listen_ip: IpAddr = dns.listen_address[0]
        .parse()
        .map_err(|e| ServiceError::Config(format!("invalid dns listen address: {e}")))?;
    let upstream_ip: IpAddr = dns.upstream[0]
        .parse()
        .map_err(|e| ServiceError::Config(format!("invalid dns upstream: {e}")))?;

    let sock = UdpSocket::bind(SocketAddr::new(listen_ip, 53)).await?;
    let upstream_addr = SocketAddr::new(upstream_ip, 53);
    let domain = config.system.domain_name.clone();
    let register_leases = dns.register_dhcp_leases;

    let mut buf = [0u8; 1500];
    loop {
        let (len, client) = sock.recv_from(&mut buf).await?;
        let query = &buf[..len];

        if register_leases && let Some(local_resp) = resolve_local(query, domain.as_deref(), &leases) {
            let _ = sock.send_to(&local_resp, client).await;
            continue;
        }

        // Forward to upstream over an ephemeral UDP socket.
        if let Ok(up) = UdpSocket::bind("0.0.0.0:0").await
            && up.send_to(query, upstream_addr).await.is_ok()
        {
            let mut resp = [0u8; 1500];
            if let Ok(Ok((rlen, _))) = timeout(Duration::from_secs(2), up.recv_from(&mut resp)).await {
                let _ = sock.send_to(&resp[..rlen], client).await;
            }
        }
    }
}
