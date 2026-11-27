//! Built-in DNS forwarder with automatic DHCP lease hostname resolution.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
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

/// Forward a raw DNS query through `upstreams` in priority order, failing over
/// on timeout, I/O error, or `SERVFAIL`/`REFUSED` responses.
pub async fn forward_query_ordered(
    query: &[u8],
    upstreams: &[SocketAddr],
    per_server_timeout: Duration,
) -> Option<Vec<u8>> {
    if query.len() < 2 {
        return None;
    }
    let mut fallback_error_resp: Option<Vec<u8>> = None;

    for &upstream_addr in upstreams {
        let bind_addr = if upstream_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(up) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if up.send_to(query, upstream_addr).await.is_err() {
            continue;
        }
        let mut resp = [0u8; 1500];
        let Ok(Ok((rlen, _))) = timeout(per_server_timeout, up.recv_from(&mut resp)).await else {
            continue;
        };
        if rlen < 12 || resp[0..2] != query[0..2] {
            continue;
        }
        let rcode = resp[3] & 0x0F;
        if rcode == 2 || rcode == 5 {
            // SERVFAIL or REFUSED: try next upstream, keep as fallback if all fail.
            if fallback_error_resp.is_none() {
                fallback_error_resp = Some(resp[..rlen].to_vec());
            }
            continue;
        }
        return Some(resp[..rlen].to_vec());
    }

    fallback_error_resp
}

/// Run the DNS forwarder on the configured listen addresses.
pub async fn run_dns_forwarder(config: &Config, leases: LeaseTable) -> Result<(), ServiceError> {
    let dns = &config.service.dns_forwarder;
    if dns.listen_address.is_empty() || dns.upstream.is_empty() {
        return Ok(());
    }

    let mut listen_ips = Vec::with_capacity(dns.listen_address.len());
    for addr in &dns.listen_address {
        let ip: IpAddr = addr
            .parse()
            .map_err(|e| ServiceError::Config(format!("invalid dns listen address `{addr}`: {e}")))?;
        listen_ips.push(ip);
    }

    let mut upstream_addrs = Vec::with_capacity(dns.upstream.len());
    for addr in &dns.upstream {
        let ip: IpAddr = addr
            .parse()
            .map_err(|e| ServiceError::Config(format!("invalid dns upstream `{addr}`: {e}")))?;
        upstream_addrs.push(SocketAddr::new(ip, 53));
    }

    let upstreams = Arc::new(upstream_addrs);
    let domain = config.system.domain_name.clone();
    let register_leases = dns.register_dhcp_leases;

    let mut sockets = Vec::with_capacity(listen_ips.len());
    for listen_ip in listen_ips {
        sockets.push(Arc::new(UdpSocket::bind(SocketAddr::new(listen_ip, 53)).await?));
    }

    let mut listeners = Vec::with_capacity(sockets.len());
    for sock in sockets {
        let upstreams = Arc::clone(&upstreams);
        let leases = leases.clone();
        let domain = domain.clone();
        listeners.push(tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((len, client)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = buf[..len].to_vec();
                if register_leases
                    && let Some(local_resp) = resolve_local(&query, domain.as_deref(), &leases)
                {
                    let _ = sock.send_to(&local_resp, client).await;
                    continue;
                }

                let sock_reply = Arc::clone(&sock);
                let upstreams_ref = Arc::clone(&upstreams);
                tokio::spawn(async move {
                    if let Some(resp) =
                        forward_query_ordered(&query, &upstreams_ref, Duration::from_secs(2)).await
                    {
                        let _ = sock_reply.send_to(&resp, client).await;
                    }
                });
            }
        }));
    }

    for handle in listeners {
        let _ = handle.await;
    }
    Ok(())
}
