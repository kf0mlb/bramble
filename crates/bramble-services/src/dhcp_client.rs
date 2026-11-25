//! Built-in RFC 2131 DHCPv4 client for WAN interfaces configured with `address dhcp`.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

use crate::ServiceError;

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Lease parameters extracted from a DHCPv4 `OFFER` or `ACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpClientLease {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub server_id: Ipv4Addr,
    pub lease_secs: u32,
}

/// Build a DHCPv4 `DISCOVER` packet.
pub fn build_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // HLEN
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCPDISCOVER (1)
    pkt.extend_from_slice(&[53, 1, 1]);
    // Option 55: Parameter Request List (1=Mask, 3=Router, 6=DNS, 51=Lease)
    pkt.extend_from_slice(&[55, 4, 1, 3, 6, 51]);
    pkt.push(255);
    pkt
}

/// Build a DHCPv4 `REQUEST` packet for an offered lease.
pub fn build_request(xid: u32, mac: [u8; 6], offered_ip: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1;
    pkt[1] = 1;
    pkt[2] = 6;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCPREQUEST (3)
    pkt.extend_from_slice(&[53, 1, 3]);
    // Option 50: Requested IP
    pkt.extend_from_slice(&[50, 4]);
    pkt.extend_from_slice(&offered_ip.octets());
    // Option 54: Server Identifier
    pkt.extend_from_slice(&[54, 4]);
    pkt.extend_from_slice(&server_id.octets());
    pkt.push(255);
    pkt
}

/// Parse a DHCPv4 `OFFER` (2) or `ACK` (5) matching `xid` and `expected_msg_type`.
pub fn parse_server_reply(
    buf: &[u8],
    xid: u32,
    expected_msg_type: u8,
) -> Option<DhcpClientLease> {
    if buf.len() < 240 || buf[0] != 2 || buf[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    if u32::from_be_bytes(buf[4..8].try_into().ok()?) != xid {
        return None;
    }
    let ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
    let mut msg_type = None;
    let mut prefix = 24u8;
    let mut router = None;
    let mut dns_servers = Vec::new();
    let mut server_id = None;
    let mut lease_secs = 3600u32;

    let mut i = 240;
    while i < buf.len() {
        let opt = buf[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= buf.len() {
            break;
        }
        let len = buf[i + 1] as usize;
        if i + 2 + len > buf.len() {
            break;
        }
        let val = &buf[i + 2..i + 2 + len];
        match opt {
            53 if len == 1 => msg_type = Some(val[0]),
            1 if len == 4 => {
                let mask = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                prefix = mask.leading_ones() as u8;
            }
            3 if len >= 4 => {
                router = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            6 if len >= 4 && len % 4 == 0 => {
                for chunk in val.chunks_exact(4) {
                    dns_servers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            51 if len == 4 => {
                lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            54 if len == 4 => {
                server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            _ => {}
        }
        i += 2 + len;
    }

    if msg_type != Some(expected_msg_type) {
        return None;
    }

    Some(DhcpClientLease {
        ip,
        prefix,
        router,
        dns_servers,
        server_id: server_id?,
        lease_secs,
    })
}

/// Run a DHCPv4 client loop for `ifname` and apply leases via `bramble-dataplane`.
pub async fn run_dhcp_client(ifname: String, mac: [u8; 6]) -> Result<(), ServiceError> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)).await?;
    sock.set_broadcast(true)?;
    let bcast = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 67));
    let mut xid = 0x4252_4D42u32;

    loop {
        xid = xid.wrapping_add(1);
        let discover = build_discover(xid, mac);
        let _ = sock.send_to(&discover, bcast).await;

        let mut buf = [0u8; 1500];
        let offer = match timeout(Duration::from_secs(4), async {
            loop {
                let (len, _) = sock.recv_from(&mut buf).await?;
                if let Some(o) = parse_server_reply(&buf[..len], xid, 2) {
                    return Ok::<_, std::io::Error>(o);
                }
            }
        })
        .await
        {
            Ok(Ok(o)) => o,
            _ => {
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        let req = build_request(xid, mac, offer.ip, offer.server_id);
        let _ = sock.send_to(&req, bcast).await;

        let ack = match timeout(Duration::from_secs(4), async {
            loop {
                let (len, _) = sock.recv_from(&mut buf).await?;
                if let Some(a) = parse_server_reply(&buf[..len], xid, 5) {
                    return Ok::<_, std::io::Error>(a);
                }
            }
        })
        .await
        {
            Ok(Ok(a)) => a,
            _ => {
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        if let Err(err) =
            bramble_dataplane::apply_dhcp_lease(&ifname, ack.ip, ack.prefix, ack.router)
        {
            eprintln!("dhcp-client `{ifname}` failed to apply lease: {err}");
        }

        let renew_secs = (ack.lease_secs / 2).max(30);
        sleep(Duration::from_secs(u64::from(renew_secs))).await;
    }
}
