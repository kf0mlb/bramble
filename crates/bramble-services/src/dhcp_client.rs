//! Built-in RFC 2131 DHCPv4 client for WAN interfaces configured with `address dhcp`.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::sleep;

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
    /// RFC 2132 §9.11 Renewal (T1) timer in seconds.
    pub t1_secs: u32,
    /// RFC 2132 §9.12 Rebinding (T2) timer in seconds.
    pub t2_secs: u32,
}

/// Build a DHCPv4 `DISCOVER` packet (RFC 2131 §4.3.1).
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
    // Option 61: Client Identifier (hwtype=1 Ethernet + MAC)
    pkt.extend_from_slice(&[61, 7, 1]);
    pkt.extend_from_slice(&mac);
    // Option 55: Parameter Request List (1=Mask, 3=Router, 6=DNS, 51=Lease, 58=T1, 59=T2)
    pkt.extend_from_slice(&[55, 6, 1, 3, 6, 51, 58, 59]);
    pkt.push(255);
    pkt
}

/// Build a DHCPv4 `REQUEST` packet for an offered lease (SELECTING state, RFC 2131 §4.3.2).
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
    // Option 61: Client Identifier
    pkt.extend_from_slice(&[61, 7, 1]);
    pkt.extend_from_slice(&mac);
    // Option 50: Requested IP
    pkt.extend_from_slice(&[50, 4]);
    pkt.extend_from_slice(&offered_ip.octets());
    // Option 54: Server Identifier
    pkt.extend_from_slice(&[54, 4]);
    pkt.extend_from_slice(&server_id.octets());
    // Option 55: Parameter Request List
    pkt.extend_from_slice(&[55, 6, 1, 3, 6, 51, 58, 59]);
    pkt.push(255);
    pkt
}

/// Build a DHCPv4 `REQUEST` packet for RENEWING / REBINDING states (RFC 2131 §4.3.2).
/// Sets `ciaddr` to the leased IP and omits Options 50 and 54.
pub fn build_renew_request(xid: u32, mac: [u8; 6], ciaddr: Ipv4Addr) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1;
    pkt[1] = 1;
    pkt[2] = 6;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[12..16].copy_from_slice(&ciaddr.octets());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    pkt.extend_from_slice(&[53, 1, 3]); // DHCPREQUEST
    pkt.extend_from_slice(&[61, 7, 1]);
    pkt.extend_from_slice(&mac);
    pkt.extend_from_slice(&[55, 6, 1, 3, 6, 51, 58, 59]);
    pkt.push(255);
    pkt
}

/// Parse a DHCPv4 `OFFER` (2) or `ACK` (5) matching `xid` and `expected_msg_type`.
pub fn parse_server_reply(
    buf: &[u8],
    xid: u32,
    expected_msg_type: u8,
) -> Option<DhcpClientLease> {
    match parse_server_reply_or_nak(buf, xid, expected_msg_type)? {
        Ok(lease) => Some(lease),
        Err(()) => None,
    }
}

/// Parse a DHCPv4 `OFFER` (2), `ACK` (5), or `NAK` (6).
/// Returns `Some(Err(()))` if a `DHCPNAK` matching `xid` is received.
pub fn parse_server_reply_or_nak(
    buf: &[u8],
    xid: u32,
    expected_msg_type: u8,
) -> Option<Result<DhcpClientLease, ()>> {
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
    let mut t1_opt = None;
    let mut t2_opt = None;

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
            58 if len == 4 => {
                t1_opt = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            59 if len == 4 => {
                t2_opt = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
        i += 2 + len;
    }

    if msg_type == Some(6) {
        return Some(Err(()));
    }
    if msg_type != Some(expected_msg_type) {
        return None;
    }

    let t1_secs = t1_opt.unwrap_or(lease_secs / 2);
    let t2_secs = t2_opt.unwrap_or((lease_secs * 7) / 8);

    Some(Ok(DhcpClientLease {
        ip,
        prefix,
        router,
        dns_servers,
        server_id: server_id?,
        lease_secs,
        t1_secs,
        t2_secs,
    }))
}

/// Wrap a DHCPv4 payload in an IPv4 (0.0.0.0 -> 255.255.255.255) + UDP (68 -> 67) packet.
pub fn wrap_ipv4_udp(payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);

    // IPv4 header (20 bytes)
    pkt.push(0x45); // Version 4, IHL 5
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Identification
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Flags/Fragment
    pkt.push(64); // TTL
    pkt.push(17); // Protocol: UDP
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Header checksum placeholder
    pkt.extend_from_slice(&[0, 0, 0, 0]); // Src IP: 0.0.0.0
    pkt.extend_from_slice(&[255, 255, 255, 255]); // Dst IP: 255.255.255.255

    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    // UDP header (8 bytes): src port 68, dst port 67, len, checksum=0
    pkt.extend_from_slice(&68u16.to_be_bytes());
    pkt.extend_from_slice(&67u16.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    pkt.extend_from_slice(payload);
    pkt
}

/// Extract the UDP payload if `pkt` is an IPv4 UDP packet destined to port 68.
pub fn unwrap_ipv4_udp_68(pkt: &[u8]) -> Option<&[u8]> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
        return None;
    }
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if dst_port != 68 {
        return None;
    }
    Some(&pkt[ihl + 8..])
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Run a DHCPv4 client loop for `ifname` and apply leases via `bramble-dataplane`.
pub async fn run_dhcp_client(ifname: String, mac: [u8; 6]) -> Result<(), ServiceError> {
    #[cfg(target_os = "linux")]
    {
        run_dhcp_client_linux(ifname, mac).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, mac);
        loop {
            sleep(Duration::from_secs(3600)).await;
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_dhcp_client_linux(ifname: String, mac: [u8; 6]) -> Result<(), ServiceError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let c_ifname = CString::new(ifname.as_str())
        .map_err(|_| ServiceError::Config(format!("invalid ifname `{ifname}`")))?;

    let mut xid = 0x4252_4D42u32;

    loop {
        let ifindex = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) };
        if ifindex == 0 {
            sleep(Duration::from_secs(2)).await;
            continue;
        }

        let fd = unsafe {
            let raw = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM,
                (libc::ETH_P_IP as u16).to_be() as i32,
            );
            if raw < 0 {
                return Err(ServiceError::Io(std::io::Error::last_os_error()));
            }
            OwnedFd::from_raw_fd(raw)
        };

        // Set 4s receive timeout so we don't block forever waiting on OFFER/ACK.
        let tv = libc::timeval {
            tv_sec: 4,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_IP as u16).to_be();
        sll.sll_ifindex = ifindex as i32;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);

        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if bind_rc < 0 {
            sleep(Duration::from_secs(2)).await;
            continue;
        }

        xid = xid.wrapping_add(1);
        let discover = wrap_ipv4_udp(&build_discover(xid, mac));
        let send_rc = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                discover.as_ptr() as *const libc::c_void,
                discover.len(),
                0,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if send_rc < 0 {
            sleep(Duration::from_secs(3)).await;
            continue;
        }

        // Wait for OFFER
        let mut buf = [0u8; 1600];
        let mut offer = None;
        for _ in 0..8 {
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            if let Some(udp_payload) = unwrap_ipv4_udp_68(&buf[..n as usize])
                && let Some(o) = parse_server_reply(udp_payload, xid, 2)
            {
                offer = Some(o);
                break;
            }
        }
        let Some(offer) = offer else {
            sleep(Duration::from_secs(3)).await;
            continue;
        };

        // Send REQUEST
        let req = wrap_ipv4_udp(&build_request(xid, mac, offer.ip, offer.server_id));
        let _ = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                req.as_ptr() as *const libc::c_void,
                req.len(),
                0,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };

        // Wait for ACK
        let mut ack = None;
        for _ in 0..8 {
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            if let Some(udp_payload) = unwrap_ipv4_udp_68(&buf[..n as usize])
                && let Some(a) = parse_server_reply(udp_payload, xid, 5)
            {
                ack = Some(a);
                break;
            }
        }

        if let Some(mut bound) = ack {
            if let Err(err) = bramble_dataplane::apply_dhcp_lease_async(
                &ifname,
                bound.ip,
                bound.prefix,
                bound.router,
            )
            .await
            {
                eprintln!("dhcp-client `{ifname}` failed to apply lease: {err}");
            }
            if !bound.dns_servers.is_empty() {
                write_resolv_conf(&bound.dns_servers);
            }

            // RFC 2131 §4.4.5 BOUND -> RENEWING (T1) -> REBINDING (T2) loop.
            loop {
                let t1 = Duration::from_secs(u64::from(bound.t1_secs.max(15)));
                sleep(t1).await;

                xid = xid.wrapping_add(1);
                let renew_pkt = build_renew_request(xid, mac, bound.ip);
                let mut renewed = None;
                let mut got_nak = false;

                // Try unicast RENEWING via UDP/68 -> server_id:67 first.
                if let Ok(usock) = tokio::net::UdpSocket::bind((bound.ip, 68)).await {
                    let _ = usock.send_to(&renew_pkt, (bound.server_id, 67)).await;
                    let mut ubuf = [0u8; 1600];
                    if let Ok(Ok((un, _))) =
                        tokio::time::timeout(Duration::from_secs(4), usock.recv_from(&mut ubuf))
                            .await
                        && let Some(res) = parse_server_reply_or_nak(&ubuf[..un], xid, 5)
                    {
                        match res {
                            Ok(new_lease) => renewed = Some(new_lease),
                            Err(()) => got_nak = true,
                        }
                    }
                }

                // If RENEWING failed without NAK, wait until T2 and try broadcast REBINDING.
                if renewed.is_none() && !got_nak {
                    let t2_rem = bound.t2_secs.saturating_sub(bound.t1_secs).max(5);
                    sleep(Duration::from_secs(u64::from(t2_rem))).await;
                    xid = xid.wrapping_add(1);
                    let rebind_pkt = wrap_ipv4_udp(&build_renew_request(xid, mac, bound.ip));
                    let _ = unsafe {
                        libc::sendto(
                            fd.as_raw_fd(),
                            rebind_pkt.as_ptr() as *const libc::c_void,
                            rebind_pkt.len(),
                            0,
                            &sll as *const _ as *const libc::sockaddr,
                            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                        )
                    };
                    for _ in 0..4 {
                        let n = unsafe {
                            libc::recv(
                                fd.as_raw_fd(),
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                                0,
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                        if let Some(udp_payload) = unwrap_ipv4_udp_68(&buf[..n as usize])
                            && let Some(res) = parse_server_reply_or_nak(udp_payload, xid, 5)
                        {
                            match res {
                                Ok(new_lease) => {
                                    renewed = Some(new_lease);
                                    break;
                                }
                                Err(()) => {
                                    // DHCPNAK during REBINDING leaves `renewed` as None -> return to INIT below.
                                    break;
                                }
                            }
                        }
                    }
                }

                if let Some(new_lease) = renewed {
                    if new_lease.ip != bound.ip
                        || new_lease.prefix != bound.prefix
                        || new_lease.router != bound.router
                    {
                        let _ = bramble_dataplane::apply_dhcp_lease_async(
                            &ifname,
                            new_lease.ip,
                            new_lease.prefix,
                            new_lease.router,
                        )
                        .await;
                    }
                    if !new_lease.dns_servers.is_empty() {
                        write_resolv_conf(&new_lease.dns_servers);
                    }
                    bound = new_lease;
                } else {
                    // Either DHCPNAK received or lease expired without renewal -> return to INIT.
                    break;
                }
            }
        } else {
            sleep(Duration::from_secs(3)).await;
        }
    }
}

/// Write `/etc/resolv.conf` on Linux when DNS servers are provided.
pub fn write_resolv_conf(servers: &[Ipv4Addr]) {
    #[cfg(target_os = "linux")]
    {
        let mut content = String::from("# Generated by Bramble\n");
        for ip in servers {
            content.push_str(&format!("nameserver {ip}\n"));
        }
        let _ = std::fs::write("/etc/resolv.conf", content);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = servers;
}
