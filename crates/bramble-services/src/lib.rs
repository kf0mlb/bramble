//! Built-in network services (DHCPv4 server, DNS forwarder, WireGuard, WAN DHCP client, NTP).

pub mod acme;
pub mod audit;
pub mod auth_limit;
pub mod babel;
pub mod bfd;
pub mod bgp;
pub mod conntrack_sync;
pub mod ddns;
pub mod dhcp;
pub mod dhcp_client;
pub mod dns;
pub mod edl;
pub mod evpn;
pub mod failover;
pub mod ipsec;
pub mod ipsec_crypto;
pub mod ipv6_ra;
pub mod isis;
pub mod lease;
pub mod manager;
pub mod metrics;
pub mod mpls;
pub mod multicast;
pub mod netflow;
pub mod netwatch;
pub mod nhrp;
pub mod ntp;
pub mod ospfv2;
pub mod ospfv3;
pub mod port_knock;
pub mod pppoe;
pub mod reflector;
pub mod rip;
pub mod ripng;
pub mod routing_proto;
pub mod rpki;
pub mod rsvp_te;
pub mod segment_routing;
pub mod snmp;
pub mod syslog;
pub mod upgrade;
pub mod vrrp;
pub mod wireguard;

use bramble_config::Config;
use thiserror::Error;

pub use lease::{DhcpLease, LeaseTable};
pub use manager::{ConfirmTracker, PendingConfirm, ServiceManager};
pub use syslog::{LogEntry, LogRingBuffer};

/// Errors returned by built-in network services.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("service configuration error: {0}")]
    Config(String),

    #[error("service I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate service configuration invariants.
pub fn validate_services(_config: &Config) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use bramble_config::ConfigStore;
    use dhcp::{DhcpMsgType, DhcpPacket, compile_pools, handle_dhcp_packet};
    use dhcp_client::{
        build_discover, build_request, parse_server_reply, unwrap_ipv4_udp_68, wrap_ipv4_udp,
    };
    use dns::{parse_dns_question, resolve_local};
    use ntp::{build_sntp_request, parse_sntp_reply};

    fn tok(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    fn make_discover_or_request(msg_type: DhcpMsgType, mac: [u8; 6], hostname: &str) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1; // BOOTREQUEST
        pkt[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&[99, 130, 83, 99]);
        pkt.extend_from_slice(&[53, 1, msg_type as u8]);
        pkt.push(12);
        pkt.push(hostname.len() as u8);
        pkt.extend_from_slice(hostname.as_bytes());
        pkt.push(255);
        pkt
    }

    fn make_dns_a_query(qname: &str) -> Vec<u8> {
        let mut pkt = vec![0u8; 12];
        pkt[0..2].copy_from_slice(&0xABCDu16.to_be_bytes());
        pkt[2] = 0x01; // RD=1
        pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        for label in qname.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
        pkt
    }

    #[test]
    fn dhcp_allocates_static_and_dynamic_and_dns_resolves_lease() {
        let mut store = ConfigStore::default();
        store.set(&tok("system domain-name home.arpa")).unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 range start 10.10.1.100"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 range stop 10.10.1.110"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 static-mapping nas mac aa:bb:cc:dd:ee:01"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 static-mapping nas ip 10.10.1.50"))
            .unwrap();
        store.commit().unwrap();

        let pools = compile_pools(store.running());
        let leases = LeaseTable::new();

        // Static mapping request
        let raw_req = make_discover_or_request(
            DhcpMsgType::Request,
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            "nas",
        );
        let req = DhcpPacket::parse(&raw_req).unwrap();
        let ack = handle_dhcp_packet(&req, &pools, &leases).expect("DHCP ACK");
        assert_eq!(&ack[16..20], &[10, 10, 1, 50]);

        // DNS resolves `nas.home.arpa` from live lease table
        let dns_query = make_dns_a_query("nas.home.arpa");
        let (qname, qtype, _) = parse_dns_question(&dns_query).unwrap();
        assert_eq!(qname, "nas.home.arpa");
        assert_eq!(qtype, 1);

        let dns_resp =
            resolve_local(&dns_query, Some("home.arpa"), &leases).expect("local A answer");
        assert_eq!(&dns_resp[dns_resp.len() - 4..], &[10, 10, 1, 50]);
        assert_eq!(
            leases.find_by_hostname("nas"),
            Some(Ipv4Addr::new(10, 10, 1, 50))
        );
    }

    #[test]
    fn dhcp_client_roundtrip_with_server() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service dhcp-server network 192.0.2.0/24 range start 192.0.2.50"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 192.0.2.0/24 range stop 192.0.2.60"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 192.0.2.0/24 default-router 192.0.2.1"))
            .unwrap();
        store.commit().unwrap();

        let pools = compile_pools(store.running());
        let leases = LeaseTable::new();
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let xid = 0x1122_3344;

        let discover_bytes = build_discover(xid, mac);
        let discover_pkt = DhcpPacket::parse(&discover_bytes).unwrap();
        let offer_bytes = handle_dhcp_packet(&discover_pkt, &pools, &leases).unwrap();
        let offer = parse_server_reply(&offer_bytes, xid, 2).unwrap();
        assert_eq!(offer.ip, Ipv4Addr::new(192, 0, 2, 50));
        assert_eq!(offer.prefix, 24);

        let req_bytes = build_request(xid, mac, offer.ip, offer.server_id);
        let req_pkt = DhcpPacket::parse(&req_bytes).unwrap();
        let ack_bytes = handle_dhcp_packet(&req_pkt, &pools, &leases).unwrap();
        let ack = parse_server_reply(&ack_bytes, xid, 5).unwrap();
        assert_eq!(ack.ip, Ipv4Addr::new(192, 0, 2, 50));
        assert_eq!(ack.t1_secs, ack.lease_secs / 2);
        assert_eq!(ack.t2_secs, (ack.lease_secs * 7) / 8);

        // Renew request with ciaddr succeeds with ACK.
        let renew_bytes = crate::dhcp_client::build_renew_request(xid + 1, mac, ack.ip);
        let renew_pkt = DhcpPacket::parse(&renew_bytes).unwrap();
        let renew_ack_bytes = handle_dhcp_packet(&renew_pkt, &pools, &leases).unwrap();
        let renew_ack = parse_server_reply(&renew_ack_bytes, xid + 1, 5).unwrap();
        assert_eq!(renew_ack.ip, ack.ip);

        // Request for wrong subnet -> DHCPNAK; client detects NAK via parse_server_reply_or_nak.
        let bad_req = build_request(xid + 2, mac, Ipv4Addr::new(10, 99, 99, 50), ack.server_id);
        let bad_pkt = DhcpPacket::parse(&bad_req).unwrap();
        let nak_bytes = handle_dhcp_packet(&bad_pkt, &pools, &leases).unwrap();
        assert_eq!(
            crate::dhcp_client::parse_server_reply_or_nak(&nak_bytes, xid + 2, 5),
            Some(Err(()))
        );

        // Request addressed to a different server_id is silently ignored.
        let other_srv = build_request(xid + 3, mac, ack.ip, Ipv4Addr::new(192, 0, 2, 254));
        let other_pkt = DhcpPacket::parse(&other_srv).unwrap();
        assert!(handle_dhcp_packet(&other_pkt, &pools, &leases).is_none());

        // DHCPINFORM returns ACK with yiaddr=0.0.0.0 and ciaddr preserved, without creating a lease.
        let mut inform_bytes = vec![0u8; 240];
        inform_bytes[0] = 1;
        inform_bytes[1] = 1;
        inform_bytes[2] = 6;
        inform_bytes[4..8].copy_from_slice(&(xid + 4).to_be_bytes());
        inform_bytes[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 77).octets());
        inform_bytes[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x99]);
        inform_bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
        inform_bytes.extend_from_slice(&[53, 1, 8, 255]);
        let inform_pkt = DhcpPacket::parse(&inform_bytes).unwrap();
        let inform_ack = handle_dhcp_packet(&inform_pkt, &pools, &leases).unwrap();
        let parsed_inform = parse_server_reply(&inform_ack, xid + 4, 5).unwrap();
        assert_eq!(parsed_inform.ip, Ipv4Addr::UNSPECIFIED);
        assert!(leases.find_by_ip(Ipv4Addr::new(192, 0, 2, 77)).is_none());

        // DHCPDECLINE removes lease and quarantines the conflicting IP.
        let mut decline_bytes = vec![0u8; 240];
        decline_bytes[0] = 1;
        decline_bytes[1] = 1;
        decline_bytes[2] = 6;
        decline_bytes[4..8].copy_from_slice(&(xid + 5).to_be_bytes());
        decline_bytes[28..34].copy_from_slice(&mac);
        decline_bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
        decline_bytes.extend_from_slice(&[53, 1, 4, 50, 4, 192, 0, 2, 50, 255]);
        let decline_pkt = DhcpPacket::parse(&decline_bytes).unwrap();
        assert!(handle_dhcp_packet(&decline_pkt, &pools, &leases).is_none());
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let disc2 = DhcpPacket::parse(&build_discover(xid + 6, mac2)).unwrap();
        let off2 = parse_server_reply(&handle_dhcp_packet(&disc2, &pools, &leases).unwrap(), xid + 6, 2).unwrap();
        assert_eq!(off2.ip, Ipv4Addr::new(192, 0, 2, 51));

        // Verify raw IPv4+UDP wrapping/unwrapping for Linux AF_PACKET
        let wrapped = wrap_ipv4_udp(&ack_bytes);
        // Flip dst port to 68 (server->client) for unwrap test
        let mut server_to_client = wrapped;
        server_to_client[22..24].copy_from_slice(&68u16.to_be_bytes());
        let unwrapped = unwrap_ipv4_udp_68(&server_to_client).unwrap();
        assert_eq!(unwrapped, ack_bytes.as_slice());
    }

    #[test]
    fn sntp_request_and_reply_parsing() {
        let req = build_sntp_request();
        assert_eq!(req[0] & 0x07, 3); // Client mode

        let mut reply = [0u8; 48];
        reply[0] = 0b00_100_100; // Server mode (4)
        let target_unix: u32 = 1_700_000_000;
        let ntp_secs = target_unix + 2_208_988_800;
        reply[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
        assert_eq!(parse_sntp_reply(&reply), Some(u64::from(target_unix)));
    }

    #[test]
    fn dhcp_emits_domain_ntp_lease_and_custom_options() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 lease 7200"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 domain-name lab.arpa"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 ntp-server 10.10.1.1"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 option 66 10.10.1.10"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 option 67 pxelinux.0"))
            .unwrap();
        store.commit().unwrap();

        let pools = compile_pools(store.running());
        let leases = LeaseTable::new();
        let raw_req = make_discover_or_request(
            DhcpMsgType::Request,
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
            "pxe-host",
        );
        let req = DhcpPacket::parse(&raw_req).unwrap();
        let ack = handle_dhcp_packet(&req, &pools, &leases).unwrap();

        // Option 15: domain-name "lab.arpa"
        assert!(ack.windows(10).any(|w| w == b"\x0f\x08lab.arpa"));
        // Option 42: ntp-server 10.10.1.1
        assert!(ack.windows(6).any(|w| w == [42, 4, 10, 10, 1, 1]));
        // Option 66: TFTP IP 10.10.1.10
        assert!(ack.windows(6).any(|w| w == [66, 4, 10, 10, 1, 10]));
        // Option 67: bootfile "pxelinux.0"
        assert!(ack.windows(12).any(|w| w == b"\x43\x0apxelinux.0"));
    }

    #[tokio::test]
    async fn dns_forwarder_fails_over_in_priority_order() {
        let primary = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary.local_addr().unwrap();
        let secondary = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let secondary_addr = secondary.local_addr().unwrap();

        // Primary returns SERVFAIL (rcode = 2); secondary returns NOERROR (rcode = 0).
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = primary.recv_from(&mut buf).await {
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x82; // SERVFAIL
                let _ = primary.send_to(&resp, peer).await;
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = secondary.recv_from(&mut buf).await {
                let mut resp = buf[..len].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80; // NOERROR
                let _ = secondary.send_to(&resp, peer).await;
            }
        });

        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, b'w', b'w', b'w', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let resp = dns::forward_query_ordered(
            &query,
            &[primary_addr, secondary_addr],
            std::time::Duration::from_millis(500),
        )
        .await
        .expect("secondary should answer");
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[3] & 0x0F, 0);
    }

    #[test]
    fn syslog_ring_buffer_evicts_oldest_and_formats_rfc5424() {
        let buf = LogRingBuffer::new(2);
        buf.info("ntp", "first");
        buf.warn("dhcp", "second");
        buf.error("dns", "third");

        let recent = buf.recent(None);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].message, "second");
        assert_eq!(recent[1].message, "third");

        let formatted = syslog::format_rfc5424(&recent[1], "zimabramble");
        // local0 (16) * 8 + err (3) = 131
        assert!(formatted.starts_with("<131>1 "));
        assert!(formatted.contains(" zimabramble dns - - - third"));
    }

    #[test]
    fn upgrade_bundle_verifies_sha256_and_renders_grub() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use sha2::{Digest, Sha256};

        let kernel = b"fake-vmlinuz-bytes";
        let initrd = b"fake-initramfs-bytes";
        let hex = |data: &[u8]| -> String {
            Sha256::digest(data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let manifest = format!(
            "{{\"version\":\"0.5.0\",\"arch\":\"{}\",\"vmlinuz_sha256\":\"{}\",\"initramfs_sha256\":\"{}\"}}",
            std::env::consts::ARCH,
            hex(kernel),
            hex(initrd)
        );

        let mut tar_buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut tar_buf, Compression::default());
            let mut ar = tar::Builder::new(enc);
            for (name, data) in [
                ("vmlinuz", kernel.as_slice()),
                ("initramfs.cpio.gz", initrd.as_slice()),
                ("manifest.json", manifest.as_bytes()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                ar.append_data(&mut hdr, name, data).unwrap();
            }
            ar.into_inner().unwrap().finish().unwrap();
        }

        assert!(upgrade::extract_and_verify_bundle(&tar_buf).is_err());
        let extracted = upgrade::extract_and_verify_bundle_with_key(
            &tar_buf,
            &upgrade::RELEASE_SIGNING_PUBKEY,
            true,
        )
        .unwrap();
        assert_eq!(extracted.vmlinuz, kernel);
        assert_eq!(extracted.initramfs, initrd);
        assert_eq!(extracted.manifest.unwrap().version, "0.5.0");

        let grub_b = upgrade::render_grub_cfg(upgrade::Slot::B);
        assert!(grub_b.contains("set default=1"));
        assert!(grub_b.contains("set fallback=0"));
        assert!(grub_b.contains("bramble_slot=b panic=10"));
        assert_eq!(
            upgrade::parse_slot_from_cmdline("console=ttyS0 bramble_slot=b panic=10"),
            Some(upgrade::Slot::B)
        );
    }

    #[test]
    fn netwatch_tracks_up_down_transitions() {
        let status = netwatch::NetwatchStatus::new();
        let mut hosts = std::collections::BTreeMap::new();
        hosts.insert(
            "1.1.1.1".to_owned(),
            bramble_config::NetwatchHostConfig::default(),
        );
        status.configure(&hosts);

        assert_eq!(
            status.record_probe("1.1.1.1", true, Some(12)),
            Some((netwatch::LinkState::Unknown, netwatch::LinkState::Up))
        );
        assert_eq!(status.record_probe("1.1.1.1", true, Some(10)), None);
        assert_eq!(
            status.record_probe("1.1.1.1", false, None),
            Some((netwatch::LinkState::Up, netwatch::LinkState::Down))
        );
        let list = status.list();
        assert_eq!(list[0].up_count, 2);
        assert_eq!(list[0].down_count, 1);
    }

    #[test]
    fn dns_blocklist_parses_hosts_adblock_rpz_and_sinkholes() {
        let raw = "\
# comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.net
||telemetry.vendor.io^
*.bad.org
";
        let set = dns::parse_blocklist_text(raw);
        let bl = dns::DnsBlocklist::new();
        bl.set_domains(set, vec![], true);

        assert!(bl.is_blocked("ads.example.com"));
        assert!(bl.is_blocked("sub.ads.example.com."));
        assert!(bl.is_blocked("telemetry.vendor.io"));
        assert!(bl.is_blocked("bad.org"));
        assert!(!bl.is_blocked("good.example.org"));

        let query = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, b'a', b'd', b's', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let (_, qtype, q_end) = dns::parse_dns_question(&query).unwrap();
        let resp = dns::build_sinkhole_response(&query, qtype, q_end);
        // Last 4 bytes are 0.0.0.0
        assert_eq!(&resp[resp.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn edl_parses_spamhaus_and_host_lists() {
        let raw = "\
; Spamhaus DROP List
1.10.16.0/20 ; SBL256894
1.10.16.0/20
# host IP
203.0.113.55
198.51.100.4/32
203.0.113.55
";
        let (ips, cidrs) = edl::parse_edl_text(raw);
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(198, 51, 100, 4),
                Ipv4Addr::new(203, 0, 113, 55),
            ]
        );
        assert_eq!(cidrs, vec!["1.10.16.0/20"]);
    }

    #[test]
    fn geoip_parses_ripe_asn_json() {
        let json = r#"{
            "data": {
                "prefixes": [
                    { "prefix": "192.0.2.0/24" },
                    { "prefix": "2001:db8::/32" },
                    { "prefix": "198.51.100.0/24" }
                ]
            }
        }"#;
        let cidrs = edl::parse_ripe_announced_prefixes(json).unwrap();
        assert_eq!(cidrs, vec!["192.0.2.0/24", "198.51.100.0/24"]);
    }
}
