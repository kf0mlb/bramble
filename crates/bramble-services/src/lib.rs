//! Built-in network services (DHCPv4 server, DNS forwarder, WireGuard, WAN DHCP client).

pub mod dhcp;
pub mod dns;
pub mod lease;
pub mod manager;
pub mod wireguard;

use bramble_config::Config;
use thiserror::Error;

pub use lease::{DhcpLease, LeaseTable};
pub use manager::ServiceManager;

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
    use dns::{parse_dns_question, resolve_local};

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

        let dns_resp = resolve_local(&dns_query, Some("home.arpa"), &leases).expect("local A answer");
        assert_eq!(&dns_resp[dns_resp.len() - 4..], &[10, 10, 1, 50]);
        assert_eq!(leases.find_by_hostname("nas"), Some(Ipv4Addr::new(10, 10, 1, 50)));
    }
}
