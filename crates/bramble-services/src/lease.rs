//! Shared live DHCPv4 lease table read by the DHCP server, DNS forwarder, and CLI.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

/// A single active or reserved DHCPv4 lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub expires_at: SystemTime,
}

/// Thread-safe live lease table.
#[derive(Debug, Clone, Default)]
pub struct LeaseTable {
    inner: Arc<RwLock<BTreeMap<String, DhcpLease>>>,
}

impl LeaseTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&self, mac: String, ip: Ipv4Addr, hostname: Option<String>, ttl: Duration) {
        let mut guard = self.inner.write().expect("lease table write lock");
        guard.insert(
            mac.clone(),
            DhcpLease {
                mac,
                ip,
                hostname,
                expires_at: SystemTime::now() + ttl,
            },
        );
    }

    pub fn remove_by_mac(&self, mac: &str) {
        let mut guard = self.inner.write().expect("lease table write lock");
        guard.remove(mac);
    }

    pub fn clear_all(&self) -> usize {
        let mut guard = self.inner.write().expect("lease table write lock");
        let n = guard.len();
        guard.clear();
        n
    }

    /// Clear a lease matching an IPv4 address or MAC address (colon/dash/unseparated).
    pub fn clear_matching(&self, target: &str) -> usize {
        let mut guard = self.inner.write().expect("lease table write lock");
        let before = guard.len();
        if let Ok(ip) = target.parse::<Ipv4Addr>() {
            guard.retain(|_, l| l.ip != ip);
        } else {
            let norm_target: String = target
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            guard.retain(|mac, _| {
                let norm_mac: String = mac
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                norm_mac != norm_target
            });
        }
        before - guard.len()
    }

    pub fn find_by_ip(&self, ip: Ipv4Addr) -> Option<DhcpLease> {
        let now = SystemTime::now();
        let guard = self.inner.read().expect("lease table read lock");
        guard
            .values()
            .find(|l| l.ip == ip && l.expires_at > now)
            .cloned()
    }

    pub fn find_by_hostname(&self, host: &str) -> Option<Ipv4Addr> {
        let now = SystemTime::now();
        let target = host.trim_end_matches('.').to_ascii_lowercase();
        let guard = self.inner.read().expect("lease table read lock");
        guard.values().find_map(|l| {
            if l.expires_at > now
                && let Some(h) = &l.hostname
                && h.to_ascii_lowercase() == target
            {
                Some(l.ip)
            } else {
                None
            }
        })
    }

    pub fn list_active(&self) -> Vec<DhcpLease> {
        let now = SystemTime::now();
        let guard = self.inner.read().expect("lease table read lock");
        guard
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_single_and_all_leases() {
        let table = LeaseTable::new();
        table.upsert(
            "10:65:30:ed:79:48".into(),
            Ipv4Addr::new(10, 10, 1, 100),
            Some("hamtop".into()),
            Duration::from_secs(3600),
        );
        table.upsert(
            "aa:bb:cc:dd:ee:ff".into(),
            Ipv4Addr::new(10, 10, 1, 101),
            None,
            Duration::from_secs(3600),
        );
        assert_eq!(table.clear_matching("10-65-30-ED-79-48"), 1);
        assert_eq!(table.list_active().len(), 1);
        assert_eq!(table.clear_all(), 1);
        assert!(table.list_active().is_empty());
    }
}
