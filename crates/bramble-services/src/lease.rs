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
