//! Shared live DHCPv4 lease table read by the DHCP server, DNS forwarder, and CLI.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// Wire format for UDP DHCP lease synchronization between VRRP peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSyncRecord {
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub remaining_secs: u64,
}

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

    /// Encode all active (non-expired) leases as a JSON batch for peer sync.
    pub fn encode_sync_batch(&self) -> Vec<u8> {
        let now = SystemTime::now();
        let guard = self.inner.read().expect("lease table read lock");
        let records: Vec<LeaseSyncRecord> = guard
            .values()
            .filter_map(|l| {
                let rem = l.expires_at.duration_since(now).ok()?.as_secs();
                if rem == 0 {
                    return None;
                }
                Some(LeaseSyncRecord {
                    mac: l.mac.clone(),
                    ip: l.ip,
                    hostname: l.hostname.clone(),
                    remaining_secs: rem,
                })
            })
            .collect();
        serde_json::to_vec(&records).unwrap_or_default()
    }

    /// Merge incoming lease sync records from a peer router.
    pub fn apply_sync_batch(&self, payload: &[u8]) -> Result<usize, serde_json::Error> {
        let records: Vec<LeaseSyncRecord> = serde_json::from_slice(payload)?;
        let now = SystemTime::now();
        let mut guard = self.inner.write().expect("lease table write lock");
        let mut applied = 0usize;
        for rec in records {
            if rec.remaining_secs == 0 {
                continue;
            }
            let new_exp = now + Duration::from_secs(rec.remaining_secs);
            guard.insert(
                rec.mac.clone(),
                DhcpLease {
                    mac: rec.mac,
                    ip: rec.ip,
                    hostname: rec.hostname,
                    expires_at: new_exp,
                },
            );
            applied += 1;
        }
        Ok(applied)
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

    #[test]
    fn sync_batch_roundtrips_between_peers() {
        let primary = LeaseTable::new();
        primary.upsert(
            "aa:bb:cc:dd:ee:01".into(),
            Ipv4Addr::new(10, 10, 1, 105),
            Some("printer".into()),
            Duration::from_secs(1800),
        );
        let payload = primary.encode_sync_batch();

        let backup = LeaseTable::new();
        let applied = backup.apply_sync_batch(&payload).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(
            backup.find_by_hostname("printer"),
            Some(Ipv4Addr::new(10, 10, 1, 105))
        );
    }
}
