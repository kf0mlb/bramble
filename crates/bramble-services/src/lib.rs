//! Built-in network services (DHCPv4, DNS forwarder, WireGuard).

use bramble_config::Config;

/// Placeholder for service reconciliation against a committed config.
pub fn validate_services(_config: &Config) -> bool {
    true
}
