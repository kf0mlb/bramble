//! Authentication rate limiting & IP lockout for SSH, REST API, and console logins.
//!
//! - **SSH & REST API:** tracks failed attempts per source IP over a sliding window (default
//!   5 failures within 5 minutes) and locks out offending IPs for 5 minutes.
//! - **Physical console:** applies a short progressive delay (1s..5s) without ever permanently
//!   locking an operator out of local hardware.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

const DEFAULT_MAX_FAILURES: usize = 5;
const DEFAULT_WINDOW_SECS: u64 = 300;
const DEFAULT_LOCKOUT_SECS: u64 = 300;

#[derive(Debug, Default)]
struct IpState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
    total_failures: u64,
}

#[derive(Debug)]
struct LimiterInner {
    max_failures: usize,
    window: Duration,
    lockout: Duration,
    ips: HashMap<String, IpState>,
    console_failures: u32,
}

impl Default for LimiterInner {
    fn default() -> Self {
        Self {
            max_failures: DEFAULT_MAX_FAILURES,
            window: Duration::from_secs(DEFAULT_WINDOW_SECS),
            lockout: Duration::from_secs(DEFAULT_LOCKOUT_SECS),
            ips: HashMap::new(),
            console_failures: 0,
        }
    }
}

/// Serializable snapshot of a locked-out or tracked source IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthLockoutSnapshot {
    pub source_ip: String,
    pub locked: bool,
    pub remaining_secs: u64,
    pub recent_failures: usize,
    pub total_failures: u64,
}

/// Thread-safe authentication rate limiter shared across console, SSH, and REST API.
#[derive(Debug, Clone, Default)]
pub struct AuthLimiter {
    inner: Arc<Mutex<LimiterInner>>,
}

impl AuthLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if `source_ip` is currently locked out; returns remaining lockout seconds if so.
    pub fn check_locked(&self, source_ip: &str) -> Option<u64> {
        self.check_locked_at(source_ip, Instant::now())
    }

    pub fn check_locked_at(&self, source_ip: &str, now: Instant) -> Option<u64> {
        let mut guard = self.inner.lock().expect("auth limiter lock");
        let entry = guard.ips.get_mut(source_ip)?;
        if let Some(until) = entry.locked_until {
            if now < until {
                return Some(until.saturating_duration_since(now).as_secs().max(1));
            }
            entry.locked_until = None;
        }
        None
    }

    /// Record a failed SSH/API login from `source_ip`. Returns `Some(lockout_secs)` if this
    /// failure triggered a lockout.
    pub fn record_failure(&self, source_ip: &str) -> Option<u64> {
        self.record_failure_at(source_ip, Instant::now())
    }

    pub fn record_failure_at(&self, source_ip: &str, now: Instant) -> Option<u64> {
        let mut guard = self.inner.lock().expect("auth limiter lock");
        let max_failures = guard.max_failures;
        let window = guard.window;
        let lockout = guard.lockout;
        let entry = guard.ips.entry(source_ip.to_owned()).or_default();
        while let Some(&front) = entry.failures.front() {
            if now.saturating_duration_since(front) > window {
                entry.failures.pop_front();
            } else {
                break;
            }
        }
        entry.failures.push_back(now);
        entry.total_failures += 1;
        if entry.failures.len() >= max_failures {
            entry.locked_until = Some(now + lockout);
            entry.failures.clear();
            Some(lockout.as_secs())
        } else {
            None
        }
    }

    /// Clear recent failures for `source_ip` after a successful login.
    pub fn record_success(&self, source_ip: &str) {
        let mut guard = self.inner.lock().expect("auth limiter lock");
        if let Some(entry) = guard.ips.get_mut(source_ip) {
            entry.failures.clear();
            entry.locked_until = None;
        }
    }

    /// Record a failed physical console login and return a short progressive delay (1s..5s)
    /// without ever imposing a hard lockout on local hardware.
    pub fn record_console_failure(&self) -> Duration {
        let mut guard = self.inner.lock().expect("auth limiter lock");
        guard.console_failures = guard.console_failures.saturating_add(1);
        let secs = u64::from(guard.console_failures).min(5);
        Duration::from_secs(secs)
    }

    /// Reset progressive console delay after a successful console login.
    pub fn record_console_success(&self) {
        self.inner.lock().expect("auth limiter lock").console_failures = 0;
    }

    /// List all currently locked or tracked source IPs.
    pub fn list(&self) -> Vec<AuthLockoutSnapshot> {
        self.list_at(Instant::now())
    }

    pub fn list_at(&self, now: Instant) -> Vec<AuthLockoutSnapshot> {
        let guard = self.inner.lock().expect("auth limiter lock");
        let window = guard.window;
        let mut out: Vec<AuthLockoutSnapshot> = guard
            .ips
            .iter()
            .filter_map(|(ip, st)| {
                let remaining_secs = st
                    .locked_until
                    .filter(|&u| now < u)
                    .map(|u| u.saturating_duration_since(now).as_secs().max(1))
                    .unwrap_or(0);
                let recent_failures = st
                    .failures
                    .iter()
                    .filter(|&&t| now.saturating_duration_since(t) <= window)
                    .count();
                if remaining_secs == 0 && recent_failures == 0 {
                    return None;
                }
                Some(AuthLockoutSnapshot {
                    source_ip: ip.clone(),
                    locked: remaining_secs > 0,
                    remaining_secs,
                    recent_failures,
                    total_failures: st.total_failures,
                })
            })
            .collect();
        out.sort_by(|a, b| a.source_ip.cmp(&b.source_ip));
        out
    }

    /// Clear lockouts for a specific IP, or all IPs if `target` is `None`.
    pub fn clear(&self, target: Option<&str>) -> usize {
        let mut guard = self.inner.lock().expect("auth limiter lock");
        match target {
            Some(ip) => usize::from(guard.ips.remove(ip).is_some()),
            None => {
                let n = guard.ips.len();
                guard.ips.clear();
                n
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_locks_out_after_five_failures_and_clears_on_expiry() {
        let lim = AuthLimiter::new();
        let t0 = Instant::now();
        for i in 0..4 {
            assert_eq!(lim.record_failure_at("198.51.100.9", t0 + Duration::from_secs(i)), None);
            assert_eq!(lim.check_locked_at("198.51.100.9", t0 + Duration::from_secs(i)), None);
        }
        assert_eq!(
            lim.record_failure_at("198.51.100.9", t0 + Duration::from_secs(4)),
            Some(300)
        );
        assert!(lim.check_locked_at("198.51.100.9", t0 + Duration::from_secs(10)).is_some());
        assert_eq!(
            lim.check_locked_at("198.51.100.9", t0 + Duration::from_secs(305)),
            None
        );
    }

    #[test]
    fn console_delay_caps_at_five_seconds_and_resets() {
        let lim = AuthLimiter::new();
        assert_eq!(lim.record_console_failure(), Duration::from_secs(1));
        assert_eq!(lim.record_console_failure(), Duration::from_secs(2));
        for _ in 0..10 {
            assert!(lim.record_console_failure() <= Duration::from_secs(5));
        }
        lim.record_console_success();
        assert_eq!(lim.record_console_failure(), Duration::from_secs(1));
    }
}
