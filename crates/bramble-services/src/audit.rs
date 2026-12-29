//! Persistent configuration audit log (`/config/audit.jsonl` + RFC 5424 syslog).
//!
//! Records who committed or rolled back a configuration change, from which channel
//! (`console`, `ssh:<ip>`, `api:<ip>`, or `commit-confirm-rollback`), when, and a
//! secret-redacted diff summary.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::syslog::LogRingBuffer;

const MAX_AUDIT_ENTRIES: usize = 500;

/// One configuration change audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub user: String,
    pub source: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<usize>,
    pub diff: String,
}

#[derive(Debug, Default)]
struct AuditInner {
    path: Option<PathBuf>,
    entries: VecDeque<AuditEntry>,
}

/// Thread-safe configuration audit log backed by an append-only rotated JSONL file.
#[derive(Debug, Clone, Default)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditInner>>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a persistent `audit.jsonl` path (e.g. `/config/audit.jsonl`) and load existing entries.
    pub fn set_path(&self, path: PathBuf) {
        let mut guard = self.inner.lock().expect("audit log lock");
        if guard.path.as_ref() == Some(&path) {
            return;
        }
        guard.entries.clear();
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content.lines() {
                if let Ok(entry) = serde_json::from_str::<AuditEntry>(line) {
                    if guard.entries.len() >= MAX_AUDIT_ENTRIES {
                        guard.entries.pop_front();
                    }
                    guard.entries.push_back(entry);
                }
            }
        }
        guard.path = Some(path);
    }

    /// Record a configuration commit, rollback, or confirmation event and emit a syslog notice.
    pub fn record(
        &self,
        logger: Option<&LogRingBuffer>,
        user: &str,
        source: &str,
        action: &str,
        revision: Option<usize>,
        diff: &str,
    ) {
        let trimmed_diff = if diff.len() > 2048 {
            let end = diff.floor_char_boundary(2048);
            format!("{}...(truncated)", &diff[..end])
        } else {
            diff.to_owned()
        };
        let entry = AuditEntry {
            timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            user: user.to_owned(),
            source: source.to_owned(),
            action: action.to_owned(),
            revision,
            diff: trimmed_diff,
        };

        if let Some(log) = logger {
            let rev_s = revision.map_or_else(|| "-".into(), |r| format!("rev {r}"));
            log.notice(
                "audit",
                format!("user `{}` via {} performed {} ({})", entry.user, entry.source, entry.action, rev_s),
            );
        }

        let mut guard = self.inner.lock().expect("audit log lock");
        let rotated = guard.entries.len() >= MAX_AUDIT_ENTRIES;
        if rotated {
            guard.entries.pop_front();
        }
        guard.entries.push_back(entry.clone());

        if let Some(path) = guard.path.clone() {
            if rotated {
                let _ = rewrite_jsonl(&path, &guard.entries);
            } else {
                let _ = append_jsonl(&path, &entry);
            }
        }
    }

    /// Return the most recent `limit` audit entries (oldest to newest).
    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let guard = self.inner.lock().expect("audit log lock");
        let len = guard.entries.len();
        let skip = len.saturating_sub(limit);
        guard.entries.iter().skip(skip).cloned().collect()
    }
}

fn append_jsonl(path: &Path, entry: &AuditEntry) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::to_string(entry).unwrap_or_default();
    writeln!(file, "{line}")
}

fn rewrite_jsonl(path: &Path, entries: &VecDeque<AuditEntry>) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("jsonl.tmp");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        for e in entries {
            let line = serde_json::to_string(e).unwrap_or_default();
            writeln!(file, "{line}")?;
        }
    }
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_records_and_reloads_jsonl() {
        let dir = std::env::temp_dir().join(format!("bramble_audit_test_{}", std::process::id()));
        let path = dir.join("audit.jsonl");
        let _ = fs::remove_dir_all(&dir);

        let log = AuditLog::new();
        log.set_path(path.clone());
        log.record(None, "admin", "ssh:10.0.0.5", "commit", Some(1), "+ host-name router");
        log.record(None, "admin", "api:10.0.0.5", "rollback", Some(0), "- host-name router");
        // Multi-byte UTF-8 diff exceeding 2048 bytes must truncate cleanly without panicking.
        let wide_diff = "€".repeat(1000);
        log.record(None, "admin", "api:10.0.0.5", "commit", Some(2), &wide_diff);
        assert_eq!(log.recent(10).len(), 3);

        let reloaded = AuditLog::new();
        reloaded.set_path(path);
        let items = reloaded.recent(10);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].user, "admin");
        assert_eq!(items[0].source, "ssh:10.0.0.5");
        assert_eq!(items[1].action, "rollback");
        assert!(items[2].diff.ends_with("...(truncated)"));

        let _ = fs::remove_dir_all(&dir);
    }
}
