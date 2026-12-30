//! Transactional configuration store with candidate/running state and rollback history.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::path::{apply_delete, apply_set};
use crate::render::{
    render_commands, render_commands_at, render_curly, render_curly_diff_at, render_diff,
};
use crate::schema::{Config, ConfigError};

const MAX_HISTORY: usize = 50;

/// A committed configuration snapshot in the rollback log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    pub id: usize,
    pub timestamp_unix: u64,
    pub config: Config,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Manages `running` vs. `candidate` configurations and commit/rollback history.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    running: Config,
    candidate: Config,
    history: Vec<Revision>,
    next_rev: usize,
}

impl Default for ConfigStore {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl ConfigStore {
    /// Create a new store initialized with the given running configuration.
    pub fn new(initial: Config) -> Self {
        Self {
            running: initial.clone(),
            candidate: initial,
            history: Vec::new(),
            next_rev: 1,
        }
    }

    /// Load a running configuration from a JSON file on disk.
    pub fn load_json_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Config = serde_json::from_str(&raw)?;
        cfg.validate()?;
        Ok(Self::new(cfg))
    }

    /// Save the current running configuration to a JSON file, durably.
    ///
    /// Write to a temporary file, flush it to the disk, rename it over the target, then flush the
    /// containing directory. A rename alone is atomic with respect to a *reader* but says nothing
    /// about what survives power loss: without the `sync_all` calls a router that loses power
    /// seconds after `save` can come back up with the previous configuration, or with a
    /// zero-length file. On this box `save` is usually the last thing done before a reboot, so
    /// that window matters.
    pub fn save_json_file(&self, path: &Path) -> Result<(), ConfigError> {
        use std::io::Write as _;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.running)?;
        let tmp = path.with_extension("json.tmp");

        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }

        std::fs::rename(&tmp, path)?;

        // Flush the directory entry so the rename itself is on the disk, not just in the page
        // cache. Not every platform allows opening a directory; where it fails, the data write
        // above has already happened and there is nothing useful to do about it.
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Validate a JSON config string and load it into `candidate` (without committing).
    pub fn load_json_str(&mut self, raw: &str) -> Result<(), ConfigError> {
        let cfg: Config = serde_json::from_str(raw)?;
        cfg.validate()?;
        self.candidate = cfg;
        Ok(())
    }

    /// Load a JSON config or flat `set`-command script into the `candidate`
    /// configuration (without committing).
    pub fn load_file(&mut self, path: &Path) -> Result<(), ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let trimmed = raw.trim_start();
        let cfg = if trimmed.starts_with('{') || path.extension().and_then(|e| e.to_str()) == Some("json") {
            let parsed: Config = serde_json::from_str(&raw)?;
            parsed.validate()?;
            parsed
        } else {
            let mut parsed = Config::default();
            for (line_no, line) in raw.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                    continue;
                }
                let tokens = tokenize_line(line).map_err(|reason| ConfigError::InvalidValue {
                    field: format!("line {}", line_no + 1),
                    value: line.to_owned(),
                    reason,
                })?;
                if tokens.is_empty() {
                    continue;
                }
                let path_tokens = if tokens[0] == "set" {
                    &tokens[1..]
                } else {
                    &tokens[..]
                };
                apply_set(&mut parsed, path_tokens)?;
            }
            parsed.validate()?;
            parsed
        };
        self.candidate = cfg;
        Ok(())
    }

    pub fn running(&self) -> &Config {
        &self.running
    }

    pub fn candidate(&self) -> &Config {
        &self.candidate
    }

    pub fn is_dirty(&self) -> bool {
        self.running != self.candidate
    }

    pub fn history(&self) -> &[Revision] {
        &self.history
    }

    /// Apply a `set` path to the candidate configuration.
    pub fn set(&mut self, path: &[String]) -> Result<(), ConfigError> {
        apply_set(&mut self.candidate, path)
    }

    /// Apply a `delete` path to the candidate configuration.
    pub fn delete(&mut self, path: &[String]) -> Result<(), ConfigError> {
        apply_delete(&mut self.candidate, path)
    }

    /// Rename a firewall policy rule number (`rename firewall policy from <z> to <z> rule <old> to <new>`).
    pub fn rename_firewall_rule(
        &mut self,
        from_zone: &str,
        to_zone: &str,
        old_id: u32,
        new_id: u32,
    ) -> Result<(), ConfigError> {
        if old_id == new_id {
            return Ok(());
        }
        let policy = self
            .candidate
            .firewall
            .policies
            .get_mut(from_zone)
            .and_then(|t| t.get_mut(to_zone))
            .ok_or_else(|| {
                ConfigError::InvalidPath(format!(
                    "firewall policy from `{from_zone}` to `{to_zone}` does not exist"
                ))
            })?;
        if policy.rules.contains_key(&new_id) {
            return Err(ConfigError::InvalidValue {
                field: "firewall rule".into(),
                value: new_id.to_string(),
                reason: format!("rule #{new_id} already exists in `{from_zone}` -> `{to_zone}`"),
            });
        }
        let rule = policy.rules.remove(&old_id).ok_or_else(|| {
            ConfigError::InvalidPath(format!(
                "firewall rule #{old_id} does not exist in `{from_zone}` -> `{to_zone}`"
            ))
        })?;
        policy.rules.insert(new_id, rule);
        Ok(())
    }

    /// Reorder firewall policy rules within a single zone pair by assigning the existing sorted
    /// rule numbers onto the rules in `order`.
    pub fn reorder_firewall_rules(
        &mut self,
        from_zone: &str,
        to_zone: &str,
        order: &[u32],
    ) -> Result<(), ConfigError> {
        let policy = self
            .candidate
            .firewall
            .policies
            .get_mut(from_zone)
            .and_then(|t| t.get_mut(to_zone))
            .ok_or_else(|| {
                ConfigError::InvalidPath(format!(
                    "firewall policy from `{from_zone}` to `{to_zone}` does not exist"
                ))
            })?;
        let slots: Vec<u32> = policy.rules.keys().copied().collect();
        let mut sorted_req = order.to_vec();
        sorted_req.sort_unstable();
        if sorted_req != slots {
            return Err(ConfigError::InvalidValue {
                field: "order".into(),
                value: format!("{order:?}"),
                reason: "reorder list must contain each existing rule number exactly once".into(),
            });
        }
        let mut old_rules = std::mem::take(&mut policy.rules);
        for (slot, old_id) in slots.into_iter().zip(order.iter().copied()) {
            if let Some(rule) = old_rules.remove(&old_id) {
                policy.rules.insert(slot, rule);
            }
        }
        Ok(())
    }

    /// Discard all uncommitted changes in the candidate configuration.
    pub fn discard(&mut self) {
        self.candidate = self.running.clone();
    }

    /// Replace both `running` and `candidate` with a validated configuration (used for
    /// out-of-band account password rotation).
    pub fn replace_running_and_candidate(&mut self, next: Config) -> Result<(), ConfigError> {
        next.validate()?;
        self.running = next.clone();
        self.candidate = next;
        Ok(())
    }

    /// Validate and promote `candidate` to `running`, recording the previous
    /// running config in the rollback history. Returns the new revision ID if
    /// changes were committed, or `None` if there were no changes.
    pub fn commit(&mut self) -> Result<Option<usize>, ConfigError> {
        if !self.is_dirty() {
            return Ok(None);
        }
        self.candidate.validate()?;
        let rev_id = self.next_rev;
        self.next_rev += 1;
        self.history.push(Revision {
            id: rev_id,
            timestamp_unix: now_unix_secs(),
            config: self.running.clone(),
        });
        if self.history.len() > MAX_HISTORY {
            self.history.remove(0);
        }
        self.running = self.candidate.clone();
        Ok(Some(rev_id))
    }

    /// Roll back both `running` and `candidate` to a previous revision snapshot.
    pub fn rollback(&mut self, rev_id: usize) -> Result<(), ConfigError> {
        let snapshot = self
            .history
            .iter()
            .find(|r| r.id == rev_id)
            .ok_or(ConfigError::RevisionNotFound(rev_id))?
            .config
            .clone();
        self.history.push(Revision {
            id: self.next_rev,
            timestamp_unix: now_unix_secs(),
            config: self.running.clone(),
        });
        self.next_rev += 1;
        self.running = snapshot.clone();
        self.candidate = snapshot;
        Ok(())
    }

    /// Render a diff between `running` and `candidate`.
    pub fn compare(&self) -> String {
        render_diff(&self.running, &self.candidate)
    }

    pub fn show_candidate_curly(&self) -> String {
        render_curly(&self.candidate)
    }

    pub fn show_candidate_curly_at(&self, prefix: &[String]) -> String {
        render_curly_diff_at(&self.running, &self.candidate, prefix)
    }

    pub fn show_running_curly(&self) -> String {
        render_curly(&self.running)
    }

    /// `show configuration commands` for the running config, with credentials redacted.
    ///
    /// `render_commands` itself emits secrets verbatim because it is also the replay format. These
    /// `show_*` methods are the display path, so they redact: the output is for reading and for
    /// pasting into a ticket, not for restoring a box.
    pub fn show_running_commands(&self) -> String {
        render_commands(&self.running.redacted())
    }

    /// `show configuration commands` for the candidate config, with credentials redacted.
    pub fn show_candidate_commands(&self) -> String {
        render_commands(&self.candidate.redacted())
    }

    /// As [`Self::show_candidate_commands`], limited to one configuration subtree.
    pub fn show_candidate_commands_at(&self, prefix: &[String]) -> String {
        render_commands_at(&self.candidate.redacted(), prefix)
    }
}

fn tokenize_line(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if in_quotes {
        return Err("unterminated double quote".into());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}
