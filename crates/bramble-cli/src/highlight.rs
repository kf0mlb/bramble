//! RouterOS-inspired CLI syntax highlighting for both console (`rustyline`) and SSH.
//!
//! Color semantics:
//! - **Magenta / Purple** (`\x1b[35m`): executable action verbs (`set`, `delete`, `show`,
//!   `commit`, `configure`, `ping`, `clear`, `do`, `help`, `?`, etc.).
//! - **Cyan** (`\x1b[36m`): hierarchy nodes and submenus that lead deeper into the tree
//!   (`interfaces`, `ethernet`, `routing`, `bgp`, `firewall`, `vpn`, `ipsec`, etc.) and `|`.
//! - **Green** (`\x1b[32m`): leaf parameter names, flags, and pipe modifiers (`address`,
//!   `description`, `mtu`, `action`, `remote-as`, `sha256`, `-c`, `match`, `count`, etc.).
//! - **Default terminal text**: user-defined values, identifiers, IPs, numbers, quoted
//!   strings, enum values, and `<placeholders>`.
//! - **Red** (`\x1b[31m`): unrecognized commands or invalid keywords highlighted as you type.

use bramble_config::{Config, PathOption, complete_path_options};

use crate::{Mode, ShellState, color_enabled, static_completions};

const RESET: &str = "\x1b[0m";
const MAGENTA: &str = "\x1b[35m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";

const OP_ACTIONS: &[&str] = &[
    "configure",
    "confirm",
    "show",
    "sh",
    "clear",
    "monitor",
    "update",
    "backup",
    "restore",
    "generate",
    "speedtest",
    "ping",
    "traceroute",
    "reboot",
    "poweroff",
    "help",
    "exit",
    "quit",
    "?",
];

const CFG_ACTIONS: &[&str] = &[
    "set",
    "delete",
    "del",
    "edit",
    "up",
    "top",
    "show",
    "sh",
    "compare",
    "commit",
    "commit-confirm",
    "confirm",
    "discard",
    "rollback",
    "save",
    "load",
    "do",
    "help",
    "exit",
    "quit",
    "?",
];

const PIPE_FILTERS: &[&str] = &["match", "except", "count", "head", "tail"];

/// Semantic category of a CLI token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    /// Executable command verb (Magenta / Purple).
    Action,
    /// Configuration hierarchy node or operational submenu (Cyan).
    Submenu,
    /// Leaf parameter name, modifier, or pipe filter (Green).
    Parameter,
    /// User-supplied value, identifier, or enum literal (Default terminal color).
    Value,
    /// Pipe operator `|` (Cyan).
    Pipe,
    /// Syntax error / unrecognized command or keyword (Red).
    Error,
}

impl TokenKind {
    pub(crate) fn ansi_prefix(self) -> Option<&'static str> {
        match self {
            TokenKind::Action => Some(MAGENTA),
            TokenKind::Submenu | TokenKind::Pipe => Some(CYAN),
            TokenKind::Parameter => Some(GREEN),
            TokenKind::Value => None,
            TokenKind::Error => Some(RED),
        }
    }

    pub(crate) fn paint(self, text: &str) -> String {
        if !color_enabled() {
            return text.to_owned();
        }
        match self.ansi_prefix() {
            Some(code) => format!("{code}{text}{RESET}"),
            None => text.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct Span<'a> {
    start: usize,
    end: usize,
    raw: &'a str,
    unquoted: String,
    is_pipe: bool,
}

/// Split `line` into byte-accurate token spans, preserving quotes and isolating `|`.
fn tokenize_spans(line: &str) -> Vec<Span<'_>> {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip whitespace.
        while i < len && (bytes[i] as char).is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'|' {
            spans.push(Span {
                start: i,
                end: i + 1,
                raw: &line[i..i + 1],
                unquoted: "|".to_owned(),
                is_pipe: true,
            });
            i += 1;
            continue;
        }

        let start = i;
        let mut unquoted = String::new();
        let mut quote: Option<u8> = None;

        while i < len {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                    i += 1;
                } else {
                    let ch = line[i..].chars().next().unwrap();
                    unquoted.push(ch);
                    i += ch.len_utf8();
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
                i += 1;
            } else if (b as char).is_ascii_whitespace() || b == b'|' {
                break;
            } else {
                let ch = line[i..].chars().next().unwrap();
                unquoted.push(ch);
                i += ch.len_utf8();
            }
        }

        spans.push(Span {
            start,
            end: i,
            raw: &line[start..i],
            unquoted,
            is_pipe: false,
        });
    }

    spans
}

fn is_placeholder(name: &str) -> bool {
    name.starts_with('<') && name.ends_with('>')
}

const PROBE_KEY: &str = "__bramble_probe__";

fn accepts_dynamic_key(candidate: &Config, path: &[String]) -> bool {
    let mut probe = path.to_vec();
    probe.push(PROBE_KEY.to_owned());
    !complete_path_options(candidate, &probe).is_empty()
}

/// True if `path` (after pushing a keyword) leads deeper into the config hierarchy
/// (either via child keywords that themselves have children, or via a dynamic map key
/// whose children are non-empty).
fn keyword_has_subtree(candidate: &Config, path_with_kw: &[String]) -> bool {
    if accepts_dynamic_key(candidate, path_with_kw) {
        return true;
    }
    let child_opts = complete_path_options(candidate, path_with_kw);
    let fixed_children: Vec<&PathOption> = child_opts
        .iter()
        .filter(|o| !is_placeholder(&o.name))
        .collect();
    if fixed_children.is_empty() {
        return false;
    }
    fixed_children.iter().any(|c| {
        let mut p = path_with_kw.to_vec();
        p.push(c.name.clone());
        !complete_path_options(candidate, &p).is_empty() || accepts_dynamic_key(candidate, &p)
    })
}

/// Classify a valid config-path keyword at `path` (before pushing `keyword`) as Submenu,
/// Parameter, or Value (for leaf enum choices such as `accept` or `true`).
fn classify_config_keyword(candidate: &Config, path: &[String], keyword: &str) -> TokenKind {
    let mut next_path = path.to_vec();
    next_path.push(keyword.to_owned());

    if keyword_has_subtree(candidate, &next_path) {
        return TokenKind::Submenu;
    }

    let child_opts = complete_path_options(candidate, &next_path);
    if child_opts.is_empty() {
        // Terminal keyword with no children and no dynamic subtree. Distinguish an enum
        // value (e.g. `accept` / `drop` / `reject` or `true` / `false`) from a valueless
        // flag (e.g. `disable`) by checking whether every sibling at `path` is also
        // terminal.
        let siblings = complete_path_options(candidate, path);
        let fixed_siblings: Vec<&PathOption> = siblings
            .iter()
            .filter(|o| !is_placeholder(&o.name))
            .collect();
        if fixed_siblings.len() >= 2
            && fixed_siblings.iter().all(|s| {
                let mut p = path.to_vec();
                p.push(s.name.clone());
                complete_path_options(candidate, &p).is_empty()
                    && !accepts_dynamic_key(candidate, &p)
            })
        {
            return TokenKind::Value;
        }
        return TokenKind::Parameter;
    }

    // Has children (either `<placeholder>` or terminal enum literals), but no deeper
    // subtree -> leaf Parameter (e.g. `address`, `mtu`, `action`, `protocol`, `level`).
    TokenKind::Parameter
}

/// Classify a valid operational sub-keyword at `eff_parts` (before pushing `keyword`).
fn classify_operational_keyword(eff_parts: &[String], keyword: &str) -> TokenKind {
    let mut next = eff_parts.to_vec();
    next.push(keyword.to_owned());
    let next_opts = static_completions(Mode::Operational, &next);

    match eff_parts.first().map(String::as_str) {
        Some("show" | "sh") => {
            if eff_parts.len() == 1 {
                TokenKind::Submenu
            } else if !next_opts.is_empty() {
                TokenKind::Submenu
            } else {
                TokenKind::Parameter
            }
        }
        Some("clear" | "monitor" | "update" | "backup" | "restore" | "generate" | "speedtest") => {
            if eff_parts.len() == 1
                || (eff_parts[0] == "update" && eff_parts.len() == 2)
                || (eff_parts[0] == "clear" && eff_parts.len() == 2)
                || (eff_parts[0] == "generate" && eff_parts.len() == 2)
            {
                TokenKind::Submenu
            } else {
                TokenKind::Parameter
            }
        }
        Some("ping") => TokenKind::Parameter,
        _ => {
            if !next_opts.is_empty() {
                TokenKind::Submenu
            } else {
                TokenKind::Parameter
            }
        }
    }
}

/// Classify all tokens in `spans` for the given shell mode, edit path, and candidate config.
fn classify_spans(
    mode: Mode,
    edit_path: &[String],
    candidate: &Config,
    spans: &[Span<'_>],
    ends_with_space: bool,
) -> Vec<TokenKind> {
    let mut kinds = vec![TokenKind::Value; spans.len()];
    if spans.is_empty() {
        return kinds;
    }

    // Split off optional trailing pipe filter (`| match ...`).
    let pipe_idx = spans.iter().position(|s| s.is_pipe);
    let cmd_len = pipe_idx.unwrap_or(spans.len());

    if let Some(p_idx) = pipe_idx {
        kinds[p_idx] = TokenKind::Pipe;
        if let Some(filter_span) = spans.get(p_idx + 1) {
            let is_active = (p_idx + 1 == spans.len() - 1) && !ends_with_space;
            let tok = filter_span.unquoted.as_str();
            let exact = PIPE_FILTERS.contains(&tok);
            let prefix = is_active && PIPE_FILTERS.iter().any(|f| f.starts_with(tok));
            kinds[p_idx + 1] = if exact || prefix {
                TokenKind::Parameter
            } else {
                TokenKind::Error
            };
        }
        // Remaining tokens after the pipe filter are free-form pattern/count values.
        for k in kinds.iter_mut().skip(p_idx + 2) {
            *k = TokenKind::Value;
        }
    }

    let cmd_spans = &spans[..cmd_len];
    if cmd_spans.is_empty() {
        return kinds;
    }

    // Determine effective mode and slice (handling `do <operational-cmd>` in config mode).
    let mut eff_mode = mode;
    let mut offset = 0usize;

    let first_tok = cmd_spans[0].unquoted.as_str();
    let first_active = cmd_len == 1 && pipe_idx.is_none() && !ends_with_space;
    let valid_roots = match mode {
        Mode::Operational => OP_ACTIONS,
        Mode::Configuration => CFG_ACTIONS,
    };

    if valid_roots.contains(&first_tok)
        || (first_active && valid_roots.iter().any(|r| r.starts_with(first_tok)))
    {
        kinds[0] = TokenKind::Action;
    } else {
        kinds[0] = TokenKind::Error;
        // Mark subsequent tokens as Value so we don't paint the entire line red unnecessarily.
        return kinds;
    }

    if mode == Mode::Configuration && first_tok == "do" {
        eff_mode = Mode::Operational;
        offset = 1;
        if cmd_spans.len() <= 1 {
            return kinds;
        }
        let op_tok = cmd_spans[1].unquoted.as_str();
        let op_active = cmd_len == 2 && pipe_idx.is_none() && !ends_with_space;
        if OP_ACTIONS.contains(&op_tok)
            || (op_active && OP_ACTIONS.iter().any(|r| r.starts_with(op_tok)))
        {
            kinds[1] = TokenKind::Action;
        } else {
            kinds[1] = TokenKind::Error;
            return kinds;
        }
    }

    let eff_spans = &cmd_spans[offset..];
    if eff_spans.len() <= 1 {
        return kinds;
    }

    let root = eff_spans[0].unquoted.as_str();

    // `help <...>` highlights the rest as if typing the command itself.
    if root == "help" {
        let sub_kinds = classify_spans(
            eff_mode,
            edit_path,
            candidate,
            &eff_spans[1..],
            ends_with_space || pipe_idx.is_some(),
        );
        for (i, k) in sub_kinds.into_iter().enumerate() {
            kinds[offset + 1 + i] = k;
        }
        return kinds;
    }

    // Configuration path commands: `set`, `delete`, `del`, `edit`, `show`, `sh`.
    if eff_mode == Mode::Configuration
        && matches!(root, "set" | "delete" | "del" | "edit" | "show" | "sh")
    {
        let mut path = edit_path.to_vec();
        let mut had_error = false;

        for idx in 1..eff_spans.len() {
            let global_idx = offset + idx;
            let tok = eff_spans[idx].unquoted.as_str();
            let is_active =
                (global_idx == cmd_len - 1) && pipe_idx.is_none() && !ends_with_space;

            if tok == "?" && idx == eff_spans.len() - 1 {
                kinds[global_idx] = TokenKind::Action;
                continue;
            }
            if had_error {
                kinds[global_idx] = TokenKind::Error;
                continue;
            }

            let opts = complete_path_options(candidate, &path);
            let has_placeholder = opts.iter().any(|o| is_placeholder(&o.name));
            let is_dynamic_slot = has_placeholder || accepts_dynamic_key(candidate, &path);
            let fixed: Vec<&PathOption> = opts
                .iter()
                .filter(|o| !is_placeholder(&o.name))
                .collect();

            if is_dynamic_slot {
                // Free-form value or dynamic map key slot (e.g., `<ifname>`, `<cidr>`,
                // `<zone>`, `<rule-id>`).
                kinds[global_idx] = TokenKind::Value;
                path.push(tok.to_owned());
            } else if !fixed.is_empty() {
                if fixed.iter().any(|o| o.name == tok) {
                    kinds[global_idx] = classify_config_keyword(candidate, &path, tok);
                    path.push(tok.to_owned());
                } else if is_active
                    && let Some(matched) = fixed.iter().find(|o| o.name.starts_with(tok))
                {
                    kinds[global_idx] = classify_config_keyword(candidate, &path, &matched.name);
                } else {
                    kinds[global_idx] = TokenKind::Error;
                    had_error = true;
                }
            } else {
                // Past a leaf value (no further schema options); leave as Value.
                kinds[global_idx] = TokenKind::Value;
                path.push(tok.to_owned());
            }
        }
        return kinds;
    }

    // Special config-mode commands (`exit discard`, `rollback <n>`, `commit-confirm <n>`, etc.).
    if eff_mode == Mode::Configuration {
        for idx in 1..eff_spans.len() {
            let global_idx = offset + idx;
            let tok = eff_spans[idx].unquoted.as_str();
            let is_active =
                (global_idx == cmd_len - 1) && pipe_idx.is_none() && !ends_with_space;
            if tok == "?" && idx == eff_spans.len() - 1 {
                kinds[global_idx] = TokenKind::Action;
            } else if root == "exit" && idx == 1 {
                if tok == "discard" || (is_active && "discard".starts_with(tok)) {
                    kinds[global_idx] = TokenKind::Parameter;
                } else {
                    kinds[global_idx] = TokenKind::Error;
                }
            } else {
                kinds[global_idx] = TokenKind::Value;
            }
        }
        return kinds;
    }

    // Operational commands driven by `static_completions`.
    let mut eff_parts = vec![root.to_owned()];
    let mut had_error = false;
    for idx in 1..eff_spans.len() {
        let global_idx = offset + idx;
        let tok = eff_spans[idx].unquoted.as_str();
        let is_active = (global_idx == cmd_len - 1) && pipe_idx.is_none() && !ends_with_space;

        if tok == "?" && idx == eff_spans.len() - 1 {
            kinds[global_idx] = TokenKind::Action;
            continue;
        }
        if had_error {
            kinds[global_idx] = TokenKind::Error;
            continue;
        }

        let opts = static_completions(Mode::Operational, &eff_parts);
        let allows_freeform = eff_parts.len() == 3
            && eff_parts[0] == "clear"
            && eff_parts[1] == "dhcp"
            && eff_parts[2] == "leases";

        if opts.is_empty() {
            kinds[global_idx] = TokenKind::Value;
            eff_parts.push(tok.to_owned());
        } else if opts.iter().any(|o| o == tok) {
            kinds[global_idx] = classify_operational_keyword(&eff_parts, tok);
            eff_parts.push(tok.to_owned());
        } else if is_active
            && let Some(matched) = opts.iter().find(|o| o.starts_with(tok))
        {
            kinds[global_idx] = classify_operational_keyword(&eff_parts, matched);
        } else if allows_freeform {
            kinds[global_idx] = TokenKind::Value;
            eff_parts.push(tok.to_owned());
        } else {
            kinds[global_idx] = TokenKind::Error;
            had_error = true;
        }
    }

    kinds
}

/// Apply RouterOS-style live syntax highlighting to a command line buffer.
///
/// The returned string preserves exact display width and whitespace so cursor math in
/// `rustyline` and the embedded SSH line editor remains byte-accurate.
pub(crate) fn highlight_line(shell: &ShellState, line: &str) -> String {
    if !color_enabled() || line.is_empty() {
        return line.to_owned();
    }
    let spans = tokenize_spans(line);
    if spans.is_empty() {
        return line.to_owned();
    }
    let ends_with_space = line.ends_with(char::is_whitespace);
    let store_guard = shell.store.lock().expect("config store lock");
    let kinds = classify_spans(
        shell.mode,
        &shell.edit_path,
        store_guard.candidate(),
        &spans,
        ends_with_space,
    );

    let mut out = String::with_capacity(line.len() + spans.len() * 10);
    let mut cursor = 0usize;
    for (span, kind) in spans.iter().zip(kinds.iter()) {
        if span.start > cursor {
            out.push_str(&line[cursor..span.start]);
        }
        if let Some(code) = kind.ansi_prefix() {
            out.push_str(code);
            out.push_str(span.raw);
            out.push_str(RESET);
        } else {
            out.push_str(span.raw);
        }
        cursor = span.end;
    }
    if cursor < line.len() {
        out.push_str(&line[cursor..]);
    }
    out
}

/// Highlight a single `<TAB>` completion candidate given the current input prefix.
pub(crate) fn highlight_candidate(shell: &ShellState, line_prefix: &str, candidate: &str) -> String {
    if !color_enabled() || candidate.is_empty() {
        return candidate.to_owned();
    }
    let trimmed = candidate.trim_end();
    if trimmed.starts_with('<') || trimmed.starts_with("--") {
        return candidate.to_owned();
    }

    // Construct a synthetic line with `trimmed` in the completion slot and classify it.
    let ends_with_space = line_prefix.ends_with(char::is_whitespace);
    let synthetic = if ends_with_space || line_prefix.is_empty() {
        format!("{line_prefix}{trimmed}")
    } else {
        let base_end = line_prefix
            .rfind(char::is_whitespace)
            .map(|i| i + 1)
            .unwrap_or(0);
        format!("{}{trimmed}", &line_prefix[..base_end])
    };

    let spans = tokenize_spans(&synthetic);
    let Some(_) = spans.last() else {
        return candidate.to_owned();
    };
    let store_guard = shell.store.lock().expect("config store lock");
    let kinds = classify_spans(
        shell.mode,
        &shell.edit_path,
        store_guard.candidate(),
        &spans,
        true,
    );
    let kind = kinds.last().copied().unwrap_or(TokenKind::Value);
    kind.paint(candidate)
}

/// Colorize a contextual help option line (`  <name>      <description>`) if it matches
/// the standard `format_options` layout.
pub(crate) fn colorize_help_line(body: &str) -> Option<String> {
    let rest = body.strip_prefix("  ")?;
    if rest.is_empty() || rest.starts_with(' ') {
        return None;
    }
    let split = rest.find("  ")?;
    let name = &rest[..split];
    if name.contains(' ') {
        return None;
    }
    let desc_part = &rest[split..];
    if is_placeholder(name) {
        return Some(format!("  {name}{desc_part}"));
    }
    let kind = if OP_ACTIONS.contains(&name) || CFG_ACTIONS.contains(&name) {
        TokenKind::Action
    } else if matches!(
        name,
        "sha256"
            | "allow-insecure-transport"
            | "passphrase"
            | "username"
            | "password"
            | "token"
            | "size"
            | "parallel"
            | "port"
            | "seconds"
            | "tcp"
            | "udp"
            | "icmp"
            | "arp"
            | "host"
            | "-c"
            | "all"
            | "commands"
            | "json"
            | "status"
            | "image"
            | "commit"
            | "sa"
            | "leases"
            | "statistics"
            | "edl"
            | "geoip"
            | "blocklist"
            | "address"
            | "description"
            | "mtu"
            | "disable"
            | "enable"
            | "action"
            | "protocol"
            | "host-name"
    ) {
        TokenKind::Parameter
    } else {
        TokenKind::Submenu
    };
    Some(format!("  {}{desc_part}", kind.paint(name)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bramble_config::ConfigStore;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for ch in chars.by_ref() {
                    if ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn kinds_for(shell: &ShellState, line: &str) -> Vec<TokenKind> {
        let spans = tokenize_spans(line);
        let guard = shell.store.lock().expect("config store lock");
        classify_spans(
            shell.mode,
            &shell.edit_path,
            guard.candidate(),
            &spans,
            line.ends_with(char::is_whitespace),
        )
    }

    #[test]
    fn highlights_config_set_hierarchy_parameters_and_values() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();

        let line = "set interfaces ethernet eth0 address 10.0.0.1/24";
        assert_eq!(
            kinds_for(&shell, line),
            vec![
                TokenKind::Action,    // set
                TokenKind::Submenu,   // interfaces
                TokenKind::Submenu,   // ethernet
                TokenKind::Value,     // eth0
                TokenKind::Parameter, // address
                TokenKind::Value,     // 10.0.0.1/24
            ]
        );
        let colored = highlight_line(&shell, line);
        assert_eq!(strip_ansi(&colored), line);
        assert!(colored.contains("\x1b[35mset\x1b[0m"));
        assert!(colored.contains("\x1b[36minterfaces\x1b[0m"));
        assert!(colored.contains("\x1b[32maddress\x1b[0m"));
    }

    #[test]
    fn highlights_enum_parameter_and_value_distinctly() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();

        let line = "set firewall policy from lan to wan rule 10 action accept";
        let kinds = kinds_for(&shell, line);
        assert_eq!(kinds[0], TokenKind::Action); // set
        assert_eq!(kinds[1], TokenKind::Submenu); // firewall
        assert_eq!(kinds[2], TokenKind::Submenu); // policy
        assert_eq!(kinds[9], TokenKind::Parameter); // action
        assert_eq!(kinds[10], TokenKind::Value); // accept
    }

    #[test]
    fn marks_invalid_keywords_red_without_flashing_valid_prefixes() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();

        // Typing `set int` is a valid prefix of `interfaces` -> Cyan, not Red.
        assert_eq!(
            kinds_for(&shell, "set int"),
            vec![TokenKind::Action, TokenKind::Submenu]
        );
        // Once a space is typed, `int` is no longer a valid exact keyword -> Red.
        assert_eq!(
            kinds_for(&shell, "set int "),
            vec![TokenKind::Action, TokenKind::Error]
        );
        // Unmatchable prefix turns Red immediately.
        assert_eq!(
            kinds_for(&shell, "set intx"),
            vec![TokenKind::Action, TokenKind::Error]
        );
        assert_eq!(kinds_for(&shell, "boguscmd"), vec![TokenKind::Error]);
    }

    #[test]
    fn highlights_operational_commands_and_pipe_filters() {
        let shell = ShellState::new(ConfigStore::default(), None);

        let line = "show vpn ipsec sa | match 10.0.0.1";
        assert_eq!(
            kinds_for(&shell, line),
            vec![
                TokenKind::Action,    // show
                TokenKind::Submenu,   // vpn
                TokenKind::Submenu,   // ipsec
                TokenKind::Parameter, // sa
                TokenKind::Pipe,      // |
                TokenKind::Parameter, // match
                TokenKind::Value,     // 10.0.0.1
            ]
        );
        assert_eq!(strip_ansi(&highlight_line(&shell, line)), line);
    }

    #[test]
    fn highlights_do_prefix_in_config_mode() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();

        let line = "do show system status";
        assert_eq!(
            kinds_for(&shell, line),
            vec![
                TokenKind::Action,    // do
                TokenKind::Action,    // show
                TokenKind::Submenu,   // system
                TokenKind::Parameter, // status
            ]
        );
    }
}
