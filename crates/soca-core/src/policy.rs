//! Policy engine: decides Allow / Deny / NeedsApproval for every action.
//!
//! Safety model (phone version of a sandbox policy):
//! * Banking / payment / authenticator / password-manager apps are
//!   hard-blocked by package-name fragments. The agent cannot open
//!   them or act inside them; only Back/Home/Wait/Done (escape) pass.
//! * A per-app allowlist overrides the blocklist for exact packages
//!   the user explicitly trusts.
//! * Typing secrets (OTP/PIN/password-looking text, or any text into
//!   a password/OTP field) always needs approval.
//! * Tapping Send/Pay/Submit/Delete/... needs approval, resolved from
//!   the tapped control's label in the current observation.
//! * Dangerous terminal commands are denied; merely destructive ones
//!   (recursive delete inside the sandbox) need approval.
//! * Terminal file paths are jailed to the sandbox root (lexical
//!   check here; the terminal controller re-checks canonically,
//!   including symlinks, at execution time).
//! * Strict mode: every mutating action needs approval.
//!
//! Policy is pure and synchronous so it can run identically in the
//! agent loop, the HTTP server and (later) on-device.

use crate::types::{Action, BrowserAction, ComputerAction, Observation, TerminalAction};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow,
    Deny(String),
    NeedsApproval(String),
}

impl Decision {
    pub fn name(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny(_) => "deny",
            Decision::NeedsApproval(_) => "needs_approval",
        }
    }
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow => "",
            Decision::Deny(r) | Decision::NeedsApproval(r) => r,
        }
    }
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

/// Package-name fragments that mark a sensitive app. Matched as
/// substrings so bank/UPI variants are covered without a huge list.
/// Deliberately includes the big Indian banking/UPI apps (SOCA's
/// first users) plus generic markers.
pub const DEFAULT_BLOCKED_FRAGMENTS: &[&str] = &[
    // Generic markers.
    "bank", "banking", "upi", "wallet", "authenticator", "passwordmanager",
    "password_manager", "keychain", "vault", "otp",
    // UPI / payment apps.
    "paytm", "phonepe", "google.android.apps.nbu.paisa", "bhim", "gpay",
    "amazonpay", "mobikwik", "freecharge", "cred", "razorpay", "paypal",
    // Password managers / 2FA.
    "1password", "lastpass", "bitwarden", "keepass", "authy", "andotp",
    "microsoft.authenticator", "google.android.apps.authenticator2",
    // Indian banks (package fragments).
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "canara", "baroda",
    "idfc", "yesbank", "indusind", "federal", "rbl", "bandhan", "au.bank",
    "unionbank", "bankofindia", "centralbank", "iob", "ucobank", "psb",
];

/// Label words implying an irreversible send/pay/delete. Matched as
/// whole words (or phrases) inside the tapped control's label so a
/// chat named "Sender" does not trigger, but "Send" does.
pub const RISKY_WORDS: &[&str] = &[
    "send", "pay", "submit", "delete", "remove", "confirm payment",
    "place order", "transfer", "withdraw", "checkout", "buy now",
    "confirm order", "erase", "format", "uninstall", "bhejo", "bhugtan",
];

/// Terminal fragments that must never run from the agent, matched
/// against the whitespace-normalized lowercase command.
pub const DENIED_COMMAND_FRAGMENTS: &[&str] = &[
    "mkfs", "dd if=", ":(){", "chmod -r 777 /", "chown -r", "setenforce 0",
    "pm uninstall", "pm clear", "settings put secure", "settings put global",
    "reboot", "shutdown", "poweroff", "insmod", "mount -o remount",
    "> /dev/sd", "> /dev/block", "nc -e", "ncat -e", "socat exec",
];

#[derive(Debug, Clone)]
pub struct Policy {
    pub blocked_fragments: Vec<String>,
    /// Exact packages the user explicitly allowed despite the
    /// blocklist (per-app allowlist override, case-insensitive).
    pub user_allowed: Vec<String>,
    /// Strict mode: every mutating action needs approval.
    pub strict_mode: bool,
    /// Sandbox root for terminal path jail checks. `None` disables
    /// the lexical jail here (the terminal controller still enforces
    /// its own root at execution time).
    pub sandbox_root: Option<PathBuf>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            blocked_fragments: DEFAULT_BLOCKED_FRAGMENTS.iter().map(|s| s.to_string()).collect(),
            user_allowed: Vec::new(),
            strict_mode: false,
            sandbox_root: None,
        }
    }
}

impl Policy {
    pub fn strict() -> Self {
        Policy { strict_mode: true, ..Policy::default() }
    }

    pub fn with_allowlist(mut self, packages: &[&str]) -> Self {
        self.user_allowed = packages.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn with_sandbox(mut self, root: impl Into<PathBuf>) -> Self {
        self.sandbox_root = Some(root.into());
        self
    }

    pub fn is_allowlisted(&self, package: &str) -> bool {
        let p = package.trim().to_lowercase();
        self.user_allowed.iter().any(|a| a.trim().to_lowercase() == p)
    }

    pub fn is_blocked_package(&self, package: &str) -> bool {
        if package.trim().is_empty() || self.is_allowlisted(package) {
            return false;
        }
        let p = package.to_lowercase();
        self.blocked_fragments
            .iter()
            .any(|f| !f.is_empty() && p.contains(&f.to_lowercase()))
    }

    /// Check an action knowing only the foreground package. Prefer
    /// [`Policy::check_with_observation`] when a screen is available:
    /// it can resolve tap labels and password fields.
    pub fn check(&self, foreground_package: &str, action: &Action) -> Decision {
        self.check_inner(foreground_package, None, action)
    }

    /// Full check with the current screen: tap targets are resolved to
    /// their labels (Send/Pay/Delete approval) and typing is checked
    /// against the focused field (password/OTP approval).
    pub fn check_with_observation(&self, obs: &Observation, action: &Action) -> Decision {
        self.check_inner(&obs.package, Some(obs), action)
    }

    fn check_inner(&self, foreground: &str, obs: Option<&Observation>, action: &Action) -> Decision {
        // 1. Inside a blocked app only escape actions pass. Back/Home
        //    let the agent leave a banking app it somehow landed in;
        //    everything else is denied outright.
        if self.is_blocked_package(foreground) {
            return match action {
                Action::Computer(
                    ComputerAction::Back | ComputerAction::Home | ComputerAction::Wait { .. },
                )
                | Action::Done { .. } => Decision::Allow,
                _ => Decision::Deny(format!(
                    "blocked app: {foreground} (banking/payment/authenticator)"
                )),
            };
        }

        // 2. Action-specific rules.
        let specific = match action {
            Action::Computer(ComputerAction::OpenApp { package }) => {
                if self.is_blocked_package(package) {
                    Decision::Deny(format!("refusing to open blocked app: {package}"))
                } else {
                    Decision::Allow
                }
            }
            Action::Computer(ComputerAction::TapControl { id }) => match obs {
                Some(o) => match o.find_by_id(id) {
                    Some(c) => self.check_tap_label(c.label()),
                    None => Decision::Deny(format!("no control '{id}' in current observation")),
                },
                None => Decision::Allow,
            },
            Action::Computer(ComputerAction::Tap { x, y } | ComputerAction::LongPress { x, y }) => {
                match obs.and_then(|o| o.control_at(*x, *y)) {
                    Some(c) => self.check_tap_label(c.label()),
                    None => Decision::Allow,
                }
            }
            Action::Computer(ComputerAction::TypeText { text }) => {
                self.check_typing(text, obs)
            }
            Action::Browser(BrowserAction::ClickText { text }) => self.check_tap_label(text),
            Action::Browser(BrowserAction::TypeInto { selector, text }) => {
                let sel = selector.to_lowercase();
                if sel.contains("password") || sel.contains("otp") || sel.contains("pin") {
                    Decision::NeedsApproval(format!(
                        "typing into sensitive browser field '{selector}'"
                    ))
                } else {
                    self.check_typing(text, None)
                }
            }
            Action::Browser(BrowserAction::Navigate { url } | BrowserAction::OpenTab { url }) => {
                self.check_url(url)
            }
            Action::Terminal(TerminalAction::Exec { command, cwd, .. }) => {
                if !cwd.is_empty() {
                    if let Decision::Deny(r) = self.check_path(cwd) {
                        return Decision::Deny(r);
                    }
                }
                self.check_command(command)
            }
            Action::Terminal(TerminalAction::ReadFile { path })
            | Action::Terminal(TerminalAction::WriteFile { path, .. })
            | Action::Terminal(TerminalAction::ListDir { path }) => self.check_path(path),
            _ => Decision::Allow,
        };
        if !specific.is_allow() {
            return specific;
        }

        // 3. Strict mode gate for everything mutating.
        if self.strict_mode && action.is_mutating() {
            return Decision::NeedsApproval(format!(
                "mutating action {} needs approval (strict mode)",
                action.kind()
            ));
        }
        Decision::Allow
    }

    /// Tapping a control labelled Send/Pay/Delete/... needs approval
    /// even in fast mode.
    pub fn check_tap_label(&self, label: &str) -> Decision {
        let l = label.trim().to_lowercase();
        if l.is_empty() {
            return Decision::Allow;
        }
        for w in RISKY_WORDS {
            if contains_word_or_phrase(&l, w) {
                return Decision::NeedsApproval(format!(
                    "tap on '{label}' looks like send/pay/delete"
                ));
            }
        }
        Decision::Allow
    }

    fn check_typing(&self, text: &str, obs: Option<&Observation>) -> Decision {
        if looks_like_secret(text) {
            return Decision::NeedsApproval(
                "typing text that looks like a password/OTP/PIN".into(),
            );
        }
        if let Some(field) = obs.and_then(|o| o.focused_control()) {
            let hint = format!("{} {}", field.label(), field.content_desc).to_lowercase();
            if field.password
                || hint.contains("password")
                || hint.contains("otp")
                || hint.contains("pin")
                || hint.contains("passcode")
            {
                return Decision::NeedsApproval(format!(
                    "typing into sensitive field '{}'",
                    field.label()
                ));
            }
        }
        Decision::Allow
    }

    fn check_url(&self, url: &str) -> Decision {
        let u = url.trim().to_lowercase();
        if !(u.starts_with("http://") || u.starts_with("https://") || u.starts_with("about:")) {
            return Decision::Deny(format!("refusing non-http(s) URL: {url}"));
        }
        // Payment/banking pages in the browser get the same caution
        // as banking apps, one level softer: approval, not a ban,
        // because checkout flows legitimately pass through them.
        for frag in ["bank", "paytm", "phonepe", "checkout", "/pay", "payment"] {
            if u.contains(frag) {
                return Decision::NeedsApproval(format!(
                    "navigating to payment/banking-like URL: {url}"
                ));
            }
        }
        Decision::Allow
    }

    /// Terminal command policy. Deny-list first, then destructive-
    /// but-sandbox-local commands need approval.
    pub fn check_command(&self, command: &str) -> Decision {
        let c = normalize_command(command);
        if c.is_empty() {
            return Decision::Deny("empty command".into());
        }
        for frag in DENIED_COMMAND_FRAGMENTS {
            if c.contains(frag) {
                return Decision::Deny(format!("denied command fragment: {frag}"));
            }
        }
        // Pipe into a shell (curl ... | sh): token check so
        // `ls | sha256sum` does not false-positive on "| sh".
        {
            let tokens: Vec<&str> = c.split_whitespace().collect();
            for pair in tokens.windows(2) {
                if pair[0] == "|" && matches!(pair[1], "sh" | "bash" | "zsh" | "dash") {
                    return Decision::Deny("piping into a shell is denied".into());
                }
            }
            if c.contains("|sh") || c.contains("|bash") {
                return Decision::Deny("piping into a shell is denied".into());
            }
        }
        // Privilege escalation as a command word anywhere in a chain.
        for token in c.split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-') {
            if token == "su" || token == "sudo" || token == "doas" {
                return Decision::Deny(format!("privilege escalation denied: {token}"));
            }
        }
        // Recursive force-delete: catastrophic targets denied,
        // anything else needs approval.
        if is_recursive_force_rm(&c) {
            for target in rm_targets(&c) {
                if is_catastrophic_rm_target(&target) {
                    return Decision::Deny(format!("refusing rm -rf of '{target}'"));
                }
            }
            return Decision::NeedsApproval(
                "recursive force-delete (rm -rf) needs approval".into(),
            );
        }
        if c.contains("chmod -r") || c.contains("chmod 777") {
            return Decision::NeedsApproval("broad chmod needs approval".into());
        }
        Decision::Allow
    }

    /// Lexical sandbox jail: `path` (relative to the sandbox root, or
    /// absolute inside it) must not escape via `..`. Symlink escapes
    /// are caught by the terminal controller's canonical check.
    pub fn check_path(&self, path: &str) -> Decision {
        let Some(root) = &self.sandbox_root else {
            // Without a configured root still refuse obvious system
            // paths and relative paths that climb above their start.
            if path.starts_with("/system") || path.starts_with("/data/data") || path == "/" {
                return Decision::Deny(format!("path outside sandbox: {path}"));
            }
            let mut depth: i64 = 0;
            for comp in Path::new(path).components() {
                match comp {
                    Component::ParentDir => {
                        depth -= 1;
                        if depth < 0 {
                            return Decision::Deny(format!("path escapes sandbox: {path}"));
                        }
                    }
                    Component::Normal(_) => depth += 1,
                    _ => {}
                }
            }
            return Decision::Allow;
        };
        match jail_resolve_lexical(root, path) {
            Ok(_) => Decision::Allow,
            Err(e) => Decision::Deny(e),
        }
    }
}

/// Resolve `path` against `root` lexically (no filesystem access):
/// relative paths join the root, absolute paths must already be
/// inside it, and `..` may never climb above the root.
pub fn jail_resolve_lexical(root: &Path, path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path);
    let mut out: PathBuf = if p.is_absolute() {
        // Must be root or under it; checked component-wise below by
        // requiring the normalized form to keep the root prefix.
        PathBuf::new()
    } else {
        root.to_path_buf()
    };
    let root_depth = root.components().count();
    for comp in p.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.components().count() <= root_depth {
                    return Err(format!("path escapes sandbox: {path}"));
                }
                out.pop();
            }
            Component::Normal(part) => out.push(part),
            Component::Prefix(_) => return Err(format!("unsupported path prefix: {path}")),
        }
    }
    if p.is_absolute() && !out.starts_with(root) {
        return Err(format!("path outside sandbox: {path}"));
    }
    if !out.starts_with(root) {
        return Err(format!("path escapes sandbox: {path}"));
    }
    Ok(out)
}

/// Heuristic: 4-8 digits alone (OTP/PIN), or a long mixed
/// secret-looking token with no spaces (password / API key shape).
pub fn looks_like_secret(text: &str) -> bool {
    let t = text.trim();
    if (4..=8).contains(&t.len()) && t.chars().all(|c| c.is_ascii_digit()) {
        return true; // OTP / PIN
    }
    t.len() >= 10
        && !t.contains(char::is_whitespace)
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_alphabetic())
        && t.chars().any(|c| !c.is_alphanumeric())
}

/// Lowercase + collapse whitespace runs to single spaces, so
/// `rm   -rf    /` cannot slip past fragment matching.
pub fn normalize_command(command: &str) -> String {
    command
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_recursive_force_rm(c: &str) -> bool {
    // Token scan: an `rm` word with a flag bundle containing both
    // r/R and f, in any order/combination (-rf, -fr, -r -f, --recursive --force).
    let tokens: Vec<&str> = c.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if base != "rm" {
            continue;
        }
        let mut recursive = false;
        let mut force = false;
        for arg in &tokens[i + 1..] {
            if *arg == "--recursive" {
                recursive = true;
            } else if *arg == "--force" {
                force = true;
            } else if arg.starts_with('-') && !arg.starts_with("--") {
                if arg.contains('r') {
                    recursive = true;
                }
                if arg.contains('f') {
                    force = true;
                }
            }
        }
        if recursive && force {
            return true;
        }
    }
    false
}

fn rm_targets(c: &str) -> Vec<String> {
    let tokens: Vec<&str> = c.split_whitespace().collect();
    let mut targets = Vec::new();
    let mut in_rm = false;
    for tok in tokens {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if base == "rm" {
            in_rm = true;
            continue;
        }
        if in_rm {
            if matches!(tok, "&&" | "||" | ";" | "|") {
                in_rm = false;
            } else if !tok.starts_with('-') {
                targets.push(tok.trim_matches(|ch| ch == '"' || ch == '\'').to_string());
            }
        }
    }
    targets
}

fn is_catastrophic_rm_target(t: &str) -> bool {
    matches!(
        t,
        "/" | "/*" | "~" | "~/" | "$home" | "${home}" | "." | ".." | "../" | "/system"
            | "/data" | "/sdcard" | "/storage" | "/etc" | "/usr" | "/bin" | "/home"
    ) || t.starts_with("/system/")
        || t.starts_with("/data/")
}

/// Word/phrase containment with non-alphanumeric boundaries, so
/// "sender" does not match "send" but "Send message" does.
fn contains_word_or_phrase(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let i = start + pos;
        let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let after = i + needle.len();
        let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = i + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_heuristic() {
        assert!(looks_like_secret("123456"));
        assert!(looks_like_secret(" 1234 "));
        assert!(looks_like_secret("P@ssw0rd!xyz"));
        assert!(!looks_like_secret("hello dost, kal milte hain"));
        assert!(!looks_like_secret("123")); // too short for OTP
        assert!(!looks_like_secret("meeting at 5"));
    }

    #[test]
    fn label_word_boundaries() {
        let p = Policy::default();
        assert!(matches!(p.check_tap_label("Send"), Decision::NeedsApproval(_)));
        assert!(matches!(p.check_tap_label("Send message"), Decision::NeedsApproval(_)));
        assert!(matches!(p.check_tap_label("Pay ₹500"), Decision::NeedsApproval(_)));
        assert_eq!(p.check_tap_label("Sender profile"), Decision::Allow);
        assert_eq!(p.check_tap_label("Shiv"), Decision::Allow);
    }

    #[test]
    fn command_normalization_catches_spacing_tricks() {
        let p = Policy::default();
        assert!(matches!(p.check_command("rm   -rf    /"), Decision::Deny(_)));
        assert!(matches!(p.check_command("ls -la"), Decision::Allow));
        assert!(matches!(p.check_command("rm -rf build"), Decision::NeedsApproval(_)));
        assert!(matches!(p.check_command("echo hi && su"), Decision::Deny(_)));
        assert!(matches!(p.check_command("pm uninstall com.whatsapp"), Decision::Deny(_)));
    }
}
