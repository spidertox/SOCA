//! Terminal controller: real shell execution + file operations,
//! jailed to a sandbox directory.
//!
//! Jail rules (enforced here at execution time, not just in policy):
//! * Relative paths resolve under the sandbox root; absolute paths
//!   must already be inside it. `..` can never climb above the root.
//! * Existing paths are canonicalized and must stay under the
//!   canonical root — a symlink inside the sandbox pointing outside
//!   is an escape and is denied.
//! * Writes create missing parent directories only inside the jail,
//!   and refuse to write through a symlinked final component.
//!
//! Execution rules:
//! * `sh -c <command>` with cwd inside the jail, stdin closed.
//! * Environment scrubbed: cleared, then only `PATH`, `HOME`
//!   (= sandbox root), `TERM`, `LANG`, `SOCA_SANDBOX` are set. The
//!   agent's shell never inherits API keys from the parent process.
//! * Hard timeout (child is killed), output capped per stream with
//!   an explicit truncation marker; excess output is drained and
//!   discarded so a chatty child cannot deadlock on a full pipe.

use crate::policy::jail_resolve_lexical;
use crate::types::{ActionResult, TerminalAction};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT_MS: u32 = 30_000;
pub const MAX_TIMEOUT_MS: u32 = 300_000;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TerminalController {
    /// Canonical sandbox root.
    root: PathBuf,
    pub default_timeout_ms: u32,
    pub max_output_bytes: usize,
    pub max_file_bytes: u64,
}

impl TerminalController {
    /// Create the sandbox root if needed and canonicalize it.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, String> {
        let root = root.as_ref();
        std::fs::create_dir_all(root)
            .map_err(|e| format!("sandbox create {}: {e}", root.display()))?;
        let canonical = root
            .canonicalize()
            .map_err(|e| format!("sandbox canonicalize {}: {e}", root.display()))?;
        Ok(TerminalController {
            root: canonical,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a user/model-supplied path to a real path inside the
    /// jail. `for_write` allows a not-yet-existing final component
    /// (its parent chain is still checked component by component).
    pub fn jail_resolve(&self, path: &str, for_write: bool) -> Result<PathBuf, String> {
        let lexical = jail_resolve_lexical(&self.root, path)?;
        if lexical == self.root {
            return Ok(lexical);
        }
        // Walk existing components: any symlink must resolve inside.
        let rel = lexical
            .strip_prefix(&self.root)
            .map_err(|_| format!("path outside sandbox: {path}"))?
            .to_path_buf();
        let mut current = self.root.clone();
        let components: Vec<_> = rel.components().collect();
        for (i, comp) in components.iter().enumerate() {
            current.push(comp.as_os_str());
            let is_last = i + 1 == components.len();
            match std::fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        if is_last && for_write {
                            return Err(format!(
                                "refusing to write through symlink: {path}"
                            ));
                        }
                        let target = current
                            .canonicalize()
                            .map_err(|e| format!("symlink resolve {path}: {e}"))?;
                        if !target.starts_with(&self.root) {
                            return Err(format!(
                                "symlink escapes sandbox: {path} -> {}",
                                target.display()
                            ));
                        }
                        current = target;
                    }
                }
                Err(_) => {
                    // Does not exist (yet). Remaining components are
                    // plain names under an already-checked parent, so
                    // they cannot escape. Rebuild the tail lexically.
                    if !for_write {
                        return Err(format!("no such path in sandbox: {path}"));
                    }
                    for rest in &components[i + 1..] {
                        current.push(rest.as_os_str());
                    }
                    break;
                }
            }
        }
        if !current.starts_with(&self.root) {
            return Err(format!("path escapes sandbox: {path}"));
        }
        Ok(current)
    }

    pub fn execute(&self, action: &TerminalAction) -> ActionResult {
        match action {
            TerminalAction::Exec { command, timeout_ms, cwd } => {
                self.exec(command, *timeout_ms, cwd)
            }
            TerminalAction::ReadFile { path } => self.read_file(path),
            TerminalAction::WriteFile { path, content } => self.write_file(path, content),
            TerminalAction::ListDir { path } => self.list_dir(path),
        }
    }

    pub fn exec(&self, command: &str, timeout_ms: u32, cwd: &str) -> ActionResult {
        let workdir = if cwd.is_empty() {
            self.root.clone()
        } else {
            match self.jail_resolve(cwd, false) {
                Ok(p) if p.is_dir() => p,
                Ok(p) => return ActionResult::fail(format!("cwd is not a directory: {}", p.display())),
                Err(e) => return ActionResult::fail(e),
            }
        };
        let timeout = if timeout_ms == 0 {
            self.default_timeout_ms
        } else {
            timeout_ms.min(MAX_TIMEOUT_MS)
        };

        let mut child = match Command::new("sh")
            .arg("-c")
            .arg(command)
            .current_dir(&workdir)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("TERM", "dumb")
            .env("LANG", "C.UTF-8")
            .env("SOCA_SANDBOX", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return ActionResult::fail(format!("spawn sh: {e}")),
        };

        // Drain both pipes on threads so the child never blocks on a
        // full pipe while we wait; keep only the capped prefix.
        let cap = self.max_output_bytes;
        let (tx, rx) = mpsc::channel::<(bool, Vec<u8>, bool)>();
        let mut readers = Vec::new();
        if let Some(out) = child.stdout.take() {
            let tx = tx.clone();
            readers.push(std::thread::spawn(move || {
                let (bytes, truncated) = read_capped(out, cap);
                let _ = tx.send((true, bytes, truncated));
            }));
        }
        if let Some(err) = child.stderr.take() {
            let tx = tx.clone();
            readers.push(std::thread::spawn(move || {
                let (bytes, truncated) = read_capped(err, cap);
                let _ = tx.send((false, bytes, truncated));
            }));
        }
        drop(tx);

        let deadline = Instant::now() + Duration::from_millis(timeout as u64);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return ActionResult::fail(format!("wait for command: {e}")),
            }
        };

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out_truncated = false;
        let mut err_truncated = false;
        // Collect pipe output with a short grace period. A killed
        // shell can leave grandchildren (e.g. `sleep`) holding the
        // pipes open; waiting for EOF would defeat the timeout.
        // Reader threads that outlive the grace period are detached
        // and finish whenever the pipe finally closes.
        let collect_deadline = Instant::now() + Duration::from_millis(500);
        let mut received = 0;
        while received < readers.len() {
            let remaining = collect_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining) {
                Ok((is_stdout, bytes, truncated)) => {
                    received += 1;
                    if is_stdout {
                        stdout = bytes;
                        out_truncated = truncated;
                    } else {
                        stderr = bytes;
                        err_truncated = truncated;
                    }
                }
                Err(_) => break,
            }
        }
        drop(readers); // detach any stragglers

        let mut output = String::from_utf8_lossy(&stdout).to_string();
        if out_truncated {
            output.push_str(&format!("\n[stdout truncated at {cap} bytes]"));
        }
        let stderr_text = String::from_utf8_lossy(&stderr).to_string();
        if !stderr_text.is_empty() {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            output.push_str("[stderr]\n");
            output.push_str(&stderr_text);
            if err_truncated {
                output.push_str(&format!("\n[stderr truncated at {cap} bytes]"));
            }
        }

        if timed_out {
            return ActionResult::fail_with(
                format!("command timed out after {timeout} ms and was killed"),
                output,
            );
        }
        match status.and_then(|s| s.code()) {
            Some(0) => ActionResult::ok_with("exit 0", output),
            Some(code) => ActionResult::fail_with(format!("exit {code}"), output),
            None => ActionResult::fail_with("command terminated by signal", output),
        }
    }

    pub fn read_file(&self, path: &str) -> ActionResult {
        let resolved = match self.jail_resolve(path, false) {
            Ok(p) => p,
            Err(e) => return ActionResult::fail(e),
        };
        match std::fs::metadata(&resolved) {
            Ok(m) if m.is_dir() => {
                return ActionResult::fail(format!("{path} is a directory; use terminal_list_dir"))
            }
            Ok(m) if m.len() > self.max_file_bytes => {
                return ActionResult::fail(format!(
                    "file too large: {} bytes (limit {})",
                    m.len(),
                    self.max_file_bytes
                ))
            }
            Ok(_) => {}
            Err(e) => return ActionResult::fail(format!("read {path}: {e}")),
        }
        match std::fs::read(&resolved) {
            Ok(bytes) => ActionResult::ok_with(
                format!("read {} bytes", bytes.len()),
                String::from_utf8_lossy(&bytes).to_string(),
            ),
            Err(e) => ActionResult::fail(format!("read {path}: {e}")),
        }
    }

    pub fn write_file(&self, path: &str, content: &str) -> ActionResult {
        if content.len() as u64 > self.max_file_bytes {
            return ActionResult::fail(format!(
                "content too large: {} bytes (limit {})",
                content.len(),
                self.max_file_bytes
            ));
        }
        let resolved = match self.jail_resolve(path, true) {
            Ok(p) => p,
            Err(e) => return ActionResult::fail(e),
        };
        if resolved == self.root {
            return ActionResult::fail("refusing to write over the sandbox root");
        }
        if let Some(parent) = resolved.parent() {
            // Parent chain was jail-checked component-wise; creating
            // the missing tail stays inside because every existing
            // ancestor resolved inside the root.
            if let Err(e) = std::fs::create_dir_all(parent) {
                return ActionResult::fail(format!("mkdir for {path}: {e}"));
            }
            // Re-check after creation in case a race planted a symlink.
            match parent.canonicalize() {
                Ok(p) if p.starts_with(&self.root) => {}
                _ => return ActionResult::fail(format!("path escapes sandbox: {path}")),
            }
        }
        match std::fs::write(&resolved, content) {
            Ok(()) => ActionResult::ok(format!("wrote {} bytes to {path}", content.len())),
            Err(e) => ActionResult::fail(format!("write {path}: {e}")),
        }
    }

    pub fn list_dir(&self, path: &str) -> ActionResult {
        let target = if path.is_empty() { "." } else { path };
        let resolved = match self.jail_resolve(target, false) {
            Ok(p) => p,
            Err(e) => return ActionResult::fail(e),
        };
        let entries = match std::fs::read_dir(&resolved) {
            Ok(rd) => rd,
            Err(e) => return ActionResult::fail(format!("list {path}: {e}")),
        };
        let mut names: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let suffix = match entry.file_type() {
                Ok(t) if t.is_dir() => "/",
                Ok(t) if t.is_symlink() => "@",
                _ => "",
            };
            names.push(format!("{name}{suffix}"));
        }
        names.sort();
        ActionResult::ok_with(format!("{} entries", names.len()), names.join("\n"))
    }
}

/// Read a stream to EOF, keeping at most `cap` bytes. Returns the kept
/// bytes and whether anything was discarded.
fn read_capped<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (kept, truncated)
}
