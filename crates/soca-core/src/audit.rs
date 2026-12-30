//! Append-only audit log (JSONL): every action, its policy decision
//! and its result, one JSON object per line.
//!
//! Properties that matter for a computer-use agent:
//! * **Append-only** — opened with `append(true)`, never truncated;
//!   each record is flushed and `sync_data`'d before the next step,
//!   so a crash cannot erase what the agent just did.
//! * **Secret-safe** — typed text that looks like an OTP/PIN/password
//!   is redacted to its length; long outputs are truncated. The log
//!   proves *that* something was typed, never *what* the secret was.
//! * **Self-describing** — sequence number, timestamp, session id,
//!   step, foreground package, action, decision + reason, result.

use crate::json::{self, Value};
use crate::policy::{looks_like_secret, Decision};
use crate::types::{now_ms, Action, ActionResult};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Max characters of result output kept per record.
pub const MAX_OUTPUT_CHARS: usize = 512;
/// Max characters of non-secret typed text kept per record.
pub const MAX_TYPED_CHARS: usize = 128;

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub step: u64,
    pub package: String,
    pub action: Action,
    pub decision: Decision,
    /// `None` when the action never executed (deny / awaiting approval).
    pub result: Option<ActionResult>,
}

impl AuditRecord {
    pub fn to_value(&self) -> Value {
        let result = match &self.result {
            Some(r) => json::obj(vec![
                ("ok", Value::Bool(r.ok)),
                ("message", json::s(&truncate(&r.message, MAX_OUTPUT_CHARS))),
                ("output", json::s(&truncate(&r.output, MAX_OUTPUT_CHARS))),
            ]),
            None => Value::Null,
        };
        json::obj(vec![
            ("seq", Value::Num(self.seq as f64)),
            ("timestamp_ms", Value::Num(self.timestamp_ms as f64)),
            ("session_id", json::s(&self.session_id)),
            ("step", Value::Num(self.step as f64)),
            ("package", json::s(&self.package)),
            ("action", redacted_action_value(&self.action)),
            ("decision", json::s(self.decision.name())),
            ("reason", json::s(self.decision.reason())),
            ("result", result),
        ])
    }

    pub fn to_json_line(&self) -> String {
        self.to_value().encode()
    }
}

/// Action JSON with secret-looking typed text redacted.
pub fn redacted_action_value(action: &Action) -> Value {
    let mut v = json::action_to_value(action);
    if let Some(text) = action.typed_text() {
        let replacement = if looks_like_secret(text) {
            format!("[redacted secret, {} chars]", text.chars().count())
        } else {
            truncate(text, MAX_TYPED_CHARS)
        };
        if let Value::Obj(pairs) = &mut v {
            for (k, val) in pairs.iter_mut() {
                if k == "text" {
                    *val = Value::Str(replacement.clone());
                }
            }
        }
    }
    // Written file content can contain anything; keep only its size.
    if let crate::types::Action::Terminal(crate::types::TerminalAction::WriteFile {
        content, ..
    }) = action
    {
        if let Value::Obj(pairs) = &mut v {
            for (k, val) in pairs.iter_mut() {
                if k == "content" {
                    *val = Value::Str(format!("[{} chars]", content.chars().count()));
                }
            }
        }
    }
    v
}

pub fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str("…[truncated]");
    out
}

/// Where audit records go. The file implementation is the production
/// one; `MemoryAudit` keeps tests and ephemeral sessions honest
/// without touching disk.
pub trait AuditSink {
    fn record(&mut self, rec: &AuditRecord) -> Result<(), String>;
}

pub struct AuditLog {
    path: PathBuf,
    file: File,
    next_seq: u64,
}

impl AuditLog {
    /// Open (creating parent dirs) in append mode. Sequence numbers
    /// continue after the existing line count, so restarts do not
    /// reuse seq values.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("audit dir {}: {e}", parent.display()))?;
            }
        }
        let existing = std::fs::read_to_string(&path)
            .map(|c| c.lines().filter(|l| !l.trim().is_empty()).count() as u64)
            .unwrap_or(0);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("audit open {}: {e}", path.display()))?;
        Ok(AuditLog { path, file, next_seq: existing + 1 })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Build + append one record, assigning seq and timestamp.
    pub fn log(
        &mut self,
        session_id: &str,
        step: u64,
        package: &str,
        action: &Action,
        decision: &Decision,
        result: Option<&ActionResult>,
    ) -> Result<u64, String> {
        let rec = AuditRecord {
            seq: self.next_seq,
            timestamp_ms: now_ms(),
            session_id: session_id.to_string(),
            step,
            package: package.to_string(),
            action: action.clone(),
            decision: decision.clone(),
            result: result.cloned(),
        };
        self.record(&rec)?;
        Ok(rec.seq)
    }
}

impl AuditSink for AuditLog {
    fn record(&mut self, rec: &AuditRecord) -> Result<(), String> {
        let mut rec = rec.clone();
        if rec.seq == 0 {
            rec.seq = self.next_seq;
        }
        if rec.timestamp_ms == 0 {
            rec.timestamp_ms = now_ms();
        }
        let line = rec.to_json_line();
        self.file
            .write_all(line.as_bytes())
            .and_then(|_| self.file.write_all(b"\n"))
            .and_then(|_| self.file.flush())
            .and_then(|_| self.file.sync_data())
            .map_err(|e| format!("audit write {}: {e}", self.path.display()))?;
        self.next_seq = rec.seq + 1;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MemoryAudit {
    pub records: Vec<AuditRecord>,
}

impl AuditSink for MemoryAudit {
    fn record(&mut self, rec: &AuditRecord) -> Result<(), String> {
        let mut rec = rec.clone();
        if rec.seq == 0 {
            rec.seq = self.records.len() as u64 + 1;
        }
        if rec.timestamp_ms == 0 {
            rec.timestamp_ms = now_ms();
        }
        self.records.push(rec);
        Ok(())
    }
}

/// Read back a JSONL audit file as parsed values (verification/tests).
pub fn read_audit_file(path: impl AsRef<Path>) -> Result<Vec<Value>, String> {
    let content = std::fs::read_to_string(path.as_ref())
        .map_err(|e| format!("audit read {}: {e}", path.as_ref().display()))?;
    let mut out = Vec::new();
    for (i, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(json::parse(line).map_err(|e| format!("audit line {}: {e}", i + 1))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ComputerAction;

    #[test]
    fn redacts_secret_typed_text() {
        let action = Action::Computer(ComputerAction::TypeText { text: "123456".into() });
        let v = redacted_action_value(&action);
        let text = v.get("text").unwrap().as_str().unwrap();
        assert!(text.contains("redacted"), "{text}");
        assert!(!text.contains("123456"));
    }

    #[test]
    fn keeps_normal_typed_text() {
        let action =
            Action::Computer(ComputerAction::TypeText { text: "namaste dost".into() });
        let v = redacted_action_value(&action);
        assert_eq!(v.get("text").unwrap().as_str(), Some("namaste dost"));
    }
}
