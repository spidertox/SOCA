//! Planner: turns a task + observation into the next action via an
//! OpenAI-compatible chat-completions model.
//!
//! Pieces:
//! * [`ChatModel`] trait — anything that can complete a chat request.
//! * [`HttpChatModel`] — std `TcpStream` HTTP/1.1 client for
//!   `POST /v1/chat/completions` (localhost models: llama.cpp, Ollama
//!   OpenAI shim, vLLM, LM Studio...). **HTTPS is not supported by
//!   std** — a TLS feature (or a localhost proxy) is required before
//!   pointing this at a hosted API; the constructor says so loudly
//!   instead of failing mysteriously.
//! * [`MockModel`] — scripted responses for tests.
//! * Prompt builder — compact numbered control list + screenshot
//!   reference (never inline base64 in the text prompt).
//! * Strict action parser — validates kind/fields/types/ranges and
//!   rejects unknown fields; errors are phrased for the repair loop
//!   in `session` (re-prompt the model with its mistake).
//! * [`TokenBudget`] — usage accounting with a chars/4 estimate when
//!   the provider does not report usage.

use crate::json::{self, Value};
use crate::types::{Action, BrowserAction, ComputerAction, Observation, TerminalAction};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

// ------------------------------------------------------------ chat model

#[derive(Debug, Clone, PartialEq)]
pub struct ChatMessage {
    pub role: String, // "system" | "user" | "assistant"
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        ChatMessage { role: "system".into(), content: content.into() }
    }
    pub fn user(content: impl Into<String>) -> Self {
        ChatMessage { role: "user".into(), content: content.into() }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        ChatMessage { role: "assistant".into(), content: content.into() }
    }
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub temperature: f32,
    pub max_tokens: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ChatResponse {
    pub content: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

impl ChatResponse {
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
}

pub trait ChatModel {
    fn complete(&mut self, request: &ChatRequest) -> Result<ChatResponse, String>;
    fn model_name(&self) -> &str;
}

/// Scripted model for tests: returns queued responses in order and
/// records every request so tests can assert on prompts/repairs.
#[derive(Debug, Default)]
pub struct MockModel {
    pub responses: std::collections::VecDeque<String>,
    pub requests: Vec<ChatRequest>,
    /// Fail the first N calls with a transport-style error (retry tests).
    pub fail_first: usize,
    name: String,
}

impl MockModel {
    pub fn scripted(responses: &[&str]) -> Self {
        MockModel {
            responses: responses.iter().map(|s| s.to_string()).collect(),
            requests: Vec::new(),
            fail_first: 0,
            name: "mock-model".into(),
        }
    }
}

impl ChatModel for MockModel {
    fn complete(&mut self, request: &ChatRequest) -> Result<ChatResponse, String> {
        self.requests.push(request.clone());
        if self.fail_first > 0 {
            self.fail_first -= 1;
            return Err("mock transport failure".into());
        }
        let content = self
            .responses
            .pop_front()
            .ok_or_else(|| "mock model script exhausted".to_string())?;
        // Report plausible usage so budget accounting is exercised.
        let prompt_chars: usize = request.messages.iter().map(|m| m.content.len()).sum();
        Ok(ChatResponse {
            prompt_tokens: estimate_tokens_chars(prompt_chars),
            completion_tokens: estimate_tokens(&content),
            content,
        })
    }
    fn model_name(&self) -> &str {
        &self.name
    }
}

/// Rough token estimate (English/Hinglish average ~4 chars/token).
pub fn estimate_tokens(text: &str) -> u64 {
    estimate_tokens_chars(text.chars().count())
}
pub fn estimate_tokens_chars(chars: usize) -> u64 {
    ((chars as u64) + 3) / 4
}

// ------------------------------------------------------- HTTP chat model

/// OpenAI-compatible chat completions over plain HTTP (localhost /
/// LAN models). See module docs for the HTTPS limitation.
#[derive(Debug, Clone)]
pub struct HttpChatModel {
    host: String,
    port: u16,
    path: String,
    api_key: Option<String>,
    model: String,
    pub timeout: Duration,
}

impl HttpChatModel {
    /// `base_url` like `http://127.0.0.1:11434/v1` or
    /// `http://localhost:8080/v1/chat/completions` (full path kept).
    pub fn new(base_url: &str, model: &str, api_key: Option<String>) -> Result<Self, String> {
        if base_url.starts_with("https://") {
            return Err(
                "HTTPS chat endpoints need a TLS feature (std-only build has none); \
                 use a localhost http:// model server or a local TLS-terminating proxy"
                    .into(),
            );
        }
        let rest = base_url
            .strip_prefix("http://")
            .ok_or_else(|| format!("chat base URL must start with http:// : {base_url}"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| format!("bad port in {base_url}"))?,
            ),
            None => (authority.to_string(), 80),
        };
        let path = if path.ends_with("/chat/completions") {
            path
        } else if path.is_empty() {
            "/v1/chat/completions".to_string()
        } else {
            format!("{path}/chat/completions")
        };
        Ok(HttpChatModel {
            host,
            port,
            path,
            api_key,
            model: model.to_string(),
            timeout: Duration::from_secs(120),
        })
    }

    fn request_body(&self, request: &ChatRequest) -> String {
        let messages: Vec<Value> = request
            .messages
            .iter()
            .map(|m| {
                json::obj(vec![
                    ("role", json::s(&m.role)),
                    ("content", json::s(&m.content)),
                ])
            })
            .collect();
        json::obj(vec![
            ("model", json::s(&request.model)),
            ("messages", Value::Arr(messages)),
            ("temperature", Value::Num(request.temperature as f64)),
            ("max_tokens", Value::Num(request.max_tokens as f64)),
        ])
        .encode()
    }
}

impl ChatModel for HttpChatModel {
    fn complete(&mut self, request: &ChatRequest) -> Result<ChatResponse, String> {
        let body = self.request_body(request);
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| format!("chat connect {}:{}: {e}", self.host, self.port))?;
        stream.set_read_timeout(Some(self.timeout)).ok();
        stream.set_write_timeout(Some(self.timeout)).ok();
        let auth = match &self.api_key {
            Some(key) => format!("Authorization: Bearer {key}\r\n"),
            None => String::new(),
        };
        let http = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n{auth}Connection: close\r\n\r\n{body}",
            self.path,
            self.host,
            self.port,
            body.len()
        );
        stream
            .write_all(http.as_bytes())
            .map_err(|e| format!("chat write: {e}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("chat read: {e}"))?;
        parse_chat_http_response(&raw)
    }
    fn model_name(&self) -> &str {
        &self.model
    }
}

/// Parse an HTTP/1.1 response carrying an OpenAI-style completion.
/// Handles Content-Length and chunked transfer encoding.
pub fn parse_chat_http_response(raw: &[u8]) -> Result<ChatResponse, String> {
    let header_end = find_subslice(raw, b"\r\n\r\n")
        .ok_or("chat response: no header terminator")?;
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status_line = headers.lines().next().unwrap_or("");
    let status: u32 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("chat response: bad status line '{status_line}'"))?;
    let mut body = raw[header_end + 4..].to_vec();
    let lower = headers.to_lowercase();
    if lower.contains("transfer-encoding: chunked") {
        body = decode_chunked(&body)?;
    } else if let Some(len) = header_value(&lower, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        body.truncate(len);
    }
    let text = String::from_utf8_lossy(&body).to_string();
    if status != 200 {
        let snippet: String = text.chars().take(300).collect();
        return Err(format!("chat endpoint HTTP {status}: {snippet}"));
    }
    let value = json::parse(&text).map_err(|e| format!("chat response JSON: {e}"))?;
    let content = value
        .get("choices")
        .and_then(|c| c.as_arr())
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .ok_or("chat response missing choices[0].message.content")?
        .to_string();
    let usage = value.get("usage");
    let prompt_tokens = usage
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|v| v.as_f64())
        .map(|v| v as u64)
        .unwrap_or(0);
    let completion_tokens = usage
        .and_then(|u| u.get("completion_tokens"))
        .and_then(|v| v.as_f64())
        .map(|v| v as u64)
        .unwrap_or_else(|| estimate_tokens(&content));
    Ok(ChatResponse { content, prompt_tokens, completion_tokens })
}

fn header_value(headers_lower: &str, name: &str) -> Option<String> {
    headers_lower.lines().find_map(|line| {
        line.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(':'))
            .map(|v| v.to_string())
    })
}

pub fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find_subslice(&data[pos..], b"\r\n")
            .map(|i| pos + i)
            .ok_or("chunked body: missing chunk size line")?;
        let size_text = String::from_utf8_lossy(&data[pos..line_end]).to_string();
        let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| format!("chunked body: bad chunk size '{size_text}'"))?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() {
            return Err("chunked body: truncated chunk".into());
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // chunk + trailing CRLF
        if pos > data.len() {
            return Err("chunked body: truncated terminator".into());
        }
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ------------------------------------------------------------ token budget

#[derive(Debug, Clone)]
pub struct TokenBudget {
    /// 0 = unlimited.
    pub limit: u64,
    pub used_prompt: u64,
    pub used_completion: u64,
}

impl TokenBudget {
    pub fn new(limit: u64) -> Self {
        TokenBudget { limit, used_prompt: 0, used_completion: 0 }
    }
    pub fn used(&self) -> u64 {
        self.used_prompt + self.used_completion
    }
    pub fn remaining(&self) -> Option<u64> {
        if self.limit == 0 {
            None
        } else {
            Some(self.limit.saturating_sub(self.used()))
        }
    }
    pub fn exceeded(&self) -> bool {
        self.limit != 0 && self.used() >= self.limit
    }
    /// Record one response; returns Err when the budget is now blown
    /// so the session can stop before spending more.
    pub fn record(&mut self, response: &ChatResponse) -> Result<(), String> {
        self.used_prompt += response.prompt_tokens;
        self.used_completion += response.completion_tokens;
        if self.exceeded() {
            Err(format!(
                "token budget exceeded: used {} of {}",
                self.used(),
                self.limit
            ))
        } else {
            Ok(())
        }
    }
}

// ----------------------------------------------------------- prompt builder

/// System prompt: the action schema and the rules. Kept stable across
/// steps so provider-side prompt caching can work.
pub fn system_prompt() -> String {
    r##"You are SOCA, an on-device computer-use agent. You control an Android phone through three controllers: computer (screen), browser (web pages), terminal (sandbox shell/files).

Reply with EXACTLY ONE JSON object, no prose, no markdown fences. Valid actions:
{"kind":"tap_control","index":3}              tap the numbered control from the list
{"kind":"tap","x":0.5,"y":0.8}                tap normalized coordinates 0..1
{"kind":"long_press","x":0.5,"y":0.8}
{"kind":"swipe","x1":0.5,"y1":0.8,"x2":0.5,"y2":0.3,"duration_ms":300}
{"kind":"type_text","text":"hello"}           type into the focused field
{"kind":"press_key","key":"enter"}            enter|delete|tab|escape|space
{"kind":"back"} {"kind":"home"} {"kind":"recents"}
{"kind":"open_app","package":"com.whatsapp"}
{"kind":"wait","ms":1000}
{"kind":"browser_navigate","url":"https://example.com/"}
{"kind":"browser_click","text":"Sign in"}
{"kind":"browser_click_selector","selector":"#submit"}
{"kind":"browser_read"}
{"kind":"browser_type","selector":"#q","text":"query"}
{"kind":"browser_scroll","dy":600}
{"kind":"browser_tabs"} {"kind":"browser_open_tab","url":"https://example.com/"}
{"kind":"browser_close_tab","index":1} {"kind":"browser_switch_tab","index":0}
{"kind":"browser_back"} {"kind":"browser_forward"}
{"kind":"terminal_exec","command":"ls -la"}
{"kind":"terminal_read_file","path":"notes.txt"}
{"kind":"terminal_write_file","path":"notes.txt","content":"..."}
{"kind":"terminal_list_dir","path":"."}
{"kind":"done","summary":"what was accomplished"}

Rules:
- One action per reply. Prefer tap_control by index over raw coordinates.
- Banking, payment and authenticator apps are blocked by policy; do not try to open them.
- Never type passwords, OTPs or PINs. If a task needs one, finish with done explaining that.
- Sending messages, paying, deleting and submitting need user approval; the system will ask. Proceed with the tap and let it ask.
- Terminal paths are inside a sandbox directory; use relative paths.
- If the previous action failed, change approach instead of repeating it.
- When the task is complete, reply done with a short summary."##
        .to_string()
}

/// One history line fed back into the prompt.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub step: u64,
    pub action_json: String,
    pub outcome: String,
}

/// Compact observation rendering: numbered controls the model can tap
/// by index, plus a screenshot reference (presence/size only).
pub fn observation_prompt(obs: &Observation) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Foreground app: {} ({})\nScreen: {}x{}\n",
        if obs.package.is_empty() { "(unknown)" } else { &obs.package },
        obs.activity,
        obs.screen_w,
        obs.screen_h
    ));
    if obs.screenshot_b64.is_empty() {
        out.push_str("Screenshot: none (rely on the control list)\n");
    } else {
        out.push_str(&format!(
            "Screenshot: attached out-of-band ({} base64 chars)\n",
            obs.screenshot_b64.len()
        ));
    }
    if obs.controls.is_empty() {
        out.push_str("Controls: (none reported)\n");
    } else {
        out.push_str("Controls:\n");
        for (i, c) in obs.controls.iter().enumerate() {
            let (cx, cy) = c.center();
            let mut flags = String::new();
            if c.clickable {
                flags.push_str(" clickable");
            }
            if c.editable {
                flags.push_str(" editable");
            }
            if c.focused {
                flags.push_str(" FOCUSED");
            }
            if c.password {
                flags.push_str(" PASSWORD-FIELD");
            }
            out.push_str(&format!(
                "[{}] id={} \"{}\" <{}>{} center=({:.2},{:.2})\n",
                i + 1,
                c.id,
                c.label().replace('"', "'"),
                short_class(&c.class_name),
                flags,
                cx,
                cy
            ));
        }
    }
    out
}

fn short_class(class_name: &str) -> &str {
    class_name.rsplit('.').next().unwrap_or(class_name)
}

/// Full per-step user prompt.
pub fn step_prompt(
    task: &str,
    step: u64,
    max_steps: u64,
    obs: &Observation,
    history: &[HistoryEntry],
) -> String {
    let mut out = format!("Task: {task}\nStep: {step} of at most {max_steps}\n\n");
    out.push_str(&observation_prompt(obs));
    if !history.is_empty() {
        out.push_str("\nRecent actions:\n");
        // Last 8 entries keep the prompt bounded on long tasks.
        for entry in history.iter().rev().take(8).rev() {
            out.push_str(&format!(
                "- step {}: {} -> {}\n",
                entry.step, entry.action_json, entry.outcome
            ));
        }
    }
    out.push_str("\nReply with exactly one JSON action object.");
    out
}

/// Repair prompt after the model produced an invalid action.
pub fn repair_prompt(invalid_output: &str, error: &str) -> String {
    let snippet: String = invalid_output.chars().take(500).collect();
    format!(
        "Your previous reply was not a valid action.\nError: {error}\n\
         Your reply was: {snippet}\n\
         Reply again with EXACTLY ONE valid JSON action object from the schema, nothing else."
    )
}

// ------------------------------------------------------ strict action parser

/// Field allowlist per kind — unknown fields are rejected so a model
/// hallucinating `{"kind":"tap","selector":...}` gets repaired
/// instead of silently mis-tapping.
fn allowed_fields(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "tap" | "long_press" => &["kind", "x", "y"],
        "tap_control" => &["kind", "id", "index"],
        "swipe" => &["kind", "x1", "y1", "x2", "y2", "duration_ms"],
        "type_text" => &["kind", "text"],
        "press_key" => &["kind", "key"],
        "back" | "home" | "recents" | "browser_read" | "browser_tabs" | "browser_back"
        | "browser_forward" => &["kind"],
        "open_app" => &["kind", "package"],
        "wait" => &["kind", "ms"],
        "browser_navigate" | "browser_open_tab" => &["kind", "url"],
        "browser_click" => &["kind", "text"],
        "browser_click_selector" => &["kind", "selector"],
        "browser_type" => &["kind", "selector", "text"],
        "browser_scroll" => &["kind", "dy"],
        "browser_close_tab" | "browser_switch_tab" => &["kind", "index"],
        "terminal_exec" => &["kind", "command", "timeout_ms", "cwd"],
        "terminal_read_file" | "terminal_list_dir" => &["kind", "path"],
        "terminal_write_file" => &["kind", "path", "content"],
        "done" => &["kind", "summary"],
        _ => return None,
    })
}

pub const MAX_TEXT_CHARS: usize = 10_000;
pub const MAX_COMMAND_CHARS: usize = 4_000;
pub const MAX_WAIT_MS: u32 = 30_000;

/// Extract the first balanced `{...}` object from model output,
/// tolerating markdown fences and surrounding prose. The strictness
/// is in validation, not in punishing formatting.
pub fn extract_json_object(text: &str) -> Result<String, String> {
    let start = text
        .find('{')
        .ok_or_else(|| "no JSON object found in model output".to_string())?;
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for i in start..bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(text[start..=i].to_string());
                }
            }
            _ => {}
        }
    }
    Err("unterminated JSON object in model output".into())
}

/// Parse + validate one model reply into an [`Action`].
/// `obs` resolves `tap_control` by 1-based `index`.
pub fn parse_action(model_output: &str, obs: Option<&Observation>) -> Result<Action, String> {
    let json_text = extract_json_object(model_output)?;
    let value = json::parse(&json_text).map_err(|e| format!("invalid JSON: {e}"))?;
    validate_action_value(&value, obs)
}

pub fn validate_action_value(v: &Value, obs: Option<&Observation>) -> Result<Action, String> {
    if !v.is_obj() {
        return Err("action must be a JSON object".into());
    }
    let kind = v
        .get("kind")
        .and_then(|k| k.as_str())
        .ok_or("action missing string field 'kind'")?
        .to_string();
    let allowed = allowed_fields(&kind)
        .ok_or_else(|| format!("unknown action kind '{kind}'"))?;
    if let Value::Obj(pairs) = v {
        for (key, _) in pairs {
            if !allowed.contains(&key.as_str()) {
                return Err(format!(
                    "action '{kind}' has unknown field '{key}' (allowed: {})",
                    allowed.join(", ")
                ));
            }
        }
    }

    let req_str = |key: &str, max: usize| -> Result<String, String> {
        let s = v
            .get(key)
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("action '{kind}' missing string field '{key}'"))?;
        if s.chars().count() > max {
            return Err(format!("field '{key}' too long (max {max} chars)"));
        }
        Ok(s.to_string())
    };
    let req_coord = |key: &str| -> Result<f32, String> {
        let n = v
            .get(key)
            .and_then(|x| x.as_f64())
            .ok_or_else(|| format!("action '{kind}' missing numeric field '{key}'"))?;
        if !(0.0..=1.0).contains(&n) {
            return Err(format!(
                "field '{key}' must be normalized 0..1, got {n}"
            ));
        }
        Ok(n as f32)
    };
    let opt_u32 = |key: &str, default: u32, max: u32| -> Result<u32, String> {
        match v.get(key) {
            None => Ok(default),
            Some(x) => {
                let n = x
                    .as_f64()
                    .ok_or_else(|| format!("field '{key}' must be a number"))?;
                if n < 0.0 || n > max as f64 {
                    return Err(format!("field '{key}' must be 0..={max}, got {n}"));
                }
                Ok(n as u32)
            }
        }
    };

    Ok(match kind.as_str() {
        "tap" => Action::Computer(ComputerAction::Tap { x: req_coord("x")?, y: req_coord("y")? }),
        "long_press" => {
            Action::Computer(ComputerAction::LongPress { x: req_coord("x")?, y: req_coord("y")? })
        }
        "tap_control" => {
            if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
                if id.is_empty() {
                    return Err("tap_control 'id' must not be empty".into());
                }
                Action::Computer(ComputerAction::TapControl { id: id.to_string() })
            } else if let Some(index) = v.get("index").and_then(|x| x.as_f64()) {
                let obs = obs.ok_or("tap_control by index needs a current observation")?;
                if index < 1.0 || index > obs.controls.len() as f64 {
                    return Err(format!(
                        "tap_control index {index} out of range 1..={}",
                        obs.controls.len()
                    ));
                }
                let control = &obs.controls[index as usize - 1];
                Action::Computer(ComputerAction::TapControl { id: control.id.clone() })
            } else {
                return Err("tap_control needs 'id' or 'index'".into());
            }
        }
        "swipe" => Action::Computer(ComputerAction::Swipe {
            x1: req_coord("x1")?,
            y1: req_coord("y1")?,
            x2: req_coord("x2")?,
            y2: req_coord("y2")?,
            duration_ms: opt_u32("duration_ms", 300, 5_000)?,
        }),
        "type_text" => {
            Action::Computer(ComputerAction::TypeText { text: req_str("text", MAX_TEXT_CHARS)? })
        }
        "press_key" => {
            let key = req_str("key", 32)?.to_lowercase();
            const KEYS: &[&str] = &[
                "enter", "delete", "tab", "escape", "space", "backspace", "up", "down",
                "left", "right",
            ];
            if !KEYS.contains(&key.as_str()) {
                return Err(format!("unknown key '{key}' (allowed: {})", KEYS.join(", ")));
            }
            Action::Computer(ComputerAction::PressKey { key })
        }
        "back" => Action::Computer(ComputerAction::Back),
        "home" => Action::Computer(ComputerAction::Home),
        "recents" => Action::Computer(ComputerAction::Recents),
        "open_app" => {
            let package = req_str("package", 200)?;
            if !is_valid_package(&package) {
                return Err(format!("invalid Android package name '{package}'"));
            }
            Action::Computer(ComputerAction::OpenApp { package })
        }
        "wait" => Action::Computer(ComputerAction::Wait {
            ms: opt_u32("ms", 500, MAX_WAIT_MS)?,
        }),
        "browser_navigate" => {
            Action::Browser(BrowserAction::Navigate { url: req_url(v, &kind)? })
        }
        "browser_open_tab" => {
            Action::Browser(BrowserAction::OpenTab { url: req_url(v, &kind)? })
        }
        "browser_click" => {
            Action::Browser(BrowserAction::ClickText { text: req_str("text", 500)? })
        }
        "browser_click_selector" => Action::Browser(BrowserAction::ClickSelector {
            selector: req_str("selector", 500)?,
        }),
        "browser_read" => Action::Browser(BrowserAction::ReadPage),
        "browser_type" => Action::Browser(BrowserAction::TypeInto {
            selector: req_str("selector", 500)?,
            text: req_str("text", MAX_TEXT_CHARS)?,
        }),
        "browser_scroll" => {
            let dy = v
                .get("dy")
                .and_then(|x| x.as_f64())
                .ok_or("browser_scroll missing numeric field 'dy'")?;
            if !(-10_000.0..=10_000.0).contains(&dy) {
                return Err(format!("browser_scroll 'dy' out of range: {dy}"));
            }
            Action::Browser(BrowserAction::Scroll { dy: dy as i32 })
        }
        "browser_tabs" => Action::Browser(BrowserAction::ListTabs),
        "browser_close_tab" => Action::Browser(BrowserAction::CloseTab {
            index: opt_u32("index", 0, 10_000)?,
        }),
        "browser_switch_tab" => Action::Browser(BrowserAction::SwitchTab {
            index: opt_u32("index", 0, 10_000)?,
        }),
        "browser_back" => Action::Browser(BrowserAction::Back),
        "browser_forward" => Action::Browser(BrowserAction::Forward),
        "terminal_exec" => {
            let command = req_str("command", MAX_COMMAND_CHARS)?;
            if command.trim().is_empty() {
                return Err("terminal_exec 'command' must not be empty".into());
            }
            Action::Terminal(TerminalAction::Exec {
                command,
                timeout_ms: opt_u32("timeout_ms", 0, crate::terminal::MAX_TIMEOUT_MS)?,
                cwd: v.get("cwd").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            })
        }
        "terminal_read_file" => {
            Action::Terminal(TerminalAction::ReadFile { path: req_str("path", 1_000)? })
        }
        "terminal_write_file" => Action::Terminal(TerminalAction::WriteFile {
            path: req_str("path", 1_000)?,
            content: req_str("content", 1_000_000)?,
        }),
        "terminal_list_dir" => Action::Terminal(TerminalAction::ListDir {
            path: v.get("path").and_then(|x| x.as_str()).unwrap_or(".").to_string(),
        }),
        "done" => Action::Done {
            summary: v.get("summary").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        },
        _ => unreachable!("allowed_fields already rejected unknown kinds"),
    })
}

fn req_url(v: &Value, kind: &str) -> Result<String, String> {
    let url = v
        .get("url")
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("action '{kind}' missing string field 'url'"))?;
    if url.chars().count() > 2_000 {
        return Err("field 'url' too long".into());
    }
    let lower = url.to_lowercase();
    if !(lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("about:"))
    {
        return Err(format!("url must start with http://, https:// or about: — got '{url}'"));
    }
    Ok(url.to_string())
}

pub fn is_valid_package(package: &str) -> bool {
    // Android package: dot-separated segments, each starting with a
    // letter, then letters/digits/underscore.
    !package.is_empty()
        && package.split('.').all(|seg| {
            !seg.is_empty()
                && seg.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        && package.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fenced_and_prose_wrapped_actions() {
        let a = parse_action("```json\n{\"kind\":\"back\"}\n```", None).unwrap();
        assert_eq!(a, Action::Computer(ComputerAction::Back));
        let a = parse_action("I will tap. {\"kind\":\"tap\",\"x\":0.5,\"y\":0.25} done", None)
            .unwrap();
        assert_eq!(a.kind(), "tap");
    }

    #[test]
    fn rejects_invalid_actions_with_repair_friendly_errors() {
        for (input, needle) in [
            ("{\"kind\":\"tap\",\"x\":1.5,\"y\":0.5}", "0..1"),
            ("{\"kind\":\"tap\",\"x\":0.5}", "'y'"),
            ("{\"kind\":\"fly\"}", "unknown action kind"),
            ("{\"kind\":\"tap\",\"x\":0.5,\"y\":0.5,\"speed\":2}", "unknown field"),
            ("no json here", "no JSON object"),
            ("{\"kind\":\"open_app\",\"package\":\"not a package\"}", "package"),
            ("{\"kind\":\"browser_navigate\",\"url\":\"javascript:alert(1)\"}", "http"),
            ("{\"kind\":\"wait\",\"ms\":999999}", "ms"),
        ] {
            let err = parse_action(input, None).unwrap_err();
            assert!(err.contains(needle), "{input} -> {err} (want '{needle}')");
        }
    }

    #[test]
    fn chunked_decoding() {
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(body).unwrap(), b"hello world");
    }

    #[test]
    fn chat_response_parsing() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\
            {\"choices\":[{\"message\":{\"content\":\"{\\\"kind\\\":\\\"done\\\"}\"}}],\
             \"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}";
        let r = parse_chat_http_response(raw).unwrap();
        assert_eq!(r.content, "{\"kind\":\"done\"}");
        assert_eq!(r.total_tokens(), 120);
        let err = parse_chat_http_response(b"HTTP/1.1 500 Nope\r\n\r\nboom").unwrap_err();
        assert!(err.contains("500"), "{err}");
    }

    #[test]
    fn https_endpoint_rejected_loudly() {
        let err = HttpChatModel::new("https://api.example.com/v1", "m", None).unwrap_err();
        assert!(err.contains("TLS"), "{err}");
        let ok = HttpChatModel::new("http://127.0.0.1:11434/v1", "m", None).unwrap();
        assert_eq!(ok.path, "/v1/chat/completions");
    }
}
