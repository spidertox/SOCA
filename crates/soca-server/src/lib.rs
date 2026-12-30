//! soca-server — localhost HTTP API for SOCA (std-only TcpListener).
//!
//! Endpoints (JSON in/out, flat shapes from `soca_core::json`):
//! ```text
//! GET  /health    -> {"ok":true,...}              (no auth: liveness only)
//! GET  /observe   -> Observation JSON
//! POST /action    -> Action JSON (or {"action": {...}}); policy-checked
//!                    200 executed | 403 denied | 409 needs_approval
//! POST /approve   -> {"approve": true|false} resolves the pending action
//! GET  /session   -> session status
//! POST /session   -> {"command":"start","task":"..."} | {"command":"stop"}
//!                    (aliases: POST /session/start, POST /session/stop)
//! ```
//! Security posture:
//! * Binds `127.0.0.1` only — never a routable interface.
//! * Every endpoint except `/health` needs the token, via
//!   `X-SOCA-Token: <token>` or `Authorization: Bearer <token>`,
//!   compared in constant time. Token comes from `SOCA_TOKEN` or is
//!   generated from `/dev/urandom` and printed once at startup.
//! * Per-IP rate limit (requests/minute) and a request-size cap
//!   (413) bound abuse from other local processes.
//! * Every action + decision + result is audit-logged (JSONL).
//!
//! The server drives a [`MockDevice`] by default; on the phone the
//! Android transport is swapped in behind the same `Transport` trait.

use soca_core::audit::{AuditLog, AuditRecord, AuditSink};
use soca_core::json::{self, Value};
use soca_core::mock::MockDevice;
use soca_core::policy::{Decision, Policy};
use soca_core::types::{now_ms, Action};
use soca_core::Transport;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 8765;
pub const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 600;
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Port on 127.0.0.1. 0 = ephemeral (tests).
    pub port: u16,
    pub token: String,
    pub rate_limit_per_min: u32,
    pub max_body_bytes: usize,
    pub sandbox_dir: PathBuf,
    pub audit_path: Option<PathBuf>,
    pub strict_mode: bool,
    pub allowlist: Vec<String>,
}

impl ServerConfig {
    pub fn new(token: String, sandbox_dir: PathBuf) -> Self {
        ServerConfig {
            port: DEFAULT_PORT,
            token,
            rate_limit_per_min: DEFAULT_RATE_LIMIT_PER_MIN,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            sandbox_dir,
            audit_path: None,
            strict_mode: false,
            allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub state: String, // idle | running | stopped
    pub task: String,
    pub steps: u64,
    pub started_ms: u64,
}

impl Default for SessionInfo {
    fn default() -> Self {
        SessionInfo {
            id: String::new(),
            state: "idle".into(),
            task: String::new(),
            steps: 0,
            started_ms: 0,
        }
    }
}

struct PendingApproval {
    action: Action,
    reason: String,
    package: String,
}

struct RateLimiter {
    limit_per_min: u32,
    windows: HashMap<IpAddr, (Instant, u32)>,
}

impl RateLimiter {
    fn new(limit_per_min: u32) -> Self {
        RateLimiter { limit_per_min, windows: HashMap::new() }
    }
    /// Fixed one-minute window per client IP. Returns false when the
    /// caller is over the limit. Limit 0 disables rate limiting.
    fn allow(&mut self, ip: IpAddr) -> bool {
        if self.limit_per_min == 0 {
            return true;
        }
        let now = Instant::now();
        let entry = self.windows.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.limit_per_min
    }
}

struct Inner {
    device: MockDevice,
    policy: Policy,
    session: SessionInfo,
    pending: Option<PendingApproval>,
    audit: Option<AuditLog>,
    rate: RateLimiter,
}

pub struct Server {
    config: ServerConfig,
    inner: Mutex<Inner>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    fn json(status: u16, value: Value) -> Self {
        Response { status, body: value.encode() }
    }
    fn error(status: u16, message: &str) -> Self {
        Self::json(
            status,
            json::obj(vec![("ok", Value::Bool(false)), ("error", json::s(message))]),
        )
    }
}

impl Server {
    pub fn new(config: ServerConfig) -> Result<Arc<Self>, String> {
        let device = MockDevice::with_sandbox(config.sandbox_dir.clone());
        let mut policy = if config.strict_mode {
            Policy::strict()
        } else {
            Policy::default()
        };
        policy.user_allowed = config.allowlist.clone();
        policy.sandbox_root = Some(device.sandbox().to_path_buf());
        let audit = match &config.audit_path {
            Some(path) => Some(AuditLog::open(path)?),
            None => None,
        };
        Ok(Arc::new(Server {
            inner: Mutex::new(Inner {
                device,
                policy,
                session: SessionInfo::default(),
                pending: None,
                audit,
                rate: RateLimiter::new(config.rate_limit_per_min),
            }),
            config,
        }))
    }

    pub fn token(&self) -> &str {
        &self.config.token
    }

    /// Bind 127.0.0.1:<port> and serve forever (thread per conn).
    pub fn serve(self: &Arc<Self>) -> Result<(), String> {
        let listener = self.bind()?;
        self.serve_listener(listener)
    }

    pub fn bind(&self) -> Result<TcpListener, String> {
        TcpListener::bind(("127.0.0.1", self.config.port))
            .map_err(|e| format!("bind 127.0.0.1:{}: {e}", self.config.port))
    }

    pub fn serve_listener(self: &Arc<Self>, listener: TcpListener) -> Result<(), String> {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let server = self.clone();
                    std::thread::spawn(move || server.handle_connection(stream));
                }
                Err(_) => continue,
            }
        }
        Ok(())
    }

    fn handle_connection(&self, mut stream: TcpStream) {
        let peer = stream
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
        let response = match read_request(&mut stream, self.config.max_body_bytes) {
            Ok(req) => self.handle(&req.method, &req.path, &req.headers, &req.body, peer),
            Err(resp) => resp,
        };
        let reason = status_reason(response.status);
        let http = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            response.status,
            reason,
            response.body.len(),
            response.body
        );
        let _ = stream.write_all(http.as_bytes());
        let _ = stream.flush();
    }

    /// Route one request. Split from socket handling so tests can
    /// drive it directly as well as over real TCP.
    pub fn handle(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        peer: IpAddr,
    ) -> Response {
        let path = path.split('?').next().unwrap_or(path);
        // Rate limit first (even /health): a local flood should not
        // be able to spin the server.
        {
            let mut inner = self.inner.lock().unwrap();
            if !inner.rate.allow(peer) {
                return Response::error(429, "rate limit exceeded");
            }
        }
        if body.len() > self.config.max_body_bytes {
            return Response::error(413, "request body too large");
        }
        if path == "/health" {
            if method != "GET" {
                return Response::error(405, "method not allowed");
            }
            let inner = self.inner.lock().unwrap();
            return Response::json(
                200,
                json::obj(vec![
                    ("ok", Value::Bool(true)),
                    ("service", json::s("soca-server")),
                    ("version", json::s(env!("CARGO_PKG_VERSION"))),
                    ("session_state", json::s(&inner.session.state)),
                ]),
            );
        }
        if !self.authorized(headers) {
            return Response::error(401, "missing or invalid token");
        }
        match (method, path) {
            ("GET", "/observe") => self.observe(),
            ("POST", "/action") => self.action(body),
            ("POST", "/approve") => self.approve(body),
            ("GET", "/session") => self.session_status(),
            ("POST", "/session") => self.session_command(body),
            ("POST", "/session/start") => self.session_start(body),
            ("POST", "/session/stop") => self.session_stop(),
            _ => {
                if matches!(path, "/observe" | "/action" | "/approve" | "/session") {
                    Response::error(405, "method not allowed")
                } else {
                    Response::error(404, "not found")
                }
            }
        }
    }

    fn authorized(&self, headers: &[(String, String)]) -> bool {
        for (name, value) in headers {
            let name = name.to_lowercase();
            let candidate = if name == "x-soca-token" {
                Some(value.trim())
            } else if name == "authorization" {
                value.trim().strip_prefix("Bearer ").map(|v| v.trim())
            } else {
                None
            };
            if let Some(candidate) = candidate {
                if constant_time_eq(candidate.as_bytes(), self.config.token.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }

    fn observe(&self) -> Response {
        let mut inner = self.inner.lock().unwrap();
        match inner.device.observe() {
            Ok(obs) => Response::json(200, json::observation_to_value(&obs)),
            Err(e) => Response::error(500, &e),
        }
    }

    fn action(&self, body: &[u8]) -> Response {
        let text = match std::str::from_utf8(body) {
            Ok(t) => t,
            Err(_) => return Response::error(400, "body must be UTF-8 JSON"),
        };
        let value = match json::parse(text) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
        };
        // Accept a bare action or {"action": {...}}.
        let action_value = value.get("action").cloned().unwrap_or(value);
        let action = match json::action_from_value(&action_value) {
            Ok(a) => a,
            Err(e) => return Response::error(400, &e),
        };
        // Strict validation too: a wire peer gets the same range
        // checks as the LLM (coords 0..1, known fields, ...).
        let mut inner = self.inner.lock().unwrap();
        let obs = match inner.device.observe() {
            Ok(o) => o,
            Err(e) => return Response::error(500, &e),
        };
        if let Err(e) = soca_core::planner::validate_action_value(&action_value, Some(&obs)) {
            return Response::error(400, &e);
        }
        let decision = inner.policy.check_with_observation(&obs, &action);
        match decision {
            Decision::Allow => {
                let result = execute_and_audit(&mut inner, &obs.package, &action, &Decision::Allow);
                Response::json(
                    200,
                    json::obj(vec![
                        ("ok", Value::Bool(result.ok)),
                        ("decision", json::s("allow")),
                        ("result", json::result_to_value(&result)),
                    ]),
                )
            }
            Decision::Deny(reason) => {
                audit(&mut inner, &obs.package, &action, &Decision::Deny(reason.clone()), None);
                Response::json(
                    403,
                    json::obj(vec![
                        ("ok", Value::Bool(false)),
                        ("decision", json::s("deny")),
                        ("error", json::s(&reason)),
                    ]),
                )
            }
            Decision::NeedsApproval(reason) => {
                audit(
                    &mut inner,
                    &obs.package,
                    &action,
                    &Decision::NeedsApproval(reason.clone()),
                    None,
                );
                inner.pending = Some(PendingApproval {
                    action: action.clone(),
                    reason: reason.clone(),
                    package: obs.package.clone(),
                });
                Response::json(
                    409,
                    json::obj(vec![
                        ("ok", Value::Bool(false)),
                        ("decision", json::s("needs_approval")),
                        ("reason", json::s(&reason)),
                        ("action", json::action_to_value(&action)),
                    ]),
                )
            }
        }
    }

    fn approve(&self, body: &[u8]) -> Response {
        let text = std::str::from_utf8(body).unwrap_or("");
        let approved = json::parse(text)
            .ok()
            .and_then(|v| v.get("approve").and_then(|a| a.as_bool()))
            .unwrap_or(true);
        let mut inner = self.inner.lock().unwrap();
        let Some(pending) = inner.pending.take() else {
            return Response::error(409, "no pending approval");
        };
        if !approved {
            audit(
                &mut inner,
                &pending.package,
                &pending.action,
                &Decision::NeedsApproval(pending.reason.clone()),
                None,
            );
            return Response::json(
                200,
                json::obj(vec![
                    ("ok", Value::Bool(true)),
                    ("decision", json::s("declined")),
                    ("reason", json::s(&pending.reason)),
                ]),
            );
        }
        // Re-check policy at approval time: the screen may have
        // changed into a blocked app since the action was queued.
        let obs = match inner.device.observe() {
            Ok(o) => o,
            Err(e) => return Response::error(500, &e),
        };
        if let Decision::Deny(reason) =
            inner.policy.check_with_observation(&obs, &pending.action)
        {
            audit(
                &mut inner,
                &obs.package,
                &pending.action,
                &Decision::Deny(reason.clone()),
                None,
            );
            return Response::json(
                403,
                json::obj(vec![
                    ("ok", Value::Bool(false)),
                    ("decision", json::s("deny")),
                    ("error", json::s(&reason)),
                ]),
            );
        }
        let decision = Decision::NeedsApproval(pending.reason.clone());
        let result = execute_and_audit(&mut inner, &obs.package, &pending.action, &decision);
        Response::json(
            200,
            json::obj(vec![
                ("ok", Value::Bool(result.ok)),
                ("decision", json::s("approved")),
                ("result", json::result_to_value(&result)),
            ]),
        )
    }

    fn session_status(&self) -> Response {
        let inner = self.inner.lock().unwrap();
        Response::json(200, session_value(&inner.session, inner.pending.is_some()))
    }

    fn session_command(&self, body: &[u8]) -> Response {
        let text = std::str::from_utf8(body).unwrap_or("");
        let value = json::parse(text).unwrap_or(Value::Null);
        let command = value
            .get("command")
            .and_then(|c| c.as_str())
            .or_else(|| value.get("action").and_then(|c| c.as_str()))
            .unwrap_or("");
        match command {
            "start" => self.session_start(body),
            "stop" => self.session_stop(),
            _ => Response::error(400, "session command must be 'start' or 'stop'"),
        }
    }

    fn session_start(&self, body: &[u8]) -> Response {
        let text = std::str::from_utf8(body).unwrap_or("");
        let task = json::parse(text)
            .ok()
            .and_then(|v| v.get("task").and_then(|t| t.as_str()).map(|t| t.to_string()))
            .unwrap_or_default();
        let mut inner = self.inner.lock().unwrap();
        inner.session = SessionInfo {
            id: format!("soca-{}-{}", now_ms(), std::process::id()),
            state: "running".into(),
            task,
            steps: 0,
            started_ms: now_ms(),
        };
        inner.pending = None;
        Response::json(200, session_value(&inner.session, false))
    }

    fn session_stop(&self) -> Response {
        let mut inner = self.inner.lock().unwrap();
        inner.session.state = "stopped".into();
        inner.pending = None;
        Response::json(200, session_value(&inner.session, false))
    }
}

fn session_value(session: &SessionInfo, pending_approval: bool) -> Value {
    json::obj(vec![
        ("ok", Value::Bool(true)),
        ("session_id", json::s(&session.id)),
        ("state", json::s(&session.state)),
        ("task", json::s(&session.task)),
        ("steps", Value::Num(session.steps as f64)),
        ("started_ms", Value::Num(session.started_ms as f64)),
        ("pending_approval", Value::Bool(pending_approval)),
    ])
}

fn audit(
    inner: &mut Inner,
    package: &str,
    action: &Action,
    decision: &Decision,
    result: Option<&soca_core::ActionResult>,
) {
    if let Some(log) = &mut inner.audit {
        let rec = AuditRecord {
            seq: 0,
            timestamp_ms: 0,
            session_id: inner.session.id.clone(),
            step: inner.session.steps,
            package: package.to_string(),
            action: action.clone(),
            decision: decision.clone(),
            result: result.cloned(),
        };
        let _ = log.record(&rec);
    }
}

fn execute_and_audit(
    inner: &mut Inner,
    package: &str,
    action: &Action,
    decision: &Decision,
) -> soca_core::ActionResult {
    let result = match inner.device.execute(action) {
        Ok(r) => r,
        Err(e) => soca_core::ActionResult::fail(format!("transport error: {e}")),
    };
    inner.session.steps += 1;
    audit(inner, package, action, decision, Some(&result));
    result
}

/// Constant-time byte comparison: work depends only on the longer
/// length, never on where the first difference is.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u32;
    let max = a.len().max(b.len());
    for i in 0..max {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as u32;
    }
    diff == 0
}

/// Generate a session token from /dev/urandom (Linux/Android).
/// Falls back to a time+pid mix only where urandom is unavailable —
/// that fallback is *not* cryptographic and says so in the log line
/// printed by main when it happens.
pub fn generate_token() -> (String, bool) {
    let mut bytes = [0u8; 24];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)) {
        Ok(()) => (bytes.iter().map(|b| format!("{b:02x}")).collect(), true),
        Err(_) => {
            let seed = now_ms() ^ ((std::process::id() as u64) << 32);
            let mut out = String::new();
            let mut x = seed | 1;
            for _ in 0..24 {
                // xorshift64 — fallback only, see doc comment.
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                out.push_str(&format!("{:02x}", (x & 0xFF) as u8));
            }
            (out, false)
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    }
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Read one HTTP/1.1 request. Enforces the body cap from
/// Content-Length before reading (413) and a header cap.
fn read_request(stream: &mut TcpStream, max_body: usize) -> Result<HttpRequest, Response> {
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 64 * 1024 {
            return Err(Response::error(413, "request headers too large"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Response::error(400, "connection closed before request")),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(Response::error(400, &format!("read request: {e}"))),
        }
    };
    let header_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let path = parts.next().unwrap_or("/").to_string();
    if method.is_empty() {
        return Err(Response::error(400, "bad request line"));
    }
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_string();
            let value = value.trim().to_string();
            if name.to_lowercase() == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.push((name, value));
        }
    }
    if content_length > max_body {
        return Err(Response::error(413, "request body too large"));
    }
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(Response::error(400, &format!("read body: {e}"))),
        }
        if body.len() > max_body {
            return Err(Response::error(413, "request body too large"));
        }
    }
    body.truncate(content_length);
    Ok(HttpRequest { method, path, headers, body })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(!constant_time_eq(b"", b"x"));
    }

    #[test]
    fn generated_token_shape() {
        let (token, strong) = generate_token();
        assert_eq!(token.len(), 48);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        let _ = strong;
    }
}
