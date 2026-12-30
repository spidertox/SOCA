//! soca-server — localhost HTTP API for SOCA (std-only TcpListener).
//!
//! Endpoints (JSON in/out, flat shapes from `soca_core::json`):
//! ```text
//! GET  /health    -> {"ok":true,...}              (no auth: liveness only)
//! GET  /observe   -> Observation JSON
//! POST /action    -> Action JSON (or {"action": {...}}); policy-checked
//!                    200 executed | 403 denied | 409 needs_approval
//! POST /approve   -> {"approve": true|false} resolves the pending action
//! GET  /session   -> session status (state, mode, steps, pending approval)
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
//! [`Server::new`] drives a [`MockDevice`]; [`Server::with_transport`]
//! accepts any [`Transport`] (e.g. [`soca_core::android::AndroidBridgeTransport`]).
//! When `model_url` and `model_name` are configured, `POST /session/start`
//! spawns the autonomous [`soca_core::session::Agent`] loop on a background
//! thread with approval pausing (`awaiting_approval`) and instant stop.

use soca_core::audit::{AuditLog, AuditRecord, AuditSink};
use soca_core::json::{self, Value};
use soca_core::mock::MockDevice;
use soca_core::planner::{
    parse_action, repair_prompt, step_prompt, system_prompt, ChatMessage, ChatModel, ChatRequest,
    ChatResponse, HistoryEntry, HttpChatModel,
};
use soca_core::policy::{Decision, Policy};
use soca_core::session::{Agent, AgentConfig, Approver, SessionState};
use soca_core::types::{now_ms, Action, ActionResult, Observation};
use soca_core::Transport;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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
    /// Optional OpenAI-compatible HTTP chat endpoint for autonomous sessions.
    pub model_url: Option<String>,
    pub model_name: Option<String>,
    pub model_api_key: Option<String>,
    pub max_steps: u64,
    pub token_budget: u64,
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
            model_url: None,
            model_name: None,
            model_api_key: None,
            max_steps: 50,
            token_budget: 0,
        }
    }

    fn has_model(&self) -> bool {
        self.model_url
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            && self
                .model_name
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub mode: String,  // lite | native
    pub state: String, // idle | running | awaiting_approval | completed | failed | stopped | step_limit_reached | budget_exceeded
    pub task: String,
    pub steps: u64,
    pub started_ms: u64,
    pub summary: String,
    pub error: String,
}

impl Default for SessionInfo {
    fn default() -> Self {
        SessionInfo {
            id: String::new(),
            mode: "lite".into(),
            state: "idle".into(),
            task: String::new(),
            steps: 0,
            started_ms: 0,
            summary: String::new(),
            error: String::new(),
        }
    }
}

enum PendingSource {
    Manual,
    Session(Arc<ApprovalGate>),
}

struct PendingApproval {
    action: Action,
    reason: String,
    package: String,
    source: PendingSource,
}

struct ApprovalGate {
    state: Mutex<Option<bool>>,
    cv: Condvar,
}

impl ApprovalGate {
    fn new() -> Self {
        ApprovalGate {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn wait(&self, stop: &AtomicBool) -> bool {
        let mut guard = self.state.lock().unwrap();
        while guard.is_none() {
            if stop.load(Ordering::SeqCst) {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, Duration::from_millis(100))
                .unwrap();
            guard = next;
        }
        guard.unwrap_or(false)
    }

    fn resolve(&self, approved: bool) {
        let mut guard = self.state.lock().unwrap();
        *guard = Some(approved);
        self.cv.notify_all();
    }
}

struct RateLimiter {
    limit_per_min: u32,
    windows: HashMap<IpAddr, (Instant, u32)>,
}

impl RateLimiter {
    fn new(limit_per_min: u32) -> Self {
        RateLimiter {
            limit_per_min,
            windows: HashMap::new(),
        }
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
    policy: Policy,
    session: SessionInfo,
    pending: Option<PendingApproval>,
    session_stop: Option<Arc<AtomicBool>>,
    session_gate: Option<Arc<ApprovalGate>>,
    session_worker_active: bool,
    rate: RateLimiter,
}

pub struct Server {
    config: ServerConfig,
    /// Separate lock from `inner` so long-running `observe()`/`execute()`
    /// never block `/health`, `/session`, or `/session/stop`.
    device: Arc<Mutex<Box<dyn Transport + Send>>>,
    audit: Option<Arc<Mutex<AuditLog>>>,
    inner: Mutex<Inner>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    fn json(status: u16, value: Value) -> Self {
        Response {
            status,
            body: value.encode(),
        }
    }
    fn error(status: u16, message: &str) -> Self {
        Self::json(
            status,
            json::obj(vec![("ok", Value::Bool(false)), ("error", json::s(message))]),
        )
    }
}

struct SharedTransport {
    device: Arc<Mutex<Box<dyn Transport + Send>>>,
    server: Arc<Server>,
    session_id: String,
    stop: Arc<AtomicBool>,
}

impl Transport for SharedTransport {
    fn observe(&mut self) -> Result<Observation, String> {
        if self.stop.load(Ordering::SeqCst) {
            return Err("session stopped".into());
        }
        self.device.lock().unwrap().observe()
    }

    fn execute(&mut self, action: &Action) -> Result<ActionResult, String> {
        if self.stop.load(Ordering::SeqCst) {
            return Err("session stopped".into());
        }
        let result = self.device.lock().unwrap().execute(action);
        let mut inner = self.server.inner.lock().unwrap();
        if inner.session.id == self.session_id {
            inner.session.steps += 1;
        }
        result
    }
}

struct SharedAudit(Arc<Mutex<AuditLog>>);

impl AuditSink for SharedAudit {
    fn record(&mut self, rec: &AuditRecord) -> Result<(), String> {
        self.0.lock().unwrap().record(rec)
    }
}

struct StoppableModel {
    inner: HttpChatModel,
    stop: Arc<AtomicBool>,
}

impl ChatModel for StoppableModel {
    fn complete(&mut self, request: &ChatRequest) -> Result<ChatResponse, String> {
        if self.stop.load(Ordering::SeqCst) {
            return Err("session stopped".into());
        }
        self.inner.complete(request)
    }

    fn model_name(&self) -> &str {
        self.inner.model_name()
    }
}

struct ServerApprover {
    server: Arc<Server>,
    session_id: String,
    stop: Arc<AtomicBool>,
}

impl Approver for ServerApprover {
    fn approve(&mut self, action: &Action, reason: &str) -> bool {
        if self.stop.load(Ordering::SeqCst) {
            return false;
        }
        let gate = Arc::new(ApprovalGate::new());
        {
            let mut inner = self.server.inner.lock().unwrap();
            if inner.session.id != self.session_id || self.stop.load(Ordering::SeqCst) {
                return false;
            }
            inner.session.state = "awaiting_approval".into();
            inner.session_gate = Some(gate.clone());
            inner.pending = Some(PendingApproval {
                action: action.clone(),
                reason: reason.to_string(),
                package: String::new(),
                source: PendingSource::Session(gate.clone()),
            });
        }
        let approved = gate.wait(&self.stop);
        let mut inner = self.server.inner.lock().unwrap();
        inner.session_gate = None;
        if inner.session.id == self.session_id && inner.session.state == "awaiting_approval" {
            inner.session.state = if self.stop.load(Ordering::SeqCst) {
                "stopped".into()
            } else {
                "running".into()
            };
        }
        approved && !self.stop.load(Ordering::SeqCst)
    }
}

impl Server {
    pub fn new(config: ServerConfig) -> Result<Arc<Self>, String> {
        let device = MockDevice::with_sandbox(config.sandbox_dir.clone());
        let sandbox = device.sandbox().to_path_buf();
        let mut server_config = config;
        server_config.sandbox_dir = sandbox;
        Self::with_transport(server_config, Box::new(device))
    }

    pub fn with_transport(
        config: ServerConfig,
        transport: Box<dyn Transport + Send>,
    ) -> Result<Arc<Self>, String> {
        let mut policy = if config.strict_mode {
            Policy::strict()
        } else {
            Policy::default()
        };
        policy.user_allowed = config.allowlist.clone();
        policy.sandbox_root = Some(config.sandbox_dir.clone());
        let audit = match &config.audit_path {
            Some(path) => Some(Arc::new(Mutex::new(AuditLog::open(path)?))),
            None => None,
        };
        let initial_mode = if config.has_model() { "native" } else { "lite" };
        Ok(Arc::new(Server {
            device: Arc::new(Mutex::new(transport)),
            audit,
            inner: Mutex::new(Inner {
                policy,
                session: SessionInfo {
                    mode: initial_mode.into(),
                    ..SessionInfo::default()
                },
                pending: None,
                session_stop: None,
                session_gate: None,
                session_worker_active: false,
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

    fn handle_connection(self: &Arc<Self>, mut stream: TcpStream) {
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
        self: &Arc<Self>,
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
            ("POST", "/plan") => self.plan(body),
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
        match self.device.lock().unwrap().observe() {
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
        let obs = match self.device.lock().unwrap().observe() {
            Ok(o) => o,
            Err(e) => return Response::error(500, &e),
        };
        // Strict validation too: a wire peer gets the same range
        // checks as the LLM (coords 0..1, known fields, ...).
        if let Err(e) = soca_core::planner::validate_action_value(&action_value, Some(&obs)) {
            return Response::error(400, &e);
        }
        let (decision, session_id, steps) = {
            let inner = self.inner.lock().unwrap();
            let d = inner.policy.check_with_observation(&obs, &action);
            (d, inner.session.id.clone(), inner.session.steps)
        };
        match decision {
            Decision::Allow => {
                let result = self.execute_and_audit(
                    &session_id,
                    steps,
                    &obs.package,
                    &action,
                    &Decision::Allow,
                );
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
                self.audit_log(
                    &session_id,
                    steps,
                    &obs.package,
                    &action,
                    &Decision::Deny(reason.clone()),
                    None,
                );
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
                self.audit_log(
                    &session_id,
                    steps,
                    &obs.package,
                    &action,
                    &Decision::NeedsApproval(reason.clone()),
                    None,
                );
                let mut inner = self.inner.lock().unwrap();
                inner.pending = Some(PendingApproval {
                    action: action.clone(),
                    reason: reason.clone(),
                    package: obs.package.clone(),
                    source: PendingSource::Manual,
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

    /// Proposal + policy check only (does NOT execute). Used by KSHANA
    /// or external loops calling the Rust planner with the server's
    /// startup-configured model route.
    fn plan(&self, body: &[u8]) -> Response {
        if !self.config.has_model() {
            return Response::error(503, "model not configured (set --model-url and --model)");
        }
        let text = match std::str::from_utf8(body) {
            Ok(t) => t,
            Err(_) => return Response::error(400, "body must be UTF-8 JSON"),
        };
        let value = match json::parse(text) {
            Ok(v) => v,
            Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
        };
        let task = value
            .get("task")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if task.is_empty() {
            return Response::error(400, "plan request requires non-empty 'task'");
        }
        let obs = if let Some(obs_val) = value.get("observation") {
            match json::observation_from_value(obs_val) {
                Ok(o) => o,
                Err(e) => return Response::error(400, &format!("invalid observation: {e}")),
            }
        } else {
            match self.device.lock().unwrap().observe() {
                Ok(o) => o,
                Err(e) => return Response::error(500, &e),
            }
        };
        let step = value
            .get("step")
            .and_then(|v| v.as_f64())
            .map(|n| n.max(1.0) as u64)
            .unwrap_or(1);
        let max_steps = value
            .get("max_steps")
            .and_then(|v| v.as_f64())
            .map(|n| n.max(1.0) as u64)
            .unwrap_or(self.config.max_steps.max(1));
        let mut history = Vec::new();
        if let Some(items) = value.get("history").and_then(|v| v.as_arr()) {
            for item in items {
                let hstep = item.get("step").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
                let action_json = item
                    .get("action")
                    .map(|v| match v {
                        Value::Str(s) => s.clone(),
                        other => other.encode(),
                    })
                    .unwrap_or_default();
                let outcome = item
                    .get("outcome")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                history.push(HistoryEntry {
                    step: hstep,
                    action_json,
                    outcome,
                });
            }
        }

        let model_url = self.config.model_url.clone().unwrap_or_default();
        let model_name = self.config.model_name.clone().unwrap_or_default();
        let mut model = match HttpChatModel::new(
            &model_url,
            &model_name,
            self.config.model_api_key.clone(),
        ) {
            Ok(m) => m,
            Err(e) => return Response::error(400, &e),
        };

        let user = step_prompt(&task, step, max_steps, &obs, &history);
        let mut messages = vec![ChatMessage::system(system_prompt()), ChatMessage::user(user)];
        let mut prompt_tokens = 0u64;
        let mut completion_tokens = 0u64;
        let max_repairs = 2u32;
        let mut repairs = 0u32;
        let action = loop {
            let req = ChatRequest {
                model: model.model_name().to_string(),
                messages: messages.clone(),
                temperature: 0.2,
                max_tokens: 1024,
            };
            let resp = match model.complete(&req) {
                Ok(r) => r,
                Err(e) => return Response::error(502, &format!("model error: {e}")),
            };
            prompt_tokens += resp.prompt_tokens;
            completion_tokens += resp.completion_tokens;
            match parse_action(&resp.content, Some(&obs)) {
                Ok(a) => break a,
                Err(err) => {
                    if repairs >= max_repairs {
                        return Response::error(
                            502,
                            &format!("model produced invalid action after {max_repairs} repairs: {err}"),
                        );
                    }
                    repairs += 1;
                    messages.push(ChatMessage::assistant(resp.content));
                    messages.push(ChatMessage::user(repair_prompt("invalid action", &err)));
                }
            }
        };

        let decision = {
            let inner = self.inner.lock().unwrap();
            inner.policy.check_with_observation(&obs, &action)
        };
        let action_value = json::action_to_value(&action);
        let action_json = action_value.encode();
        Response::json(
            200,
            json::obj(vec![
                ("ok", Value::Bool(true)),
                ("action", action_value),
                ("action_json", json::s(&action_json)),
                ("decision", json::s(decision.name())),
                ("reason", json::s(decision.reason())),
                (
                    "tokens",
                    json::obj(vec![
                        ("prompt", Value::Num(prompt_tokens as f64)),
                        ("completion", Value::Num(completion_tokens as f64)),
                    ]),
                ),
            ]),
        )
    }

    fn approve(&self, body: &[u8]) -> Response {
        let text = std::str::from_utf8(body).unwrap_or("");
        let approved = json::parse(text)
            .ok()
            .and_then(|v| v.get("approve").and_then(|a| a.as_bool()))
            .unwrap_or(true);
        let (pending, session_id, steps) = {
            let mut inner = self.inner.lock().unwrap();
            let Some(p) = inner.pending.take() else {
                return Response::error(409, "no pending approval");
            };
            (p, inner.session.id.clone(), inner.session.steps)
        };
        if !approved {
            if let PendingSource::Session(gate) = &pending.source {
                gate.resolve(false);
            } else {
                self.audit_log(
                    &session_id,
                    steps,
                    &pending.package,
                    &pending.action,
                    &Decision::NeedsApproval(pending.reason.clone()),
                    None,
                );
            }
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
        let obs = match self.device.lock().unwrap().observe() {
            Ok(o) => o,
            Err(e) => {
                if let PendingSource::Session(gate) = &pending.source {
                    gate.resolve(false);
                }
                return Response::error(500, &e);
            }
        };
        let denied = {
            let inner = self.inner.lock().unwrap();
            match inner.policy.check_with_observation(&obs, &pending.action) {
                Decision::Deny(reason) => Some(reason),
                _ => None,
            }
        };
        if let Some(reason) = denied {
            if let PendingSource::Session(gate) = &pending.source {
                gate.resolve(false);
            }
            self.audit_log(
                &session_id,
                steps,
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
        match pending.source {
            PendingSource::Session(gate) => {
                gate.resolve(true);
                Response::json(
                    200,
                    json::obj(vec![
                        ("ok", Value::Bool(true)),
                        ("decision", json::s("approved")),
                        ("queued", Value::Bool(true)),
                    ]),
                )
            }
            PendingSource::Manual => {
                let decision = Decision::NeedsApproval(pending.reason.clone());
                let result = self.execute_and_audit(
                    &session_id,
                    steps,
                    &obs.package,
                    &pending.action,
                    &decision,
                );
                Response::json(
                    200,
                    json::obj(vec![
                        ("ok", Value::Bool(result.ok)),
                        ("decision", json::s("approved")),
                        ("result", json::result_to_value(&result)),
                    ]),
                )
            }
        }
    }

    fn session_status(&self) -> Response {
        let inner = self.inner.lock().unwrap();
        Response::json(200, session_value(&inner.session, inner.pending.as_ref()))
    }

    fn session_command(self: &Arc<Self>, body: &[u8]) -> Response {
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

    fn session_start(self: &Arc<Self>, body: &[u8]) -> Response {
        let text = std::str::from_utf8(body).unwrap_or("");
        let task = json::parse(text)
            .ok()
            .and_then(|v| v.get("task").and_then(|t| t.as_str()).map(|t| t.to_string()))
            .unwrap_or_default();

        if !self.config.has_model() {
            let mut inner = self.inner.lock().unwrap();
            inner.session = SessionInfo {
                id: format!("soca-{}-{}", now_ms(), std::process::id()),
                mode: "lite".into(),
                state: "running".into(),
                task,
                steps: 0,
                started_ms: now_ms(),
                summary: String::new(),
                error: String::new(),
            };
            inner.pending = None;
            return Response::json(200, session_value(&inner.session, None));
        }

        let model_url = self.config.model_url.clone().unwrap_or_default();
        let model_name = self.config.model_name.clone().unwrap_or_default();
        let http_model = match HttpChatModel::new(
            &model_url,
            &model_name,
            self.config.model_api_key.clone(),
        ) {
            Ok(m) => m,
            Err(e) => return Response::error(400, &e),
        };

        let stop = Arc::new(AtomicBool::new(false));
        let (session_id, policy, snapshot) = {
            let mut inner = self.inner.lock().unwrap();
            if inner.session_worker_active {
                return Response::error(409, "session already running");
            }
            let id = format!("soca-{}-{}", now_ms(), std::process::id());
            inner.session = SessionInfo {
                id: id.clone(),
                mode: "native".into(),
                state: "running".into(),
                task: task.clone(),
                steps: 0,
                started_ms: now_ms(),
                summary: String::new(),
                error: String::new(),
            };
            inner.pending = None;
            inner.session_stop = Some(stop.clone());
            inner.session_gate = None;
            inner.session_worker_active = true;
            (
                id,
                inner.policy.clone(),
                session_value(&inner.session, None),
            )
        };

        let server = self.clone();
        let max_steps = self.config.max_steps.max(1);
        let token_budget = self.config.token_budget;
        let audit_opt = self.audit.clone();
        let device = self.device.clone();

        std::thread::spawn(move || {
            let transport = SharedTransport {
                device,
                server: server.clone(),
                session_id: session_id.clone(),
                stop: stop.clone(),
            };
            let model = StoppableModel {
                inner: http_model,
                stop: stop.clone(),
            };
            let mut agent_cfg = AgentConfig::default();
            agent_cfg.max_steps = max_steps;
            agent_cfg.token_budget = token_budget;
            let mut agent = Agent::new(transport, model, policy, agent_cfg);
            agent.session_id = session_id.clone();
            if let Some(audit) = audit_opt {
                agent = agent.with_audit(Box::new(SharedAudit(audit)));
            }
            let mut approver = ServerApprover {
                server: server.clone(),
                session_id: session_id.clone(),
                stop: stop.clone(),
            };
            let final_state = agent.run(&task, &mut approver);

            let mut inner = server.inner.lock().unwrap();
            inner.session_worker_active = false;
            inner.session_stop = None;
            inner.session_gate = None;
            inner.pending = None;
            if inner.session.id == session_id {
                inner.session.steps = agent.step;
                if stop.load(Ordering::SeqCst) || inner.session.state == "stopped" {
                    inner.session.state = "stopped".into();
                } else {
                    match final_state {
                        SessionState::Completed { summary } => {
                            inner.session.state = "completed".into();
                            inner.session.summary = summary;
                        }
                        SessionState::Failed { reason } => {
                            inner.session.state = "failed".into();
                            inner.session.error = reason;
                        }
                        other => {
                            inner.session.state = other.name().into();
                        }
                    }
                }
            }
        });

        Response::json(200, snapshot)
    }

    fn session_stop(&self) -> Response {
        let mut inner = self.inner.lock().unwrap();
        if let Some(stop) = &inner.session_stop {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(gate) = &inner.session_gate {
            gate.resolve(false);
        }
        inner.session.state = "stopped".into();
        inner.pending = None;
        Response::json(200, session_value(&inner.session, None))
    }

    fn audit_log(
        &self,
        session_id: &str,
        step: u64,
        package: &str,
        action: &Action,
        decision: &Decision,
        result: Option<&ActionResult>,
    ) {
        if let Some(audit) = &self.audit {
            let rec = AuditRecord {
                seq: 0,
                timestamp_ms: 0,
                session_id: session_id.to_string(),
                step,
                package: package.to_string(),
                action: action.clone(),
                decision: decision.clone(),
                result: result.cloned(),
            };
            let _ = audit.lock().unwrap().record(&rec);
        }
    }

    fn execute_and_audit(
        &self,
        session_id: &str,
        step: u64,
        package: &str,
        action: &Action,
        decision: &Decision,
    ) -> ActionResult {
        let result = match self.device.lock().unwrap().execute(action) {
            Ok(r) => r,
            Err(e) => ActionResult::fail(format!("transport error: {e}")),
        };
        let next_step = {
            let mut inner = self.inner.lock().unwrap();
            inner.session.steps += 1;
            inner.session.steps
        };
        let _ = step;
        self.audit_log(session_id, next_step, package, action, decision, Some(&result));
        result
    }
}

fn session_value(session: &SessionInfo, pending: Option<&PendingApproval>) -> Value {
    let mut pairs = vec![
        ("ok", Value::Bool(true)),
        ("session_id", json::s(&session.id)),
        ("mode", json::s(&session.mode)),
        ("state", json::s(&session.state)),
        ("task", json::s(&session.task)),
        ("steps", Value::Num(session.steps as f64)),
        ("started_ms", Value::Num(session.started_ms as f64)),
        ("pending_approval", Value::Bool(pending.is_some())),
    ];
    if !session.summary.is_empty() {
        pairs.push(("summary", json::s(&session.summary)));
    }
    if !session.error.is_empty() {
        pairs.push(("error", json::s(&session.error)));
    }
    if let Some(p) = pending {
        pairs.push(("pending_reason", json::s(&p.reason)));
        pairs.push(("pending_action", json::action_to_value(&p.action)));
    }
    json::obj(pairs)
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
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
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
