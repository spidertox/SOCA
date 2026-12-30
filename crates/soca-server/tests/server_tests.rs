//! Server integration tests over real TCP on an ephemeral port:
//! auth (401/200), policy status codes (403/409), approve flow,
//! session lifecycle, rate limit, body-size cap.

use soca_server::{Server, ServerConfig};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "soca-server-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TestServer {
    port: u16,
    token: String,
    _server: Arc<Server>,
    sandbox: PathBuf,
}

fn start(tag: &str, rate_limit: u32, max_body: usize) -> TestServer {
    let sandbox = temp_dir(tag);
    let mut config = ServerConfig::new("test-token-123".into(), sandbox.clone());
    config.port = 0; // ephemeral
    config.rate_limit_per_min = rate_limit;
    config.max_body_bytes = max_body;
    config.audit_path = Some(sandbox.join("audit.jsonl"));
    let server = Server::new(config).unwrap();
    let listener = server.bind().unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = server.clone();
    std::thread::spawn(move || {
        let _ = serving.serve_listener(listener);
    });
    TestServer { port, token: "test-token-123".into(), _server: server, sandbox }
}

/// Minimal HTTP client: returns (status, body).
fn request(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let auth = match token {
        Some(t) => format!("X-SOCA-Token: {t}\r\n"),
        None => String::new(),
    };
    let http = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n{auth}Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(http.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn auth_required_except_health() {
    let srv = start("auth", 600, 1024 * 1024);
    // Health is public liveness.
    let (status, body) = request(srv.port, "GET", "/health", None, "");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"ok\":true"));
    // No token -> 401, wrong token -> 401, right token -> 200.
    assert_eq!(request(srv.port, "GET", "/observe", None, "").0, 401);
    assert_eq!(request(srv.port, "GET", "/observe", Some("wrong"), "").0, 401);
    let (status, body) = request(srv.port, "GET", "/observe", Some(&srv.token), "");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("com.android.launcher"), "{body}");
    // Bearer form works too (handler-level check).
    let headers = vec![("Authorization".to_string(), format!("Bearer {}", srv.token))];
    let resp = srv._server.handle(
        "GET",
        "/observe",
        &headers,
        b"",
        "127.0.0.1".parse().unwrap(),
    );
    assert_eq!(resp.status, 200);
}

#[test]
fn action_policy_status_codes_and_approve_flow() {
    let srv = start("action", 600, 1024 * 1024);
    let t = Some(srv.token.as_str());

    // Start a session.
    let (status, body) = request(
        srv.port,
        "POST",
        "/session",
        t,
        r#"{"command":"start","task":"message Shiv"}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"state\":\"running\""));

    // Blocked app -> 403 deny.
    let (status, body) = request(
        srv.port,
        "POST",
        "/action",
        t,
        r#"{"kind":"open_app","package":"com.phonepe.app"}"#,
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("\"decision\":\"deny\""));

    // Dangerous command -> 403.
    let (status, _) = request(
        srv.port,
        "POST",
        "/action",
        t,
        r#"{"kind":"terminal_exec","command":"rm -rf /"}"#,
    );
    assert_eq!(status, 403);

    // Normal flow: open WhatsApp, open Shiv chat, type.
    for action in [
        r#"{"kind":"open_app","package":"com.whatsapp"}"#,
        r#"{"kind":"tap_control","id":"c2"}"#,
        r#"{"kind":"type_text","text":"namaste"}"#,
    ] {
        let (status, body) = request(srv.port, "POST", "/action", t, action);
        assert_eq!(status, 200, "{action} -> {body}");
    }

    // Send tap -> 409 needs_approval, then approve -> executed.
    let (status, body) = request(
        srv.port,
        "POST",
        "/action",
        t,
        r#"{"kind":"tap_control","id":"c3"}"#,
    );
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("needs_approval"));

    let (status, body) = request(srv.port, "GET", "/session", t, "");
    assert_eq!(status, 200);
    assert!(body.contains("\"pending_approval\":true"), "{body}");

    let (status, body) = request(srv.port, "POST", "/approve", t, r#"{"approve":true}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("approved"));
    assert!(body.contains("namaste"), "sent text in result: {body}");

    // Approving again with nothing pending -> 409.
    assert_eq!(request(srv.port, "POST", "/approve", t, r#"{"approve":true}"#).0, 409);

    // Decline path: queue another Send, decline it.
    let (status, _) = request(
        srv.port,
        "POST",
        "/action",
        t,
        r#"{"kind":"tap_control","id":"c3"}"#,
    );
    assert_eq!(status, 409);
    let (status, body) = request(srv.port, "POST", "/approve", t, r#"{"approve":false}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("declined"));

    // Stop session.
    let (status, body) =
        request(srv.port, "POST", "/session", t, r#"{"command":"stop"}"#);
    assert_eq!(status, 200);
    assert!(body.contains("\"state\":\"stopped\""));

    // Audit log captured the actions.
    let audit = std::fs::read_to_string(srv.sandbox.join("audit.jsonl")).unwrap();
    assert!(audit.lines().count() >= 6, "{audit}");
    assert!(audit.contains("needs_approval"));
    assert!(audit.contains("\"decision\":\"deny\""));
}

#[test]
fn bad_requests_and_routing() {
    let srv = start("routing", 600, 1024 * 1024);
    let t = Some(srv.token.as_str());
    assert_eq!(request(srv.port, "GET", "/nope", t, "").0, 404);
    assert_eq!(request(srv.port, "GET", "/action", t, "").0, 405);
    assert_eq!(request(srv.port, "POST", "/action", t, "not json").0, 400);
    assert_eq!(
        request(srv.port, "POST", "/action", t, r#"{"kind":"fly"}"#).0,
        400
    );
    // Out-of-range coordinates rejected by strict validation.
    assert_eq!(
        request(srv.port, "POST", "/action", t, r#"{"kind":"tap","x":9,"y":0.5}"#).0,
        400
    );
    // Wrapped {"action": {...}} form accepted.
    let (status, _) = request(
        srv.port,
        "POST",
        "/action",
        t,
        r#"{"action":{"kind":"wait","ms":1}}"#,
    );
    assert_eq!(status, 200);
}

#[test]
fn rate_limit_returns_429() {
    let srv = start("rate", 3, 1024 * 1024);
    let t = Some(srv.token.as_str());
    for i in 0..3 {
        assert_eq!(request(srv.port, "GET", "/observe", t, "").0, 200, "req {i}");
    }
    assert_eq!(request(srv.port, "GET", "/observe", t, "").0, 429);
}

#[test]
fn body_size_limit_returns_413() {
    let srv = start("size", 600, 64);
    let t = Some(srv.token.as_str());
    let big = format!(r#"{{"kind":"type_text","text":"{}"}}"#, "x".repeat(500));
    assert_eq!(request(srv.port, "POST", "/action", t, &big).0, 413);
    // Small body still fine.
    assert_eq!(
        request(srv.port, "POST", "/action", t, r#"{"kind":"wait","ms":1}"#).0,
        200
    );
}

struct StubTransport {
    pkg: String,
    actions: Arc<std::sync::Mutex<Vec<String>>>,
}

impl soca_core::Transport for StubTransport {
    fn observe(&mut self) -> Result<soca_core::Observation, String> {
        let mut c = soca_core::Control::new("e1", "Send");
        c.clickable = true;
        c.bounds = [0.4, 0.7, 0.6, 0.8];
        Ok(soca_core::Observation {
            package: self.pkg.clone(),
            activity: "StubActivity".into(),
            controls: vec![c],
            screenshot_b64: String::new(),
            screen_w: 1080,
            screen_h: 2400,
            timestamp_ms: 1,
        })
    }

    fn execute(&mut self, action: &soca_core::Action) -> Result<soca_core::ActionResult, String> {
        self.actions.lock().unwrap().push(action.kind().to_string());
        Ok(soca_core::ActionResult::ok(format!("stub:{}", action.kind())))
    }
}

fn spawn_fake_model(replies: Vec<&'static str>) -> String {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    return;
                }
                raw.extend_from_slice(&buf[..n]);
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    (k.trim().eq_ignore_ascii_case("content-length"))
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = raw[header_end..].to_vec();
            while body.len() < content_len {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            let escaped = soca_core::json::escape(reply);
            let resp_body = format!(
                r#"{{"choices":[{{"message":{{"content":"{escaped}"}}}}],"usage":{{"prompt_tokens":10,"completion_tokens":5}}}}"#
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/v1")
}

fn wait_for_session(port: u16, token: &str, needle: &str) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let (status, body) = request(port, "GET", "/session", Some(token), "");
        assert_eq!(status, 200, "{body}");
        if body.contains(needle) {
            return body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for '{needle}', last: {body}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn server_uses_injected_transport() {
    let sandbox = temp_dir("injected");
    let actions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut config = ServerConfig::new("tok-inj".into(), sandbox.clone());
    config.port = 0;
    config.audit_path = Some(sandbox.join("audit.jsonl"));
    let server = Server::with_transport(
        config,
        Box::new(StubTransport {
            pkg: "org.antitox.stub".into(),
            actions: actions.clone(),
        }),
    )
    .unwrap();
    let listener = server.bind().unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = server.clone();
    std::thread::spawn(move || {
        let _ = serving.serve_listener(listener);
    });

    let (status, body) = request(port, "GET", "/observe", Some("tok-inj"), "");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("org.antitox.stub"), "{body}");
    assert!(body.contains("\"id\":\"e1\""), "{body}");

    let (status, body) = request(port, "POST", "/action", Some("tok-inj"), r#"{"kind":"back"}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("stub:back"), "{body}");
    assert_eq!(*actions.lock().unwrap(), vec!["back"]);
}

#[test]
fn session_start_runs_autonomous_agent_with_approval_gate() {
    let model_url = spawn_fake_model(vec![
        r#"{"kind":"tap_control","id":"e1"}"#,
        r#"{"kind":"done","summary":"sent successfully"}"#,
    ]);
    let sandbox = temp_dir("auto");
    let actions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut config = ServerConfig::new("tok-auto".into(), sandbox.clone());
    config.port = 0;
    config.audit_path = Some(sandbox.join("audit.jsonl"));
    config.model_url = Some(model_url);
    config.model_name = Some("fake-llm".into());
    config.max_steps = 5;

    let server = Server::with_transport(
        config,
        Box::new(StubTransport {
            pkg: "com.whatsapp".into(),
            actions: actions.clone(),
        }),
    )
    .unwrap();
    let listener = server.bind().unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = server.clone();
    std::thread::spawn(move || {
        let _ = serving.serve_listener(listener);
    });

    let (status, body) = request(
        port,
        "POST",
        "/session/start",
        Some("tok-auto"),
        r#"{"task":"tap Send"}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"mode\":\"native\""), "{body}");

    // Double-start while running returns 409.
    let (status, _) = request(
        port,
        "POST",
        "/session/start",
        Some("tok-auto"),
        r#"{"task":"second"}"#,
    );
    assert_eq!(status, 409);

    // Wait until Agent pauses for approval on "Send".
    let waiting = wait_for_session(port, "tok-auto", r#""state":"awaiting_approval""#);
    assert!(waiting.contains(r#""pending_approval":true"#), "{waiting}");
    assert!(waiting.contains(r#""tap_control""#), "{waiting}");
    assert!(actions.lock().unwrap().is_empty());

    // Approve -> Agent executes tap_control, calls model again, finishes done.
    let (status, body) =
        request(port, "POST", "/approve", Some("tok-auto"), r#"{"approve":true}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("approved"), "{body}");

    let done = wait_for_session(port, "tok-auto", r#""state":"completed""#);
    assert!(done.contains("sent successfully"), "{done}");
    assert_eq!(*actions.lock().unwrap(), vec!["tap_control"]);
}

#[test]
fn session_stop_cancels_waiting_approval() {
    let model_url = spawn_fake_model(vec![r#"{"kind":"tap_control","id":"e1"}"#]);
    let sandbox = temp_dir("stop");
    let actions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut config = ServerConfig::new("tok-stop".into(), sandbox);
    config.port = 0;
    config.model_url = Some(model_url);
    config.model_name = Some("fake-llm".into());

    let server = Server::with_transport(
        config,
        Box::new(StubTransport {
            pkg: "com.whatsapp".into(),
            actions: actions.clone(),
        }),
    )
    .unwrap();
    let listener = server.bind().unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = server.clone();
    std::thread::spawn(move || {
        let _ = serving.serve_listener(listener);
    });

    let (status, _) = request(
        port,
        "POST",
        "/session/start",
        Some("tok-stop"),
        r#"{"task":"tap Send"}"#,
    );
    assert_eq!(status, 200);
    wait_for_session(port, "tok-stop", r#""state":"awaiting_approval""#);

    let (status, body) = request(port, "POST", "/session/stop", Some("tok-stop"), "");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(r#""state":"stopped""#), "{body}");

    std::thread::sleep(std::time::Duration::from_millis(80));
    let (_, after) = request(port, "GET", "/session", Some("tok-stop"), "");
    assert!(after.contains(r#""state":"stopped""#), "{after}");
    assert!(actions.lock().unwrap().is_empty());
}

#[test]
fn plan_endpoint_returns_503_without_model() {
    let srv = start("plan-nomodel", 600, 1024 * 1024);
    let (status, body) = request(
        srv.port,
        "POST",
        "/plan",
        Some(&srv.token),
        r#"{"task":"send hello"}"#,
    );
    assert_eq!(status, 503, "{body}");
}

#[test]
fn plan_endpoint_proposes_repairs_and_policy_checks_without_executing() {
    let model_url = spawn_fake_model(vec![
        r#"not valid json at all"#,
        r#"{"kind":"tap_control","id":"e1"}"#,
    ]);
    let sandbox = temp_dir("plan");
    let actions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut config = ServerConfig::new("tok-plan".into(), sandbox);
    config.port = 0;
    config.model_url = Some(model_url);
    config.model_name = Some("fake-llm".into());

    let server = Server::with_transport(
        config,
        Box::new(StubTransport {
            pkg: "com.whatsapp".into(),
            actions: actions.clone(),
        }),
    )
    .unwrap();
    let listener = server.bind().unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = server.clone();
    std::thread::spawn(move || {
        let _ = serving.serve_listener(listener);
    });

    let (status, body) = request(
        port,
        "POST",
        "/plan",
        Some("tok-plan"),
        r#"{"task":"tap Send","step":1,"max_steps":10}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(r#""kind":"tap_control""#), "{body}");
    assert!(body.contains(r#""action_json":"#), "{body}");
    assert!(body.contains(r#""decision":"needs_approval""#), "{body}");
    assert!(body.contains(r#""tokens""#), "{body}");
    // /plan must NEVER execute the action on the transport.
    assert!(actions.lock().unwrap().is_empty());
}
