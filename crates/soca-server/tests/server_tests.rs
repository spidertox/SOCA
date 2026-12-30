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
