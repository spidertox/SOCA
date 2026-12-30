//! Integration tests for AndroidBridgeTransport against a local mock
//! server speaking AntiTox Code's /android JSON-RPC 2.0 MCP protocol
//! (auth via X-Device-Id, android_get_status, android_get_ui_tree,
//! android_screenshot, tap/swipe/type/key/global_action/launch/wait).

use soca_core::android::{parse_status, parse_ui_tree, AndroidBridgeConfig, AndroidBridgeTransport};
use soca_core::json;
use soca_core::types::{Action, BrowserAction, ComputerAction, TerminalAction};
use soca_core::Transport;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "soca-android-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct RecordedCall {
    tool: String,
    args_json: String,
    device_id: Option<String>,
}

struct FakeBridge {
    url: String,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
}

fn spawn_fake_bridge(
    expected_token: &'static str,
    status_json: &'static str,
    ui_tree_text: &'static str,
    max_requests: usize,
) -> FakeBridge {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls: Arc<Mutex<Vec<RecordedCall>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_bg = calls.clone();

    std::thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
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
            let mut content_len = 0usize;
            let mut device_id = None;
            for line in headers.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_lowercase().as_str() {
                        "content-length" => content_len = v.trim().parse().unwrap_or(0),
                        "x-device-id" => device_id = Some(v.trim().to_string()),
                        _ => {}
                    }
                }
            }
            let mut body = raw[header_end..].to_vec();
            while body.len() < content_len {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            body.truncate(content_len);

            if device_id.as_deref() != Some(expected_token) {
                let resp_body = r#"{"error":"Unauthorized: Invalid or missing X-Device-Id header"}"#;
                let http = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(http.as_bytes());
                continue;
            }

            let req_val = json::parse(&String::from_utf8_lossy(&body)).unwrap();
            let id = req_val.get("id").and_then(|v| v.as_f64()).unwrap_or(1.0) as u64;
            let params = req_val.get("params").unwrap();
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let args = params
                .get("arguments")
                .map(|v| v.encode())
                .unwrap_or_else(|| "{}".into());
            calls_bg.lock().unwrap().push(RecordedCall {
                tool: tool.clone(),
                args_json: args.clone(),
                device_id,
            });

            let result = match tool.as_str() {
                "android_get_status" => json::obj(vec![(
                    "content",
                    json::Value::Arr(vec![json::obj(vec![
                        ("type", json::s("text")),
                        ("text", json::s(status_json)),
                    ])]),
                )]),
                "android_get_ui_tree" => json::obj(vec![(
                    "content",
                    json::Value::Arr(vec![json::obj(vec![
                        ("type", json::s("text")),
                        ("text", json::s(ui_tree_text)),
                    ])]),
                )]),
                "android_screenshot" => json::obj(vec![(
                    "content",
                    json::Value::Arr(vec![
                        json::obj(vec![
                            ("type", json::s("image")),
                            ("data", json::s("iVBORw0KGgo=")),
                            ("mimeType", json::s("image/jpeg")),
                        ]),
                        json::obj(vec![
                            ("type", json::s("text")),
                            ("text", json::s("Screenshot 1080x2400")),
                        ]),
                    ]),
                )]),
                "android_tap" if args.contains("stale") => json::obj(vec![
                    ("isError", json::Value::Bool(true)),
                    (
                        "content",
                        json::Value::Arr(vec![json::obj(vec![
                            ("type", json::s("text")),
                            ("text", json::s("Element stale isn't in the latest UI tree")),
                        ])]),
                    ),
                ]),
                _ => json::obj(vec![(
                    "content",
                    json::Value::Arr(vec![json::obj(vec![
                        ("type", json::s("text")),
                        ("text", json::s(&format!("ok:{tool}"))),
                    ])]),
                )]),
            };
            let envelope = json::obj(vec![
                ("jsonrpc", json::s("2.0")),
                ("id", json::Value::Num(id as f64)),
                ("result", result),
            ])
            .encode();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                envelope.len(),
                envelope
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    FakeBridge {
        url: format!("http://127.0.0.1:{port}/android"),
        calls,
    }
}

#[test]
fn rejects_https_and_empty_token() {
    let dir = temp_dir("cfg");
    let https_err = AndroidBridgeTransport::new(AndroidBridgeConfig::new(
        "https://127.0.0.1:9999/android",
        "secret-key",
        dir.clone(),
    ));
    assert!(https_err.is_err());

    let empty_err = AndroidBridgeTransport::new(AndroidBridgeConfig::new(
        "http://127.0.0.1:9999/android",
        "",
        dir,
    ));
    assert!(empty_err.is_err());
}

#[test]
fn parses_status_and_ui_tree_with_normalization() {
    let status = parse_status(
        r#"{
  "screen_px": "1080x2400",
  "foreground_package": "com.whatsapp",
  "foreground_activity": "com.whatsapp.HomeActivity",
  "virtual_screen": {
    "running": true,
    "size_px": "720x1280",
    "foreground_package": "org.example.app"
  }
}"#,
        false,
    );
    assert_eq!(status.screen_w, 1080);
    assert_eq!(status.screen_h, 2400);
    assert_eq!(status.package, "com.whatsapp");
    assert_eq!(status.activity, "com.whatsapp.HomeActivity");

    let vstatus = parse_status(
        r#"{
  "screen_px": "1080x2400",
  "foreground_package": "com.android.launcher",
  "virtual_screen": {
    "running": true,
    "size_px": "720x1280",
    "foreground_package": "org.example.app"
  }
}"#,
        true,
    );
    assert_eq!(vstatus.screen_w, 720);
    assert_eq!(vstatus.screen_h, 1280);
    assert_eq!(vstatus.package, "org.example.app");

    let tree = "Window: com.whatsapp\n\
  [e1] TextView \"Shiv \"quoted\"\" @270,300 [0,240,540,360] clickable\n\
  [e2] ImageButton desc=\"Send\" id=send @972,2160 [918,2100,1026,2220] clickable,focused\n\
  [e3] EditText hint=\"PIN\" id=pin @540,1200 [270,1140,810,1260] editable,password\n";
    let (pkg, controls) = parse_ui_tree(tree, 1080, 2400);
    assert_eq!(pkg.as_deref(), Some("com.whatsapp"));
    assert_eq!(controls.len(), 3);

    assert_eq!(controls[0].id, "e1");
    assert_eq!(controls[0].class_name, "TextView");
    assert_eq!(controls[0].text, "Shiv \"quoted\"");
    assert!(controls[0].clickable);
    assert!((controls[0].bounds[0] - 0.0).abs() < 0.001);
    assert!((controls[0].bounds[1] - 0.1).abs() < 0.001);
    assert!((controls[0].bounds[2] - 0.5).abs() < 0.001);
    assert!((controls[0].bounds[3] - 0.15).abs() < 0.001);

    assert_eq!(controls[1].id, "e2");
    assert_eq!(controls[1].text, "");
    assert_eq!(controls[1].content_desc, "Send");
    assert!(controls[1].clickable);
    assert!(controls[1].focused);

    assert_eq!(controls[2].id, "e3");
    assert!(controls[2].editable);
    assert!(controls[2].password);
}

#[test]
fn observe_and_execute_against_fake_android_bridge() {
    let status = r#"{"screen_px":"1000x2000","foreground_package":"com.whatsapp","foreground_activity":"ChatActivity"}"#;
    let tree = "Window: com.whatsapp\n  [e1] Button \"Send\" @500,1500 [400,1400,600,1600] clickable\n";
    let bridge = spawn_fake_bridge("dev-secret-99", status, tree, 14);
    let sandbox = temp_dir("exec");

    let mut cfg = AndroidBridgeConfig::new(&bridge.url, "dev-secret-99", sandbox.clone());
    cfg.capture_screenshot = true;
    cfg.screen = Some("virtual".into());
    let mut tx = AndroidBridgeTransport::new(cfg).unwrap();

    let obs = tx.observe().unwrap();
    assert_eq!(obs.package, "com.whatsapp");
    assert_eq!(obs.activity, "ChatActivity");
    assert_eq!(obs.screen_w, 1000);
    assert_eq!(obs.screen_h, 2000);
    assert_eq!(obs.controls.len(), 1);
    assert_eq!(obs.controls[0].id, "e1");
    assert_eq!(obs.screenshot_b64, "iVBORw0KGgo=");

    assert!(tx.execute(&Action::Computer(ComputerAction::Tap { x: 0.5, y: 0.25 })).unwrap().ok);
    assert!(tx.execute(&Action::Computer(ComputerAction::TapControl { id: "e1".into() })).unwrap().ok);
    assert!(tx.execute(&Action::Computer(ComputerAction::LongPress { x: 0.2, y: 0.3 })).unwrap().ok);
    assert!(tx
        .execute(&Action::Computer(ComputerAction::Swipe {
            x1: 0.5,
            y1: 0.8,
            x2: 0.5,
            y2: 0.2,
            duration_ms: 300
        }))
        .unwrap()
        .ok);
    assert!(tx.execute(&Action::Computer(ComputerAction::TypeText { text: "hi".into() })).unwrap().ok);
    assert!(tx.execute(&Action::Computer(ComputerAction::PressKey { key: "enter".into() })).unwrap().ok);
    assert!(tx.execute(&Action::Computer(ComputerAction::Back)).unwrap().ok);
    assert!(tx.execute(&Action::Computer(ComputerAction::OpenApp { package: "com.whatsapp".into() })).unwrap().ok);

    // MCP isError maps to ActionResult { ok: false }.
    let stale = tx.execute(&Action::Computer(ComputerAction::TapControl { id: "stale".into() })).unwrap();
    assert!(!stale.ok);
    assert!(stale.message.contains("stale"), "{}", stale.message);

    // Terminal runs locally in sandbox jail.
    let wrote = tx
        .execute(&Action::Terminal(TerminalAction::WriteFile {
            path: "hello.txt".into(),
            content: "namaste".into(),
        }))
        .unwrap();
    assert!(wrote.ok, "{}", wrote.message);
    assert_eq!(std::fs::read_to_string(sandbox.join("hello.txt")).unwrap(), "namaste");

    // Browser explicitly reports not configured (P1 scope).
    let br = tx.execute(&Action::Browser(BrowserAction::ReadPage)).unwrap();
    assert!(!br.ok);
    assert!(br.message.to_lowercase().contains("browser"), "{}", br.message);

    // Done succeeds without hitting bridge.
    assert!(tx.execute(&Action::Done { summary: "all set".into() }).unwrap().ok);

    let calls = bridge.calls.lock().unwrap();
    assert_eq!(calls[0].tool, "android_get_status");
    assert_eq!(calls[0].device_id.as_deref(), Some("dev-secret-99"));
    assert_eq!(calls[1].tool, "android_get_ui_tree");
    assert!(calls[1].args_json.contains("\"screen\":\"virtual\""), "{}", calls[1].args_json);
    assert_eq!(calls[2].tool, "android_screenshot");
    assert_eq!(calls[3].tool, "android_tap");
    assert!(calls[3].args_json.contains("500") && calls[3].args_json.contains("\"screen\":\"virtual\""), "{}", calls[3].args_json);
    assert_eq!(calls[4].tool, "android_tap");
    assert!(calls[4].args_json.contains("\"element_id\":\"e1\""), "{}", calls[4].args_json);
    assert_eq!(calls[5].tool, "android_tap");
    assert!(calls[5].args_json.contains("\"long_press\":true"), "{}", calls[5].args_json);
    assert_eq!(calls[6].tool, "android_swipe");
    assert_eq!(calls[7].tool, "android_type_text");
    assert_eq!(calls[8].tool, "android_press_key");
    assert_eq!(calls[9].tool, "android_global_action");
    assert!(calls[9].args_json.contains("\"action\":\"back\""), "{}", calls[9].args_json);
    assert_eq!(calls[10].tool, "android_launch_app");
}

#[test]
fn unauthorized_bridge_error_never_leaks_token() {
    let bridge = spawn_fake_bridge("real-secret", "{}", "", 1);
    let sandbox = temp_dir("unauth");
    let mut tx = AndroidBridgeTransport::new(AndroidBridgeConfig::new(
        &bridge.url,
        "wrong-secret-xyz",
        sandbox,
    ))
    .unwrap();
    let err = tx.observe().unwrap_err();
    assert!(err.contains("401"), "{err}");
    assert!(!err.contains("wrong-secret-xyz"), "token leaked in error: {err}");
}

fn spawn_fake_browser_bridge(expected_token: &'static str, max_requests: usize) -> FakeBridge {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls: Arc<Mutex<Vec<RecordedCall>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_bg = calls.clone();

    std::thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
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
            let mut content_len = 0usize;
            let mut device_id = None;
            for line in headers.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_lowercase().as_str() {
                        "content-length" => content_len = v.trim().parse().unwrap_or(0),
                        "x-device-id" => device_id = Some(v.trim().to_string()),
                        _ => {}
                    }
                }
            }
            let mut body = raw[header_end..].to_vec();
            while body.len() < content_len {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            body.truncate(content_len);
            assert_eq!(device_id.as_deref(), Some(expected_token));

            let req_val = json::parse(&String::from_utf8_lossy(&body)).unwrap();
            let id = req_val.get("id").and_then(|v| v.as_f64()).unwrap_or(1.0) as u64;
            let params = req_val.get("params").unwrap();
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let args = params
                .get("arguments")
                .map(|v| v.encode())
                .unwrap_or_else(|| "{}".into());
            calls_bg.lock().unwrap().push(RecordedCall {
                tool: tool.clone(),
                args_json: args,
                device_id,
            });
            let text = match tool.as_str() {
                "browser_list_tabs" => {
                    r#"[{"id":"t1","url":"https://one.example/","title":"One","isActive":true},{"id":"t2","url":"https://two.example/","title":"Two","isActive":false}]"#
                        .to_string()
                }
                "browser_get_page_text" => "Example Domain page text".into(),
                "browser_eval_js" => "ok-js".into(),
                _ => format!("ok:{tool}"),
            };
            let envelope = json::obj(vec![
                ("jsonrpc", json::s("2.0")),
                ("id", json::Value::Num(id as f64)),
                (
                    "result",
                    json::obj(vec![(
                        "content",
                        json::Value::Arr(vec![json::obj(vec![
                            ("type", json::s("text")),
                            ("text", json::s(&text)),
                        ])]),
                    )]),
                ),
            ])
            .encode();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                envelope.len(),
                envelope
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    FakeBridge {
        url: format!("http://127.0.0.1:{port}/browser"),
        calls,
    }
}

#[test]
fn executes_browser_actions_via_antitox_browser_mcp() {
    let android_bridge = spawn_fake_bridge("dev-tok", "{}", "", 0);
    let browser_bridge = spawn_fake_browser_bridge("dev-tok", 14);
    let sandbox = temp_dir("browser-mcp");

    let mut cfg = AndroidBridgeConfig::new(&android_bridge.url, "dev-tok", sandbox);
    cfg.browser_url = Some(browser_bridge.url.clone());
    let mut tx = AndroidBridgeTransport::new(cfg).unwrap();

    assert!(tx
        .execute(&Action::Browser(BrowserAction::Navigate {
            url: "example.com".into()
        }))
        .unwrap()
        .ok);
    let page = tx
        .execute(&Action::Browser(BrowserAction::ReadPage))
        .unwrap();
    assert!(page.ok);
    assert!(page.output.contains("Example Domain"), "{}", page.output);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::OpenTab {
            url: "https://two.example/".into()
        }))
        .unwrap()
        .ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::SwitchTab { index: 1 }))
        .unwrap()
        .ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::CloseTab { index: 0 }))
        .unwrap()
        .ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::ClickText {
            text: "More".into()
        }))
        .unwrap()
        .ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::ClickSelector {
            selector: "#submit".into()
        }))
        .unwrap()
        .ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::TypeInto {
            selector: "input".into(),
            text: "hi".into()
        }))
        .unwrap()
        .ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::Scroll { dy: 400 }))
        .unwrap()
        .ok);
    assert!(tx.execute(&Action::Browser(BrowserAction::Back)).unwrap().ok);
    assert!(tx
        .execute(&Action::Browser(BrowserAction::Forward))
        .unwrap()
        .ok);

    let calls = browser_bridge.calls.lock().unwrap();
    assert_eq!(calls[0].tool, "browser_open_url");
    assert!(calls[0].args_json.contains("https://example.com/"), "{}", calls[0].args_json);
    assert_eq!(calls[1].tool, "browser_get_page_text");
    assert_eq!(calls[2].tool, "browser_open_url");
    assert!(calls[2].args_json.contains("\"new_tab\":true"), "{}", calls[2].args_json);
    assert_eq!(calls[3].tool, "browser_list_tabs");
    assert_eq!(calls[4].tool, "browser_switch_tab");
    assert!(calls[4].args_json.contains("\"tab_id\":\"t2\""), "{}", calls[4].args_json);
    assert_eq!(calls[5].tool, "browser_list_tabs");
    assert_eq!(calls[6].tool, "browser_close_tab");
    assert!(calls[6].args_json.contains("\"tab_id\":\"t1\""), "{}", calls[6].args_json);
    assert_eq!(calls[7].tool, "browser_eval_js");
    assert!(calls[7].args_json.contains("\"script\":"), "{}", calls[7].args_json);
}
