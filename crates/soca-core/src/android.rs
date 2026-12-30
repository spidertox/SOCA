//! Android bridge transport: talks to AntiTox Code's existing local MCP
//! server (`POST /android` on `AndroidLocalBridgeServer`, authenticated
//! with `X-Device-Id`) over plain localhost HTTP/1.1 (std-only).
//!
//! Mapping:
//! * Computer actions -> `/android` MCP tools (`android_get_status`,
//!   `android_get_ui_tree`, `android_screenshot`, `android_tap`,
//!   `android_swipe`, `android_type_text`, `android_press_key`,
//!   `android_global_action`, `android_launch_app`, `android_wait_for`).
//! * Terminal actions -> local [`TerminalController`] jailed to
//!   `sandbox_dir`.
//! * Browser actions  -> explicit not-configured error (P1 wires CDP
//!   or AntiTox `/browser` MCP).
//!
//! Coordinates in [`Observation`] and [`ComputerAction`] stay normalized
//! `0.0..=1.0`; this module converts pixels <-> normalized floats using
//! the latest screen dimensions reported by `android_get_status`.

use crate::browser::normalize_url;
use crate::json::{self, Value};
use crate::planner::decode_chunked;
use crate::terminal::TerminalController;
use crate::types::{
    now_ms, Action, ActionResult, BrowserAction, ComputerAction, Control, Observation,
};
use crate::Transport;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AndroidBridgeConfig {
    /// Localhost MCP endpoint, e.g. `http://127.0.0.1:8766/android`.
    pub url: String,
    /// Optional AntiTox in-app browser MCP endpoint, e.g.
    /// `http://127.0.0.1:8766/browser`.
    pub browser_url: Option<String>,
    /// AntiTox Code local server auth key sent as `X-Device-Id`.
    pub device_id: String,
    /// Optional target screen (`"main"` or `"virtual"`). `None` omits
    /// the argument so single-screen setups stay compatible.
    pub screen: Option<String>,
    /// Fetch JPEG screenshot via `android_screenshot` on each `observe()`.
    pub capture_screenshot: bool,
    pub screenshot_max_width: u32,
    pub screenshot_quality: u32,
    pub max_elements: u32,
    pub timeout: Duration,
    /// Workspace jail directory for `TerminalAction`.
    pub sandbox_dir: PathBuf,
}

impl AndroidBridgeConfig {
    pub fn new(
        url: impl Into<String>,
        device_id: impl Into<String>,
        sandbox_dir: PathBuf,
    ) -> Self {
        AndroidBridgeConfig {
            url: url.into(),
            browser_url: None,
            device_id: device_id.into(),
            screen: None,
            capture_screenshot: false,
            screenshot_max_width: 1080,
            screenshot_quality: 70,
            max_elements: 300,
            timeout: Duration::from_secs(30),
            sandbox_dir,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatusInfo {
    pub package: String,
    pub activity: String,
    pub screen_w: u32,
    pub screen_h: u32,
}

struct Endpoint {
    host: String,
    port: u16,
    path: String,
}

pub struct AndroidBridgeTransport {
    android: Endpoint,
    browser: Option<Endpoint>,
    device_id: String,
    screen: Option<String>,
    capture_screenshot: bool,
    screenshot_max_width: u32,
    screenshot_quality: u32,
    max_elements: u32,
    timeout: Duration,
    terminal: TerminalController,
    next_id: u64,
    last_screen_w: u32,
    last_screen_h: u32,
}

impl AndroidBridgeTransport {
    pub fn new(config: AndroidBridgeConfig) -> Result<Self, String> {
        if config.device_id.trim().is_empty() {
            return Err("Android bridge device_id token must not be empty".into());
        }
        let (host, port, path) = parse_http_url(&config.url, "/android")?;
        let browser = match config.browser_url.filter(|s| !s.trim().is_empty()) {
            Some(url) => {
                let (bhost, bport, bpath) = parse_http_url(&url, "/browser")?;
                Some(Endpoint {
                    host: bhost,
                    port: bport,
                    path: bpath,
                })
            }
            None => None,
        };
        let terminal = TerminalController::new(&config.sandbox_dir)?;
        Ok(AndroidBridgeTransport {
            android: Endpoint { host, port, path },
            browser,
            device_id: config.device_id,
            screen: config.screen.filter(|s| !s.trim().is_empty()),
            capture_screenshot: config.capture_screenshot,
            screenshot_max_width: config.screenshot_max_width.clamp(200, 4000),
            screenshot_quality: config.screenshot_quality.clamp(10, 100),
            max_elements: config.max_elements.clamp(10, 2000),
            timeout: config.timeout,
            terminal,
            next_id: 1,
            last_screen_w: 1080,
            last_screen_h: 2400,
        })
    }

    pub fn sandbox(&self) -> &std::path::Path {
        self.terminal.root()
    }

    fn is_virtual(&self) -> bool {
        self.screen
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("virtual"))
            .unwrap_or(false)
    }

    fn with_screen<'a>(&self, mut args: Vec<(&'a str, Value)>) -> Vec<(&'a str, Value)> {
        if let Some(screen) = &self.screen {
            args.push(("screen", json::s(screen)));
        }
        args
    }

    fn call_tool(&mut self, name: &str, args: Value) -> Result<McpToolOutput, String> {
        let id = self.next_id;
        self.next_id += 1;
        call_mcp_tool(
            &self.android,
            &self.device_id,
            self.timeout,
            id,
            name,
            args,
        )
    }

    fn call_browser_tool(&mut self, name: &str, args: Value) -> Result<McpToolOutput, String> {
        let Some(ep) = &self.browser else {
            return Err("browser controller not configured on AndroidBridgeTransport".into());
        };
        let id = self.next_id;
        self.next_id += 1;
        call_mcp_tool(ep, &self.device_id, self.timeout, id, name, args)
    }

    fn resolve_browser_tab_id(&mut self, index: u32) -> Result<String, String> {
        let out = self.call_browser_tool("browser_list_tabs", json::obj(vec![]))?;
        if out.is_error {
            return Err(out.text);
        }
        let val = json::parse(&out.text)
            .map_err(|e| format!("browser_list_tabs invalid JSON: {e}"))?;
        let Some(tabs) = val.as_arr() else {
            return Err("browser_list_tabs did not return an array".into());
        };
        let Some(tab) = tabs.get(index as usize) else {
            return Err(format!("no browser tab {index} ({} open)", tabs.len()));
        };
        tab.get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("browser tab {index} missing id"))
    }

    fn execute_browser(&mut self, action: &BrowserAction) -> Result<ActionResult, String> {
        if self.browser.is_none() {
            return Ok(ActionResult::fail(
                "browser controller not configured on AndroidBridgeTransport",
            ));
        }
        let (tool, args, is_read) = match action {
            BrowserAction::Navigate { url } => (
                "browser_open_url",
                json::obj(vec![("url", json::s(&normalize_url(url)))]),
                false,
            ),
            BrowserAction::Back => (
                "browser_open_url",
                json::obj(vec![("url", json::s("back"))]),
                false,
            ),
            BrowserAction::Forward => (
                "browser_open_url",
                json::obj(vec![("url", json::s("forward"))]),
                false,
            ),
            BrowserAction::OpenTab { url } => (
                "browser_open_url",
                json::obj(vec![
                    ("url", json::s(&normalize_url(url))),
                    ("new_tab", Value::Bool(true)),
                ]),
                false,
            ),
            BrowserAction::ListTabs => ("browser_list_tabs", json::obj(vec![]), true),
            BrowserAction::CloseTab { index } => {
                let tab_id = match self.resolve_browser_tab_id(*index) {
                    Ok(id) => id,
                    Err(e) => return Ok(ActionResult::fail(e)),
                };
                (
                    "browser_close_tab",
                    json::obj(vec![("tab_id", json::s(&tab_id))]),
                    false,
                )
            }
            BrowserAction::SwitchTab { index } => {
                let tab_id = match self.resolve_browser_tab_id(*index) {
                    Ok(id) => id,
                    Err(e) => return Ok(ActionResult::fail(e)),
                };
                (
                    "browser_switch_tab",
                    json::obj(vec![("tab_id", json::s(&tab_id))]),
                    false,
                )
            }
            BrowserAction::ReadPage => (
                "browser_get_page_text",
                json::obj(vec![("format", json::s("text"))]),
                true,
            ),
            BrowserAction::ClickText { text } => {
                let script = format!(
                    "(() => {{ const n = {}.toLowerCase(); \
                     const els = [...document.querySelectorAll('a,button,[role=button],input[type=submit]')]; \
                     const el = els.find(e => (e.innerText || e.value || '').toLowerCase().includes(n)); \
                     if (!el) throw new Error('element not found'); el.scrollIntoView(); el.click(); \
                     return 'clicked ' + (el.innerText || el.value || el.tagName); }})()",
                    Value::Str(text.clone()).encode()
                );
                ("browser_eval_js", json::obj(vec![("script", json::s(&script))]), false)
            }
            BrowserAction::ClickSelector { selector } => {
                let script = format!(
                    "(() => {{ const el = document.querySelector({}); \
                     if (!el) throw new Error('selector not found'); el.scrollIntoView(); el.click(); \
                     return 'clicked'; }})()",
                    Value::Str(selector.clone()).encode()
                );
                ("browser_eval_js", json::obj(vec![("script", json::s(&script))]), false)
            }
            BrowserAction::TypeInto { selector, text } => {
                let script = format!(
                    "(() => {{ const el = document.querySelector({}); \
                     if (!el) throw new Error('selector not found'); el.focus(); \
                     el.value = {}; el.dispatchEvent(new Event('input', {{bubbles: true}})); \
                     el.dispatchEvent(new Event('change', {{bubbles: true}})); return 'typed'; }})()",
                    Value::Str(selector.clone()).encode(),
                    Value::Str(text.clone()).encode()
                );
                ("browser_eval_js", json::obj(vec![("script", json::s(&script))]), false)
            }
            BrowserAction::Scroll { dy } => {
                let script = format!(
                    "(() => {{ window.scrollBy(0, {dy}); return 'scrolled to y=' + window.scrollY; }})()"
                );
                ("browser_eval_js", json::obj(vec![("script", json::s(&script))]), false)
            }
        };
        let out = self.call_browser_tool(tool, args)?;
        if out.is_error {
            Ok(ActionResult::fail(out.text))
        } else if is_read {
            Ok(ActionResult::ok_with(format!("ok:{tool}"), out.text))
        } else {
            Ok(ActionResult::ok(out.text))
        }
    }

    fn px(&self, norm: f32, dim: u32) -> i64 {
        (norm.clamp(0.0, 1.0) * dim.max(1) as f32).round() as i64
    }

    fn execute_computer(&mut self, action: &ComputerAction) -> Result<ActionResult, String> {
        let (tool, args) = match action {
            ComputerAction::Tap { x, y } => {
                let px = self.px(*x, self.last_screen_w);
                let py = self.px(*y, self.last_screen_h);
                (
                    "android_tap",
                    json::obj(self.with_screen(vec![
                        ("x", Value::Num(px as f64)),
                        ("y", Value::Num(py as f64)),
                    ])),
                )
            }
            ComputerAction::TapControl { id } => (
                "android_tap",
                json::obj(self.with_screen(vec![("element_id", json::s(id))])),
            ),
            ComputerAction::LongPress { x, y } => {
                let px = self.px(*x, self.last_screen_w);
                let py = self.px(*y, self.last_screen_h);
                (
                    "android_tap",
                    json::obj(self.with_screen(vec![
                        ("x", Value::Num(px as f64)),
                        ("y", Value::Num(py as f64)),
                        ("long_press", Value::Bool(true)),
                    ])),
                )
            }
            ComputerAction::Swipe {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
            } => {
                let px1 = self.px(*x1, self.last_screen_w);
                let py1 = self.px(*y1, self.last_screen_h);
                let px2 = self.px(*x2, self.last_screen_w);
                let py2 = self.px(*y2, self.last_screen_h);
                let dur = if *duration_ms == 0 { 300 } else { *duration_ms };
                (
                    "android_swipe",
                    json::obj(self.with_screen(vec![
                        ("x1", Value::Num(px1 as f64)),
                        ("y1", Value::Num(py1 as f64)),
                        ("x2", Value::Num(px2 as f64)),
                        ("y2", Value::Num(py2 as f64)),
                        ("duration_ms", Value::Num(dur as f64)),
                    ])),
                )
            }
            ComputerAction::TypeText { text } => (
                "android_type_text",
                json::obj(self.with_screen(vec![("text", json::s(text))])),
            ),
            ComputerAction::PressKey { key } => (
                "android_press_key",
                json::obj(self.with_screen(vec![("key", json::s(key))])),
            ),
            ComputerAction::Back => (
                "android_global_action",
                json::obj(self.with_screen(vec![("action", json::s("back"))])),
            ),
            ComputerAction::Home => (
                "android_global_action",
                json::obj(self.with_screen(vec![("action", json::s("home"))])),
            ),
            ComputerAction::Recents => (
                "android_global_action",
                json::obj(self.with_screen(vec![("action", json::s("recents"))])),
            ),
            ComputerAction::OpenApp { package } => (
                "android_launch_app",
                json::obj(self.with_screen(vec![("package", json::s(package))])),
            ),
            ComputerAction::Wait { ms } => {
                if *ms < 100 {
                    std::thread::sleep(Duration::from_millis(*ms as u64));
                    return Ok(ActionResult::ok(format!("waited {ms}ms")));
                }
                let clamped = (*ms).min(30_000);
                (
                    "android_wait_for",
                    json::obj(self.with_screen(vec![("timeout_ms", Value::Num(clamped as f64))])),
                )
            }
        };
        let out = self.call_tool(tool, args)?;
        if out.is_error {
            Ok(ActionResult::fail(out.text))
        } else {
            Ok(ActionResult::ok(out.text))
        }
    }
}

impl Transport for AndroidBridgeTransport {
    fn observe(&mut self) -> Result<Observation, String> {
        let status_out = self.call_tool("android_get_status", json::obj(vec![]))?;
        if status_out.is_error {
            return Err(format!("android_get_status failed: {}", status_out.text));
        }
        let status = parse_status(&status_out.text, self.is_virtual());
        if status.screen_w > 0 && status.screen_h > 0 {
            self.last_screen_w = status.screen_w;
            self.last_screen_h = status.screen_h;
        }

        let tree_args = json::obj(self.with_screen(vec![(
            "max_elements",
            Value::Num(self.max_elements as f64),
        )]));
        let tree_out = self.call_tool("android_get_ui_tree", tree_args)?;
        if tree_out.is_error {
            return Err(format!("android_get_ui_tree failed: {}", tree_out.text));
        }
        let (window_pkg, controls) =
            parse_ui_tree(&tree_out.text, self.last_screen_w, self.last_screen_h);

        let screenshot_b64 = if self.capture_screenshot {
            let args = json::obj(self.with_screen(vec![
                ("max_width", Value::Num(self.screenshot_max_width as f64)),
                ("quality", Value::Num(self.screenshot_quality as f64)),
            ]));
            match self.call_tool("android_screenshot", args) {
                Ok(out) if !out.is_error => out.image_b64,
                _ => String::new(),
            }
        } else {
            String::new()
        };

        let package = if !status.package.is_empty() {
            status.package
        } else {
            window_pkg.unwrap_or_default()
        };

        Ok(Observation {
            package,
            activity: status.activity,
            controls,
            screenshot_b64,
            screen_w: self.last_screen_w,
            screen_h: self.last_screen_h,
            timestamp_ms: now_ms(),
        })
    }

    fn execute(&mut self, action: &Action) -> Result<ActionResult, String> {
        match action {
            Action::Computer(c) => self.execute_computer(c),
            Action::Terminal(t) => Ok(self.terminal.execute(t)),
            Action::Browser(b) => self.execute_browser(b),
            Action::Done { summary } => Ok(ActionResult::ok(summary.clone())),
        }
    }
}

struct McpToolOutput {
    is_error: bool,
    text: String,
    image_b64: String,
}

fn call_mcp_tool(
    endpoint: &Endpoint,
    device_id: &str,
    timeout: Duration,
    id: u64,
    name: &str,
    args: Value,
) -> Result<McpToolOutput, String> {
    let body = json::obj(vec![
        ("jsonrpc", json::s("2.0")),
        ("id", Value::Num(id as f64)),
        ("method", json::s("tools/call")),
        (
            "params",
            json::obj(vec![("name", json::s(name)), ("arguments", args)]),
        ),
    ])
    .encode();

    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .map_err(|e| format!("android bridge connect {}:{}: {e}", endpoint.host, endpoint.port))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();

    let http = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nX-Device-Id: {}\r\nConnection: close\r\n\r\n{body}",
        endpoint.path,
        endpoint.host,
        endpoint.port,
        body.len(),
        device_id
    );
    stream
        .write_all(http.as_bytes())
        .map_err(|e| format!("android bridge write: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("android bridge read: {e}"))?;

    let (status, resp_body) = parse_http_response(&raw)?;
    if status != 200 {
        let snippet: String = resp_body.chars().take(240).collect();
        return Err(format!("android bridge HTTP {status}: {snippet}"));
    }
    let val = json::parse(&resp_body)
        .map_err(|e| format!("android bridge invalid JSON response: {e}"))?;
    if let Some(err) = val.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("JSON-RPC error");
        return Err(format!("android bridge RPC error: {msg}"));
    }
    let result = val
        .get("result")
        .ok_or("android bridge response missing result")?;
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut text_parts = Vec::new();
    let mut image_b64 = String::new();
    if let Some(items) = result.get("content").and_then(|v| v.as_arr()) {
        for item in items {
            match item.get("type").and_then(|v| v.as_str()) {
                Some("text") => {
                    if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                        text_parts.push(t.to_string());
                    }
                }
                Some("image") if image_b64.is_empty() => {
                    if let Some(data) = item.get("data").and_then(|v| v.as_str()) {
                        image_b64 = data.to_string();
                    }
                }
                _ => {}
            }
        }
    }
    Ok(McpToolOutput {
        is_error,
        text: text_parts.join("\n"),
        image_b64,
    })
}

fn parse_http_url(url: &str, default_path: &str) -> Result<(String, u16, String), String> {
    if url.starts_with("https://") {
        return Err(
            "HTTPS android bridge URLs need a TLS feature (std-only build has none); \
             use localhost http://127.0.0.1:<port>/android"
                .into(),
        );
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("android bridge URL must start with http:// : {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, default_path.to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("bad port in android bridge URL: {url}"))?,
        ),
        None => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return Err(format!("missing host in android bridge URL: {url}"));
    }
    let path = if path.is_empty() {
        default_path.to_string()
    } else {
        path
    };
    Ok((host, port, path))
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("android bridge response: missing header terminator")?;
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status_line = headers.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("android bridge response: bad status line '{status_line}'"))?;
    let mut body = raw[header_end + 4..].to_vec();
    let lower = headers.to_lowercase();
    if lower.contains("transfer-encoding: chunked") {
        body = decode_chunked(&body)?;
    } else if let Some(len) = lower.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim() == "content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    }) {
        body.truncate(len);
    }
    Ok((status, String::from_utf8_lossy(&body).to_string()))
}

fn parse_size_px(s: &str) -> (u32, u32) {
    let Some((w, h)) = s.trim().split_once('x') else {
        return (0, 0);
    };
    (w.trim().parse().unwrap_or(0), h.trim().parse().unwrap_or(0))
}

/// Parse JSON text returned by `android_get_status`.
pub fn parse_status(text: &str, prefer_virtual: bool) -> StatusInfo {
    let Ok(val) = json::parse(text) else {
        return StatusInfo::default();
    };
    let mut info = StatusInfo::default();
    if let Some(size) = val.get("screen_px").and_then(|v| v.as_str()) {
        let (w, h) = parse_size_px(size);
        info.screen_w = w;
        info.screen_h = h;
    }
    if let Some(pkg) = val.get("foreground_package").and_then(|v| v.as_str()) {
        info.package = pkg.to_string();
    }
    if let Some(act) = val.get("foreground_activity").and_then(|v| v.as_str()) {
        info.activity = act.to_string();
    }
    if prefer_virtual {
        if let Some(vs) = val.get("virtual_screen") {
            let running = vs.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
            if running {
                if let Some(size) = vs.get("size_px").and_then(|v| v.as_str()) {
                    let (w, h) = parse_size_px(size);
                    if w > 0 && h > 0 {
                        info.screen_w = w;
                        info.screen_h = h;
                    }
                }
                if let Some(pkg) = vs.get("foreground_package").and_then(|v| v.as_str()) {
                    info.package = pkg.to_string();
                }
            }
        }
    }
    info
}

/// Parse text returned by AntiTox Code's `android_get_ui_tree`.
///
/// Each element line has the shape:
/// `  [e1] Class "text" desc="..." hint="..." id=foo @cx,cy [l,t,r,b] flag1,flag2`
/// Anchors on ` @<cx>,<cy> [<l>,<t>,<r>,<b>]` from the right so literal
/// quotes inside app text do not break parsing.
pub fn parse_ui_tree(tree: &str, screen_w: u32, screen_h: u32) -> (Option<String>, Vec<Control>) {
    let w = screen_w.max(1) as f32;
    let h = screen_h.max(1) as f32;
    let mut window_pkg: Option<String> = None;
    let mut controls = Vec::new();

    for raw_line in tree.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Window:") {
            let pkg = rest
                .trim()
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            if window_pkg.is_none() && !pkg.is_empty() {
                window_pkg = Some(pkg);
            }
            continue;
        }
        if !line.starts_with('[') {
            continue;
        }
        let Some(id_end) = line.find(']') else {
            continue;
        };
        let id = line[1..id_end].trim();
        if id.is_empty() {
            continue;
        }
        let after_id = line[id_end + 1..].trim_start();
        let Some((before_at, at_and_rest)) = after_id.rsplit_once(" @") else {
            continue;
        };
        let Some((_, bracket_and_flags)) = at_and_rest.split_once(" [") else {
            continue;
        };
        let Some((bounds_str, flags_str)) = bracket_and_flags.split_once(']') else {
            continue;
        };
        let nums: Vec<f32> = bounds_str
            .split(',')
            .filter_map(|p| p.trim().parse::<f32>().ok())
            .collect();
        if nums.len() != 4 {
            continue;
        }
        let bounds = [
            (nums[0] / w).clamp(0.0, 1.0),
            (nums[1] / h).clamp(0.0, 1.0),
            (nums[2] / w).clamp(0.0, 1.0),
            (nums[3] / h).clamp(0.0, 1.0),
        ];

        let (class_name, meta) = match before_at.split_once(' ') {
            Some((cls, rest)) => (cls.trim().to_string(), rest.trim()),
            None => (before_at.trim().to_string(), ""),
        };

        let (text, content_desc) = parse_label_and_desc(meta);

        let mut clickable = false;
        let mut editable = false;
        let mut focused = false;
        let mut password = false;
        for flag in flags_str.split(',').map(|f| f.trim()) {
            match flag {
                "clickable" => clickable = true,
                "editable" => editable = true,
                "focused" => focused = true,
                "password" => password = true,
                _ => {}
            }
        }

        controls.push(Control {
            id: id.to_string(),
            text,
            content_desc,
            class_name,
            clickable,
            editable,
            focused,
            password,
            bounds,
        });
    }
    (window_pkg, controls)
}

fn parse_label_and_desc(meta: &str) -> (String, String) {
    // Strip trailing ` id=...`
    let meta = match meta.rfind(" id=") {
        Some(idx) => &meta[..idx],
        None => meta,
    };
    let meta = if meta.starts_with("id=") { "" } else { meta };
    // Strip optional ` hint="..."`
    let meta = match meta.rfind(" hint=\"") {
        Some(idx) if meta.ends_with('"') => &meta[..idx],
        _ => meta,
    };
    let meta = if meta.starts_with("hint=\"") { "" } else { meta };
    // Extract optional `desc="..."`
    let (before_desc, desc) = if let Some(idx) = meta.rfind(" desc=\"") {
        let raw = &meta[idx + 7..];
        (meta[..idx].trim(), raw.strip_suffix('"').unwrap_or(raw).to_string())
    } else if let Some(rest) = meta.strip_prefix("desc=\"") {
        ("", rest.strip_suffix('"').unwrap_or(rest).to_string())
    } else {
        (meta.trim(), String::new())
    };
    // Extract optional visible `"text"`
    let text = if let Some(rest) = before_desc.strip_prefix('"') {
        rest.strip_suffix('"').unwrap_or(rest).to_string()
    } else {
        String::new()
    };
    (text, desc)
}
