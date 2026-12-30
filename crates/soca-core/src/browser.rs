//! Browser controller: CDP-style page operations.
//!
//! Two implementations behind one trait:
//! * [`MockBrowser`] — in-memory pages/tabs for tests and desktop
//!   development; deterministic, no network.
//! * [`CdpClient`] — a real Chrome DevTools Protocol client over a
//!   std-only WebSocket (handshake, masked client frames, fragmented
//!   message reassembly, ping/pong). `ws://` only: std has no TLS,
//!   so `wss://` needs a future TLS feature or a local proxy. CDP on
//!   Android/desktop Chrome is normally a localhost `ws://` endpoint
//!   anyway (`--remote-debugging-port`), which is exactly SOCA's use.
//!
//! The controller ([`BrowserController`]) maps [`BrowserAction`]s to
//! trait calls and formats results for the agent.

use crate::json::{self, Value};
use crate::types::{ActionResult, BrowserAction};
use std::collections::HashMap;
use std::time::Duration;

// ------------------------------------------------------------------ trait

#[derive(Debug, Clone, PartialEq)]
pub struct TabInfo {
    pub index: u32,
    pub url: String,
    pub title: String,
    pub active: bool,
}

pub trait CdpClient {
    fn navigate(&mut self, url: &str) -> Result<String, String>;
    fn click_text(&mut self, text: &str) -> Result<String, String>;
    fn click_selector(&mut self, selector: &str) -> Result<String, String>;
    fn type_into(&mut self, selector: &str, text: &str) -> Result<String, String>;
    /// Visible page text (title + body), truncated by the caller if needed.
    fn read_page(&mut self) -> Result<String, String>;
    fn scroll(&mut self, dy: i32) -> Result<String, String>;
    fn list_tabs(&mut self) -> Result<Vec<TabInfo>, String>;
    fn open_tab(&mut self, url: &str) -> Result<String, String>;
    fn close_tab(&mut self, index: u32) -> Result<String, String>;
    fn switch_tab(&mut self, index: u32) -> Result<String, String>;
    fn back(&mut self) -> Result<String, String>;
    fn forward(&mut self) -> Result<String, String>;
    fn current_url(&self) -> String;
}

pub struct BrowserController<C: CdpClient> {
    pub client: C,
}

impl<C: CdpClient> BrowserController<C> {
    pub fn new(client: C) -> Self {
        BrowserController { client }
    }

    pub fn execute(&mut self, action: &BrowserAction) -> ActionResult {
        let result: Result<String, String> = match action {
            BrowserAction::Navigate { url } => self.client.navigate(url),
            BrowserAction::ClickText { text } => self.client.click_text(text),
            BrowserAction::ClickSelector { selector } => self.client.click_selector(selector),
            BrowserAction::ReadPage => self.client.read_page(),
            BrowserAction::TypeInto { selector, text } => self.client.type_into(selector, text),
            BrowserAction::Scroll { dy } => self.client.scroll(*dy),
            BrowserAction::ListTabs => self.client.list_tabs().map(|tabs| {
                tabs.iter()
                    .map(|t| {
                        format!(
                            "[{}]{} {} — {}",
                            t.index,
                            if t.active { "*" } else { "" },
                            t.url,
                            t.title
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            }),
            BrowserAction::OpenTab { url } => self.client.open_tab(url),
            BrowserAction::CloseTab { index } => self.client.close_tab(*index),
            BrowserAction::SwitchTab { index } => self.client.switch_tab(*index),
            BrowserAction::Back => self.client.back(),
            BrowserAction::Forward => self.client.forward(),
        };
        match result {
            Ok(output) => {
                let message = match action {
                    BrowserAction::ReadPage => "page read".to_string(),
                    BrowserAction::ListTabs => "tabs listed".to_string(),
                    _ => output.clone(),
                };
                ActionResult::ok_with(message, output)
            }
            Err(e) => ActionResult::fail(e),
        }
    }
}

// ------------------------------------------------------------------- mock

#[derive(Debug, Clone)]
pub struct MockPage {
    pub title: String,
    pub text: String,
    /// Clickable element labels -> URL they lead to ("" = stays).
    pub links: Vec<(String, String)>,
    /// CSS selector -> current field value.
    pub fields: HashMap<String, String>,
}

impl MockPage {
    pub fn new(title: &str, text: &str) -> Self {
        MockPage {
            title: title.to_string(),
            text: text.to_string(),
            links: Vec::new(),
            fields: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct MockTab {
    url: String,
    history: Vec<String>,
    history_pos: usize,
    scroll_y: i32,
}

/// Deterministic in-memory browser. Unknown URLs synthesize a simple
/// page so navigation never hard-fails in tests; seed real content
/// with [`MockBrowser::add_page`].
#[derive(Debug, Clone)]
pub struct MockBrowser {
    pages: HashMap<String, MockPage>,
    tabs: Vec<MockTab>,
    active: usize,
    pub log: Vec<String>,
}

impl Default for MockBrowser {
    fn default() -> Self {
        let mut b = MockBrowser {
            pages: HashMap::new(),
            tabs: vec![MockTab {
                url: "about:blank".into(),
                history: vec!["about:blank".into()],
                history_pos: 0,
                scroll_y: 0,
            }],
            active: 0,
            log: Vec::new(),
        };
        b.add_page(
            "about:blank",
            MockPage::new("Blank", ""),
        );
        b.add_page(
            "https://example.com/",
            MockPage {
                title: "Example Domain".into(),
                text: "Example Domain\nThis domain is for use in illustrative examples.".into(),
                links: vec![("More information".into(), "https://www.iana.org/domains/example".into())],
                fields: HashMap::new(),
            },
        );
        b
    }
}

impl MockBrowser {
    pub fn add_page(&mut self, url: &str, page: MockPage) {
        self.pages.insert(normalize_url(url), page);
    }

    fn page_for(&mut self, url: &str) -> MockPage {
        let key = normalize_url(url);
        self.pages.entry(key.clone()).or_insert_with(|| MockPage {
            title: key.clone(),
            text: format!("Mock page for {key}"),
            links: Vec::new(),
            fields: HashMap::new(),
        }).clone()
    }

    fn tab_mut(&mut self) -> &mut MockTab {
        &mut self.tabs[self.active]
    }

    fn go(&mut self, url: &str) -> String {
        let url = normalize_url(url);
        let page = self.page_for(&url);
        let tab = self.tab_mut();
        tab.history.truncate(tab.history_pos + 1);
        tab.history.push(url.clone());
        tab.history_pos += 1;
        tab.url = url.clone();
        tab.scroll_y = 0;
        format!("navigated to {url} ({})", page.title)
    }
}

pub fn normalize_url(url: &str) -> String {
    let u = url.trim();
    let with_scheme = if u.starts_with("http://")
        || u.starts_with("https://")
        || u.starts_with("about:")
    {
        u.to_string()
    } else {
        format!("https://{u}")
    };
    // Canonicalize bare hosts to a trailing slash so
    // "example.com" and "https://example.com/" are the same page.
    if let Some(rest) = with_scheme
        .strip_prefix("https://")
        .or_else(|| with_scheme.strip_prefix("http://"))
    {
        if !rest.contains('/') {
            return format!("{with_scheme}/");
        }
    }
    with_scheme
}

impl CdpClient for MockBrowser {
    fn navigate(&mut self, url: &str) -> Result<String, String> {
        self.log.push(format!("navigate {url}"));
        Ok(self.go(url))
    }

    fn click_text(&mut self, text: &str) -> Result<String, String> {
        self.log.push(format!("click_text {text}"));
        let url = self.current_url();
        let page = self.page_for(&url);
        let needle = text.to_lowercase();
        match page.links.iter().find(|(label, _)| label.to_lowercase().contains(&needle)) {
            Some((label, target)) => {
                if target.is_empty() {
                    Ok(format!("clicked '{label}'"))
                } else {
                    let target = target.clone();
                    Ok(format!("clicked '{label}'; {}", self.go(&target)))
                }
            }
            None => Err(format!("no clickable element with text '{text}' on {url}")),
        }
    }

    fn click_selector(&mut self, selector: &str) -> Result<String, String> {
        self.log.push(format!("click_selector {selector}"));
        Ok(format!("clicked selector '{selector}'"))
    }

    fn type_into(&mut self, selector: &str, text: &str) -> Result<String, String> {
        self.log.push(format!("type_into {selector}"));
        let url = normalize_url(&self.current_url());
        let page = self.pages.entry(url).or_insert_with(|| MockPage::new("", ""));
        page.fields
            .entry(selector.to_string())
            .or_default()
            .push_str(text);
        Ok(format!("typed {} chars into '{selector}'", text.chars().count()))
    }

    fn read_page(&mut self) -> Result<String, String> {
        let url = self.current_url();
        let page = self.page_for(&url);
        let mut out = format!("URL: {url}\nTitle: {}\n\n{}", page.title, page.text);
        if !page.links.is_empty() {
            out.push_str("\n\nLinks:");
            for (label, target) in &page.links {
                out.push_str(&format!("\n- {label} -> {target}"));
            }
        }
        Ok(out)
    }

    fn scroll(&mut self, dy: i32) -> Result<String, String> {
        let tab = self.tab_mut();
        tab.scroll_y = (tab.scroll_y + dy).max(0);
        Ok(format!("scrolled to y={}", tab.scroll_y))
    }

    fn list_tabs(&mut self) -> Result<Vec<TabInfo>, String> {
        let urls: Vec<String> = self.tabs.iter().map(|t| t.url.clone()).collect();
        let mut out = Vec::new();
        for (i, url) in urls.iter().enumerate() {
            let title = self.page_for(url).title;
            out.push(TabInfo {
                index: i as u32,
                url: url.clone(),
                title,
                active: i == self.active,
            });
        }
        Ok(out)
    }

    fn open_tab(&mut self, url: &str) -> Result<String, String> {
        self.tabs.push(MockTab {
            url: "about:blank".into(),
            history: vec!["about:blank".into()],
            history_pos: 0,
            scroll_y: 0,
        });
        self.active = self.tabs.len() - 1;
        let index = self.active;
        let nav = self.go(url);
        Ok(format!("opened tab {index}; {nav}"))
    }

    fn close_tab(&mut self, index: u32) -> Result<String, String> {
        let i = index as usize;
        if i >= self.tabs.len() {
            return Err(format!("no tab {index}"));
        }
        if self.tabs.len() == 1 {
            return Err("cannot close the last tab".into());
        }
        self.tabs.remove(i);
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        Ok(format!("closed tab {index}; active tab is {}", self.active))
    }

    fn switch_tab(&mut self, index: u32) -> Result<String, String> {
        let i = index as usize;
        if i >= self.tabs.len() {
            return Err(format!("no tab {index}"));
        }
        self.active = i;
        Ok(format!("switched to tab {index}: {}", self.current_url()))
    }

    fn back(&mut self) -> Result<String, String> {
        let tab = self.tab_mut();
        if tab.history_pos == 0 {
            return Err("no page to go back to".into());
        }
        tab.history_pos -= 1;
        tab.url = tab.history[tab.history_pos].clone();
        Ok(format!("back to {}", tab.url))
    }

    fn forward(&mut self) -> Result<String, String> {
        let tab = self.tab_mut();
        if tab.history_pos + 1 >= tab.history.len() {
            return Err("no page to go forward to".into());
        }
        tab.history_pos += 1;
        tab.url = tab.history[tab.history_pos].clone();
        Ok(format!("forward to {}", tab.url))
    }

    fn current_url(&self) -> String {
        self.tabs[self.active].url.clone()
    }
}

// ------------------------------------------------- WebSocket (std-only)

/// Minimal RFC 6455 client framing: enough for CDP (text messages,
/// fragmentation, ping/pong, close). Client frames are masked as the
/// RFC requires; the mask key comes from the system clock + pid
/// (masking is anti-cache-poisoning, not cryptography).
pub mod ws {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    pub const OP_TEXT: u8 = 0x1;
    pub const OP_BINARY: u8 = 0x2;
    pub const OP_CLOSE: u8 = 0x8;
    pub const OP_PING: u8 = 0x9;
    pub const OP_PONG: u8 = 0xA;

    /// Base64 (standard alphabet, with padding) — for the handshake key.
    pub fn base64_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(ALPHABET[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 { ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if chunk.len() > 2 { ALPHABET[n as usize & 63] as char } else { '=' });
        }
        out
    }

    /// SHA-1 (FIPS 180-1), needed to verify `Sec-WebSocket-Accept`.
    pub fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for block in msg.chunks_exact(64) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let tmp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = tmp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn accept_key(client_key: &str) -> String {
        let mut material = client_key.as_bytes().to_vec();
        material.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        base64_encode(&sha1(&material))
    }

    fn mask_key() -> [u8; 4] {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B9);
        let mixed = nanos ^ ((std::process::id() as u64) << 32) ^ 0xA5A5_5A5A_1234_5678;
        (mixed as u32).to_be_bytes()
    }

    /// Encode one client frame (FIN set, masked).
    pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = mask_key();
        let mut out = Vec::with_capacity(payload.len() + 14);
        out.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            out.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        out
    }

    /// Decode one frame from a byte slice; returns
    /// `(fin, opcode, payload, bytes_consumed)`. Handles masked and
    /// unmasked frames (servers must not mask, but be liberal).
    pub fn decode_frame(data: &[u8]) -> Result<Option<(bool, u8, Vec<u8>, usize)>, String> {
        if data.len() < 2 {
            return Ok(None);
        }
        let fin = data[0] & 0x80 != 0;
        let opcode = data[0] & 0x0F;
        let masked = data[1] & 0x80 != 0;
        let mut len = (data[1] & 0x7F) as usize;
        let mut pos = 2;
        if len == 126 {
            if data.len() < pos + 2 {
                return Ok(None);
            }
            len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
        } else if len == 127 {
            if data.len() < pos + 8 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
            if raw > 64 * 1024 * 1024 {
                return Err("websocket frame too large".into());
            }
            len = raw as usize;
            pos += 8;
        }
        let mask = if masked {
            if data.len() < pos + 4 {
                return Ok(None);
            }
            let m = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
            pos += 4;
            Some(m)
        } else {
            None
        };
        if data.len() < pos + len {
            return Ok(None);
        }
        let mut payload = data[pos..pos + len].to_vec();
        if let Some(mask) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok(Some((fin, opcode, payload, pos + len)))
    }

    /// A connected WebSocket with message-level send/receive.
    pub struct WsConnection {
        stream: TcpStream,
        buffer: Vec<u8>,
    }

    impl WsConnection {
        /// HTTP Upgrade handshake against `ws://host:port/path`.
        pub fn connect(host: &str, port: u16, path: &str) -> Result<Self, String> {
            let mut stream = TcpStream::connect((host, port))
                .map_err(|e| format!("ws connect {host}:{port}: {e}"))?;
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(15)))
                .ok();
            let key_bytes: [u8; 16] = {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&(nanos as u64).to_be_bytes());
                b[8..].copy_from_slice(&((nanos >> 64) as u64 ^ std::process::id() as u64).to_be_bytes());
                b
            };
            let key = base64_encode(&key_bytes);
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            );
            stream
                .write_all(request.as_bytes())
                .map_err(|e| format!("ws handshake write: {e}"))?;
            // Read headers up to the blank line; keep any frame bytes
            // that arrived in the same packet.
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 64 * 1024 {
                    return Err("ws handshake response too large".into());
                }
                let n = stream
                    .read(&mut chunk)
                    .map_err(|e| format!("ws handshake read: {e}"))?;
                if n == 0 {
                    return Err("ws handshake: connection closed".into());
                }
                raw.extend_from_slice(&chunk[..n]);
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
            if !headers.starts_with("HTTP/1.1 101") {
                return Err(format!(
                    "ws handshake rejected: {}",
                    headers.lines().next().unwrap_or("")
                ));
            }
            let expected = accept_key(&key);
            let accepted = headers.lines().any(|line| {
                let lower = line.to_lowercase();
                lower.starts_with("sec-websocket-accept:")
                    && line.split(':').nth(1).map(|v| v.trim()) == Some(expected.as_str())
            });
            if !accepted {
                return Err("ws handshake: bad Sec-WebSocket-Accept".into());
            }
            Ok(WsConnection { stream, buffer: raw[header_end..].to_vec() })
        }

        pub fn send_text(&mut self, text: &str) -> Result<(), String> {
            self.stream
                .write_all(&encode_frame(OP_TEXT, text.as_bytes()))
                .map_err(|e| format!("ws send: {e}"))
        }

        /// Receive one complete text/binary message, answering pings
        /// and reassembling fragments along the way.
        pub fn recv_message(&mut self) -> Result<String, String> {
            let mut assembled: Vec<u8> = Vec::new();
            loop {
                match decode_frame(&self.buffer)? {
                    Some((fin, opcode, payload, consumed)) => {
                        self.buffer.drain(..consumed);
                        match opcode {
                            OP_PING => {
                                let _ = self.stream.write_all(&encode_frame(OP_PONG, &payload));
                            }
                            OP_PONG => {}
                            OP_CLOSE => return Err("websocket closed by peer".into()),
                            OP_TEXT | OP_BINARY | 0x0 => {
                                assembled.extend_from_slice(&payload);
                                if fin {
                                    return String::from_utf8(assembled)
                                        .map_err(|_| "ws message is not UTF-8".to_string());
                                }
                            }
                            other => return Err(format!("unknown ws opcode {other}")),
                        }
                    }
                    None => {
                        let mut chunk = [0u8; 16384];
                        let n = self
                            .stream
                            .read(&mut chunk)
                            .map_err(|e| format!("ws read: {e}"))?;
                        if n == 0 {
                            return Err("websocket connection closed".into());
                        }
                        self.buffer.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        }
    }

    pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}

// ------------------------------------------------------------ CDP client

/// Real CDP client. One connection = one target (tab). Tab
/// management uses the `Target` domain on the same connection where
/// the browser allows it; full multi-target routing (flatten
/// sessions) is the documented next step for the Android integration.
pub struct CdpClientWs {
    ws: ws::WsConnection,
    host: String,
    port: u16,
    next_id: u64,
    url: String,
}

impl CdpClientWs {
    /// Connect to a CDP websocket endpoint, e.g.
    /// `ws://127.0.0.1:9222/devtools/page/<id>` (from
    /// `GET http://127.0.0.1:9222/json/list`).
    pub fn connect(endpoint: &str) -> Result<Self, String> {
        let rest = endpoint
            .strip_prefix("ws://")
            .ok_or_else(|| {
                format!("only ws:// CDP endpoints are supported (std has no TLS): {endpoint}")
            })?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| format!("bad CDP port in {endpoint}"))?,
            ),
            None => (authority.to_string(), 9222),
        };
        let conn = ws::WsConnection::connect(&host, port, path)?;
        let mut client = CdpClientWs {
            ws: conn,
            host,
            port,
            next_id: 1,
            url: String::new(),
        };
        let _ = client.call("Page.enable", json::obj(vec![]));
        let _ = client.call("Runtime.enable", json::obj(vec![]));
        Ok(client)
    }

    fn page_targets(&mut self) -> Result<Vec<(String, TabInfo)>, String> {
        let result = self.call("Target.getTargets", json::obj(vec![]))?;
        let mut targets = Vec::new();
        if let Some(infos) = result.get("targetInfos").and_then(|v| v.as_arr()) {
            for info in infos {
                if info.get("type").and_then(|v| v.as_str()) != Some("page") {
                    continue;
                }
                let id = info
                    .get("targetId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let url = info
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let title = info
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let active = url == self.url;
                targets.push((
                    id,
                    TabInfo {
                        index: targets.len() as u32,
                        url,
                        title,
                        active,
                    },
                ));
            }
        }
        Ok(targets)
    }

    /// Send one CDP command and wait for its response, skipping
    /// event notifications (messages without a matching `id`).
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json::obj(vec![
            ("id", Value::Num(id as f64)),
            ("method", json::s(method)),
            ("params", params),
        ]);
        self.ws.send_text(&request.encode())?;
        loop {
            let text = self.ws.recv_message()?;
            let msg = json::parse(&text).map_err(|e| format!("CDP bad JSON: {e}"))?;
            if msg.get("id").and_then(|v| v.as_f64()) == Some(id as f64) {
                if let Some(error) = msg.get("error") {
                    return Err(format!("CDP {method} error: {}", error.encode()));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            // Otherwise an event (Page.loadEventFired etc.): skip.
        }
    }

    fn evaluate(&mut self, expression: &str) -> Result<Value, String> {
        let result = self.call(
            "Runtime.evaluate",
            json::obj(vec![
                ("expression", json::s(expression)),
                ("returnByValue", Value::Bool(true)),
                ("awaitPromise", Value::Bool(true)),
            ]),
        )?;
        if let Some(exc) = result.get("exceptionDetails") {
            return Err(format!("page JS error: {}", exc.encode()));
        }
        Ok(result
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    fn evaluate_string(&mut self, expression: &str) -> Result<String, String> {
        match self.evaluate(expression)? {
            Value::Str(s) => Ok(s),
            Value::Null => Ok(String::new()),
            other => Ok(other.encode()),
        }
    }
}

/// JS string literal for embedding model-supplied text safely.
fn js_string(text: &str) -> String {
    Value::Str(text.to_string()).encode()
}

impl CdpClient for CdpClientWs {
    fn navigate(&mut self, url: &str) -> Result<String, String> {
        let url = normalize_url(url);
        self.call("Page.navigate", json::obj(vec![("url", json::s(&url))]))?;
        self.url = url.clone();
        // Give the page a moment; callers can browser_read to check.
        std::thread::sleep(Duration::from_millis(300));
        Ok(format!("navigated to {url}"))
    }

    fn click_text(&mut self, text: &str) -> Result<String, String> {
        let expr = format!(
            "(() => {{ const needle = {}.toLowerCase(); \
             const els = [...document.querySelectorAll('a,button,[role=button],input[type=submit]')]; \
             const el = els.find(e => (e.innerText || e.value || '').toLowerCase().includes(needle)); \
             if (!el) return 'NOT_FOUND'; el.scrollIntoView(); el.click(); \
             return 'clicked ' + (el.innerText || el.value || el.tagName); }})()",
            js_string(text)
        );
        let out = self.evaluate_string(&expr)?;
        if out == "NOT_FOUND" {
            Err(format!("no clickable element with text '{text}'"))
        } else {
            Ok(out)
        }
    }

    fn click_selector(&mut self, selector: &str) -> Result<String, String> {
        let expr = format!(
            "(() => {{ const el = document.querySelector({}); \
             if (!el) return 'NOT_FOUND'; el.scrollIntoView(); el.click(); return 'clicked'; }})()",
            js_string(selector)
        );
        let out = self.evaluate_string(&expr)?;
        if out == "NOT_FOUND" {
            Err(format!("no element matches selector '{selector}'"))
        } else {
            Ok(format!("clicked selector '{selector}'"))
        }
    }

    fn type_into(&mut self, selector: &str, text: &str) -> Result<String, String> {
        let expr = format!(
            "(() => {{ const el = document.querySelector({}); \
             if (!el) return 'NOT_FOUND'; el.focus(); \
             document.execCommand('selectAll', false, null); \
             document.execCommand('insertText', false, {}); \
             el.dispatchEvent(new Event('input', {{bubbles: true}})); \
             el.dispatchEvent(new Event('change', {{bubbles: true}})); \
             return 'typed'; }})()",
            js_string(selector),
            js_string(text)
        );
        let out = self.evaluate_string(&expr)?;
        if out == "NOT_FOUND" {
            Err(format!("no element matches selector '{selector}'"))
        } else {
            Ok(format!("typed {} chars into '{selector}'", text.chars().count()))
        }
    }

    fn read_page(&mut self) -> Result<String, String> {
        self.evaluate_string(
            "(() => 'URL: ' + location.href + '\\nTitle: ' + document.title + \
             '\\n\\n' + (document.body ? document.body.innerText.slice(0, 20000) : ''))()",
        )
    }

    fn scroll(&mut self, dy: i32) -> Result<String, String> {
        self.evaluate_string(&format!(
            "(() => {{ window.scrollBy(0, {dy}); return 'scrolled to y=' + window.scrollY; }})()"
        ))
    }

    fn list_tabs(&mut self) -> Result<Vec<TabInfo>, String> {
        Ok(self.page_targets()?.into_iter().map(|(_, info)| info).collect())
    }

    fn open_tab(&mut self, url: &str) -> Result<String, String> {
        let url = normalize_url(url);
        self.call("Target.createTarget", json::obj(vec![("url", json::s(&url))]))?;
        Ok(format!("opened new tab {url} (switch to it to drive it)"))
    }

    fn close_tab(&mut self, index: u32) -> Result<String, String> {
        let targets = self.page_targets()?;
        let Some((target_id, info)) = targets.get(index as usize) else {
            return Err(format!("no tab {index} ({} open)", targets.len()));
        };
        if target_id.is_empty() {
            return Err(format!("tab {index} missing targetId in CDP response"));
        }
        self.call(
            "Target.closeTarget",
            json::obj(vec![("targetId", json::s(target_id))]),
        )?;
        Ok(format!("closed tab {index} ({})", info.url))
    }

    fn switch_tab(&mut self, index: u32) -> Result<String, String> {
        let targets = self.page_targets()?;
        let Some((target_id, info)) = targets.get(index as usize) else {
            return Err(format!("no tab {index} ({} open)", targets.len()));
        };
        if target_id.is_empty() {
            return Err(format!("tab {index} missing targetId in CDP response"));
        }
        let target_id = target_id.clone();
        let target_url = info.url.clone();
        let _ = self.call(
            "Target.activateTarget",
            json::obj(vec![("targetId", json::s(&target_id))]),
        );
        let path = format!("/devtools/page/{target_id}");
        self.ws = ws::WsConnection::connect(&self.host, self.port, &path)?;
        self.url = target_url.clone();
        let _ = self.call("Page.enable", json::obj(vec![]));
        let _ = self.call("Runtime.enable", json::obj(vec![]));
        Ok(format!("switched to tab {index} ({target_url})"))
    }

    fn back(&mut self) -> Result<String, String> {
        self.evaluate_string("(() => { history.back(); return 'back'; })()")
    }

    fn forward(&mut self) -> Result<String, String> {
        self.evaluate_string("(() => { history.forward(); return 'forward'; })()")
    }

    fn current_url(&self) -> String {
        self.url.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::ws::*;
    use super::*;

    #[test]
    fn sha1_and_accept_vectors() {
        // FIPS 180-1 example and RFC 6455 handshake example.
        let digest = sha1(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn frame_round_trip() {
        for payload in [b"hi".to_vec(), vec![b'x'; 200], vec![b'y'; 70_000]] {
            let frame = encode_frame(OP_TEXT, &payload);
            let (fin, opcode, decoded, consumed) = decode_frame(&frame).unwrap().unwrap();
            assert!(fin);
            assert_eq!(opcode, OP_TEXT);
            assert_eq!(decoded, payload);
            assert_eq!(consumed, frame.len());
        }
        // Partial frame -> need more bytes.
        assert!(decode_frame(&[0x81]).unwrap().is_none());
    }

    #[test]
    fn mock_browser_flow() {
        let mut b = MockBrowser::default();
        b.navigate("example.com").unwrap();
        assert_eq!(b.current_url(), "https://example.com/");
        let text = b.read_page().unwrap();
        assert!(text.contains("Example Domain"), "{text}");
        b.click_text("More information").unwrap();
        assert!(b.current_url().contains("iana.org"));
        b.back().unwrap();
        assert_eq!(b.current_url(), "https://example.com/");
        b.open_tab("https://example.com/").unwrap();
        assert_eq!(b.list_tabs().unwrap().len(), 2);
        b.switch_tab(0).unwrap();
        b.close_tab(1).unwrap();
        assert_eq!(b.list_tabs().unwrap().len(), 1);
        assert!(b.click_text("nonexistent thing").is_err());
    }
}
