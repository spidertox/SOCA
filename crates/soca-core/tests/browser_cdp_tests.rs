//! Integration tests for CdpClientWs tab operations (list_tabs, open_tab,
//! close_tab, switch_tab) against a localhost RFC 6455 WebSocket CDP server.

use soca_core::browser::{CdpClient, CdpClientWs};
use soca_core::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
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

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let b0 = c[0] as u32;
        let b1 = if c.len() > 1 { c[1] as u32 } else { 0 };
        let b2 = if c.len() > 2 { c[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn ws_handshake(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
    };
    let req = String::from_utf8_lossy(&buf[..end]).to_string();
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let key = req
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
        })
        .unwrap();
    let accept = b64(&sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()));
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).unwrap();
    path
}

fn recv_ws_text(stream: &mut TcpStream) -> Option<String> {
    let mut hdr = [0u8; 2];
    if stream.read_exact(&mut hdr).is_err() {
        return None;
    }
    let opcode = hdr[0] & 0x0f;
    if opcode == 8 {
        return None;
    }
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).ok()?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).ok()?;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some(String::from_utf8(payload).unwrap())
}

fn send_ws_text(stream: &mut TcpStream, text: &str) {
    let data = text.as_bytes();
    let mut frame = vec![0x81];
    if data.len() < 126 {
        frame.push(data.len() as u8);
    } else {
        frame.push(126);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(data);
    let _ = stream.write_all(&frame);
}

#[derive(Clone)]
struct Tab {
    id: String,
    url: String,
    title: String,
}

#[test]
fn cdp_close_and_switch_tab_work_over_websocket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let tabs = Arc::new(Mutex::new(vec![
        Tab {
            id: "tab-a".into(),
            url: "https://one.example/".into(),
            title: "One".into(),
        },
        Tab {
            id: "tab-b".into(),
            url: "https://two.example/".into(),
            title: "Two".into(),
        },
    ]));
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let closed_ids = Arc::new(Mutex::new(Vec::<String>::new()));

    let tabs_bg = tabs.clone();
    let paths_bg = seen_paths.clone();
    let closed_bg = closed_ids.clone();

    std::thread::spawn(move || {
        // Accept up to 2 connections concurrently (matches real Chrome CDP).
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let tabs_conn = tabs_bg.clone();
            let paths_conn = paths_bg.clone();
            let closed_conn = closed_bg.clone();
            std::thread::spawn(move || {
                let path = ws_handshake(&mut stream);
                paths_conn.lock().unwrap().push(path);
                while let Some(msg) = recv_ws_text(&mut stream) {
                    let v = json::parse(&msg).unwrap();
                    let id = v.get("id").and_then(|x| x.as_f64()).unwrap() as u64;
                    let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("");
                    let params = v.get("params");
                    let result = match method {
                        "Page.enable" | "Runtime.enable" | "Target.activateTarget" => {
                            json::obj(vec![])
                        }
                        "Target.getTargets" => {
                            let arr = tabs_conn
                                .lock()
                                .unwrap()
                                .iter()
                                .map(|t| {
                                    json::obj(vec![
                                        ("targetId", json::s(&t.id)),
                                        ("type", json::s("page")),
                                        ("url", json::s(&t.url)),
                                        ("title", json::s(&t.title)),
                                    ])
                                })
                                .collect();
                            json::obj(vec![("targetInfos", json::Value::Arr(arr))])
                        }
                        "Target.closeTarget" => {
                            let tid = params
                                .and_then(|p| p.get("targetId"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_string();
                            closed_conn.lock().unwrap().push(tid.clone());
                            tabs_conn.lock().unwrap().retain(|t| t.id != tid);
                            json::obj(vec![("success", json::Value::Bool(true))])
                        }
                        _ => json::obj(vec![]),
                    };
                    let reply = json::obj(vec![
                        ("id", json::Value::Num(id as f64)),
                        ("result", result),
                    ])
                    .encode();
                    send_ws_text(&mut stream, &reply);
                }
            });
        }
    });

    let mut client =
        CdpClientWs::connect(&format!("ws://127.0.0.1:{port}/devtools/page/tab-a")).unwrap();
    assert_eq!(client.list_tabs().unwrap().len(), 2);

    // Out-of-range close/switch fail cleanly.
    assert!(client.close_tab(9).is_err());
    assert!(client.switch_tab(9).is_err());

    // Switch to tab 1 (tab-b) -> reconnects to /devtools/page/tab-b.
    let msg = client.switch_tab(1).unwrap();
    assert!(msg.contains("two.example"), "{msg}");
    assert_eq!(client.current_url(), "https://two.example/");

    // Close tab 0 (tab-a) -> Target.closeTarget called with "tab-a".
    let closed_msg = client.close_tab(0).unwrap();
    assert!(closed_msg.contains("tab 0"), "{closed_msg}");
    assert_eq!(client.list_tabs().unwrap().len(), 1);
    assert_eq!(*closed_ids.lock().unwrap(), vec!["tab-a"]);
    assert_eq!(
        *seen_paths.lock().unwrap(),
        vec!["/devtools/page/tab-a", "/devtools/page/tab-b"]
    );
}
