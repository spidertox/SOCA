//! JSON for the agent <-> controller wire format (std-only).
//!
//! Wire shapes are deliberately flat so the KSHANA loop, the Kotlin
//! layer and an LLM can all produce/consume them without a JSON library:
//! ```text
//! {"kind":"tap","x":0.5,"y":0.8}
//! {"kind":"type_text","text":"namaste"}
//! {"kind":"open_app","package":"com.whatsapp"}
//! {"kind":"terminal_exec","command":"ls"}
//! {"kind":"done","summary":"kaam ho gaya"}
//! ```
//! Underneath sits a small complete JSON parser/encoder ([`Value`]),
//! because planner responses and CDP messages are genuinely nested.
//! The parser is strict: trailing garbage, bad escapes, unescaped
//! control characters and over-deep nesting are errors, not guesses.

use crate::types::{
    Action, ActionResult, BrowserAction, ComputerAction, Control, Observation, TerminalAction,
};

/// Maximum nesting depth accepted by the parser (stack safety).
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    /// Insertion-ordered object (wire output stays deterministic).
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn is_obj(&self) -> bool {
        matches!(self, Value::Obj(_))
    }

    /// Encode to compact JSON.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Num(n) => out.push_str(&format_num(*n)),
            Value::Str(s) => {
                out.push('"');
                out.push_str(&escape(s));
                out.push('"');
            }
            Value::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            Value::Obj(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    out.push_str(&escape(k));
                    out.push_str("\":");
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

/// Integers print without a decimal point; other finite values use the
/// shortest round-trip form Rust gives us. Non-finite becomes `null`
/// (JSON has no NaN/Infinity).
pub fn format_num(n: f64) -> String {
    if !n.is_finite() {
        return "null".to_string();
    }
    if n == n.trunc() && n.abs() < 9.007_199_254_740_992e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Convenience constructor for flat string-valued objects.
pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
pub fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

// ---------------------------------------------------------------- parser

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        self.ws();
        if self.bump() == Some(b) {
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", b as char, self.pos))
        }
    }
    fn literal(&mut self, lit: &str, value: Value) -> Result<Value, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting too deep".into());
        }
        self.ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::Obj(pairs));
                }
                loop {
                    self.ws();
                    let key = match self.value(depth + 1)? {
                        Value::Str(k) => k,
                        _ => return Err(format!("object key must be a string at byte {}", self.pos)),
                    };
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    self.ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b'}') => break,
                        other => {
                            return Err(format!(
                                "expected ',' or '}}' in object, got {:?} at byte {}",
                                other.map(|b| b as char),
                                self.pos
                            ))
                        }
                    }
                }
                Ok(Value::Obj(pairs))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b']') => break,
                        other => {
                            return Err(format!(
                                "expected ',' or ']' in array, got {:?} at byte {}",
                                other.map(|b| b as char),
                                self.pos
                            ))
                        }
                    }
                }
                Ok(Value::Arr(items))
            }
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            other => Err(format!(
                "unexpected character {:?} at byte {}",
                other.map(|b| b as char),
                self.pos
            )),
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "number is not UTF-8".to_string())?;
        text.parse::<f64>()
            .map(Value::Num)
            .map_err(|_| format!("invalid number '{text}'"))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut n: u32 = 0;
        for _ in 0..4 {
            let b = self.bump().ok_or("truncated \\u escape")?;
            let digit = (b as char).to_digit(16).ok_or("bad hex in \\u escape")?;
            n = n * 16 + digit;
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String, String> {
        // Caller verified the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = self.bump().ok_or("unterminated string")?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.bump().ok_or("unterminated escape")?;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // High surrogate: expect \uDC00..\uDFFF next.
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err("lone high surrogate in string".into());
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("invalid low surrogate in string".into());
                                }
                                let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(cp).ok_or("bad code point")?);
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone low surrogate in string".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("bad code point")?);
                            }
                        }
                        _ => return Err(format!("invalid escape '\\{}'", e as char)),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in string".into()),
                _ => {
                    // Reassemble one UTF-8 scalar from its lead byte.
                    let lead_len = if b < 0x80 {
                        1
                    } else if b >= 0xF0 {
                        4
                    } else if b >= 0xE0 {
                        3
                    } else if b >= 0xC0 {
                        2
                    } else {
                        return Err("invalid UTF-8 in string".into());
                    };
                    let start = self.pos - 1;
                    self.pos += lead_len - 1;
                    if self.pos > self.bytes.len() {
                        return Err("truncated UTF-8 in string".into());
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in string".to_string())?;
                    out.push_str(slice);
                }
            }
        }
    }
}

/// Parse a complete JSON document. Trailing non-whitespace is an error.
pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser { bytes: text.as_bytes(), pos: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing characters after JSON at byte {}", p.pos));
    }
    Ok(v)
}

// ------------------------------------------------------- flat field access

/// Extract a string field from a JSON object (nested values are parsed
/// properly, so a `"text"` inside a nested object never matches first).
pub fn get_string(json: &str, key: &str) -> Option<String> {
    parse(json).ok()?.get(key)?.as_str().map(|v| v.to_string())
}

pub fn get_f64(json: &str, key: &str) -> Option<f64> {
    parse(json).ok()?.get(key)?.as_f64()
}

pub fn get_bool(json: &str, key: &str) -> Option<bool> {
    parse(json).ok()?.get(key)?.as_bool()
}

// ---------------------------------------------------------------- actions

pub fn action_to_value(a: &Action) -> Value {
    let num = |n: f32| Value::Num(n as f64);
    match a {
        Action::Computer(c) => match c {
            ComputerAction::Tap { x, y } => {
                obj(vec![("kind", s("tap")), ("x", num(*x)), ("y", num(*y))])
            }
            ComputerAction::TapControl { id } => {
                obj(vec![("kind", s("tap_control")), ("id", s(id))])
            }
            ComputerAction::LongPress { x, y } => {
                obj(vec![("kind", s("long_press")), ("x", num(*x)), ("y", num(*y))])
            }
            ComputerAction::Swipe { x1, y1, x2, y2, duration_ms } => obj(vec![
                ("kind", s("swipe")),
                ("x1", num(*x1)),
                ("y1", num(*y1)),
                ("x2", num(*x2)),
                ("y2", num(*y2)),
                ("duration_ms", Value::Num(*duration_ms as f64)),
            ]),
            ComputerAction::TypeText { text } => {
                obj(vec![("kind", s("type_text")), ("text", s(text))])
            }
            ComputerAction::PressKey { key } => {
                obj(vec![("kind", s("press_key")), ("key", s(key))])
            }
            ComputerAction::Back => obj(vec![("kind", s("back"))]),
            ComputerAction::Home => obj(vec![("kind", s("home"))]),
            ComputerAction::Recents => obj(vec![("kind", s("recents"))]),
            ComputerAction::OpenApp { package } => {
                obj(vec![("kind", s("open_app")), ("package", s(package))])
            }
            ComputerAction::Wait { ms } => {
                obj(vec![("kind", s("wait")), ("ms", Value::Num(*ms as f64))])
            }
        },
        Action::Browser(b) => match b {
            BrowserAction::Navigate { url } => {
                obj(vec![("kind", s("browser_navigate")), ("url", s(url))])
            }
            BrowserAction::ClickText { text } => {
                obj(vec![("kind", s("browser_click")), ("text", s(text))])
            }
            BrowserAction::ClickSelector { selector } => obj(vec![
                ("kind", s("browser_click_selector")),
                ("selector", s(selector)),
            ]),
            BrowserAction::ReadPage => obj(vec![("kind", s("browser_read"))]),
            BrowserAction::TypeInto { selector, text } => obj(vec![
                ("kind", s("browser_type")),
                ("selector", s(selector)),
                ("text", s(text)),
            ]),
            BrowserAction::Scroll { dy } => {
                obj(vec![("kind", s("browser_scroll")), ("dy", Value::Num(*dy as f64))])
            }
            BrowserAction::ListTabs => obj(vec![("kind", s("browser_tabs"))]),
            BrowserAction::OpenTab { url } => {
                obj(vec![("kind", s("browser_open_tab")), ("url", s(url))])
            }
            BrowserAction::CloseTab { index } => obj(vec![
                ("kind", s("browser_close_tab")),
                ("index", Value::Num(*index as f64)),
            ]),
            BrowserAction::SwitchTab { index } => obj(vec![
                ("kind", s("browser_switch_tab")),
                ("index", Value::Num(*index as f64)),
            ]),
            BrowserAction::Back => obj(vec![("kind", s("browser_back"))]),
            BrowserAction::Forward => obj(vec![("kind", s("browser_forward"))]),
        },
        Action::Terminal(t) => match t {
            TerminalAction::Exec { command, timeout_ms, cwd } => {
                let mut pairs = vec![("kind", s("terminal_exec")), ("command", s(command))];
                if *timeout_ms != 0 {
                    pairs.push(("timeout_ms", Value::Num(*timeout_ms as f64)));
                }
                if !cwd.is_empty() {
                    pairs.push(("cwd", s(cwd)));
                }
                obj(pairs)
            }
            TerminalAction::ReadFile { path } => {
                obj(vec![("kind", s("terminal_read_file")), ("path", s(path))])
            }
            TerminalAction::WriteFile { path, content } => obj(vec![
                ("kind", s("terminal_write_file")),
                ("path", s(path)),
                ("content", s(content)),
            ]),
            TerminalAction::ListDir { path } => {
                obj(vec![("kind", s("terminal_list_dir")), ("path", s(path))])
            }
        },
        Action::Done { summary } => obj(vec![("kind", s("done")), ("summary", s(summary))]),
    }
}

pub fn action_to_json(a: &Action) -> String {
    action_to_value(a).encode()
}

/// Decode an action from a parsed JSON object.
///
/// Required fields must be present and correctly typed — silently
/// defaulting a missing `x` to 0.0 would tap the corner of the screen.
/// Range validation lives in `planner::parse_action` (the LLM-facing
/// strict parser); this decoder is for trusted wire peers.
pub fn action_from_value(v: &Value) -> Result<Action, String> {
    if !v.is_obj() {
        return Err("action must be a JSON object".into());
    }
    let kind = v
        .get("kind")
        .and_then(|k| k.as_str())
        .ok_or("action missing string field 'kind'")?;
    let req_s = |key: &str| -> Result<String, String> {
        v.get(key)
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
            .ok_or_else(|| format!("action '{kind}' missing string field '{key}'"))
    };
    let opt_s = |key: &str| -> String {
        v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
    };
    let req_f = |key: &str| -> Result<f32, String> {
        v.get(key)
            .and_then(|x| x.as_f64())
            .map(|x| x as f32)
            .ok_or_else(|| format!("action '{kind}' missing numeric field '{key}'"))
    };
    let opt_u = |key: &str, default: u32| -> u32 {
        v.get(key).and_then(|x| x.as_f64()).map(|x| x.max(0.0) as u32).unwrap_or(default)
    };
    Ok(match kind {
        "tap" => Action::Computer(ComputerAction::Tap { x: req_f("x")?, y: req_f("y")? }),
        "tap_control" => Action::Computer(ComputerAction::TapControl { id: req_s("id")? }),
        "long_press" => {
            Action::Computer(ComputerAction::LongPress { x: req_f("x")?, y: req_f("y")? })
        }
        "swipe" => Action::Computer(ComputerAction::Swipe {
            x1: req_f("x1")?,
            y1: req_f("y1")?,
            x2: req_f("x2")?,
            y2: req_f("y2")?,
            duration_ms: opt_u("duration_ms", 300),
        }),
        "type_text" => Action::Computer(ComputerAction::TypeText { text: req_s("text")? }),
        "press_key" => Action::Computer(ComputerAction::PressKey { key: req_s("key")? }),
        "back" => Action::Computer(ComputerAction::Back),
        "home" => Action::Computer(ComputerAction::Home),
        "recents" => Action::Computer(ComputerAction::Recents),
        "open_app" => Action::Computer(ComputerAction::OpenApp { package: req_s("package")? }),
        "wait" => Action::Computer(ComputerAction::Wait { ms: opt_u("ms", 500) }),
        "browser_navigate" => Action::Browser(BrowserAction::Navigate { url: req_s("url")? }),
        "browser_click" => Action::Browser(BrowserAction::ClickText { text: req_s("text")? }),
        "browser_click_selector" => {
            Action::Browser(BrowserAction::ClickSelector { selector: req_s("selector")? })
        }
        "browser_read" => Action::Browser(BrowserAction::ReadPage),
        "browser_type" => Action::Browser(BrowserAction::TypeInto {
            selector: req_s("selector")?,
            text: req_s("text")?,
        }),
        "browser_scroll" => Action::Browser(BrowserAction::Scroll {
            dy: v.get("dy").and_then(|x| x.as_f64()).unwrap_or(0.0) as i32,
        }),
        "browser_tabs" => Action::Browser(BrowserAction::ListTabs),
        "browser_open_tab" => Action::Browser(BrowserAction::OpenTab { url: req_s("url")? }),
        "browser_close_tab" => {
            Action::Browser(BrowserAction::CloseTab { index: opt_u("index", 0) })
        }
        "browser_switch_tab" => {
            Action::Browser(BrowserAction::SwitchTab { index: opt_u("index", 0) })
        }
        "browser_back" => Action::Browser(BrowserAction::Back),
        "browser_forward" => Action::Browser(BrowserAction::Forward),
        "terminal_exec" => Action::Terminal(TerminalAction::Exec {
            command: req_s("command")?,
            timeout_ms: opt_u("timeout_ms", 0),
            cwd: opt_s("cwd"),
        }),
        "terminal_read_file" => {
            Action::Terminal(TerminalAction::ReadFile { path: req_s("path")? })
        }
        "terminal_write_file" => Action::Terminal(TerminalAction::WriteFile {
            path: req_s("path")?,
            content: req_s("content")?,
        }),
        "terminal_list_dir" => {
            Action::Terminal(TerminalAction::ListDir { path: opt_s("path") })
        }
        "done" => Action::Done { summary: opt_s("summary") },
        other => return Err(format!("unknown action kind: {other}")),
    })
}

pub fn action_from_json(json: &str) -> Result<Action, String> {
    action_from_value(&parse(json)?)
}

// ----------------------------------------------------- observation/result

pub fn control_to_value(c: &Control) -> Value {
    obj(vec![
        ("id", s(&c.id)),
        ("text", s(&c.text)),
        ("content_desc", s(&c.content_desc)),
        ("class", s(&c.class_name)),
        ("clickable", Value::Bool(c.clickable)),
        ("editable", Value::Bool(c.editable)),
        ("focused", Value::Bool(c.focused)),
        ("password", Value::Bool(c.password)),
        (
            "bounds",
            Value::Arr(c.bounds.iter().map(|b| Value::Num(*b as f64)).collect()),
        ),
    ])
}

pub fn observation_to_value(o: &Observation) -> Value {
    obj(vec![
        ("package", s(&o.package)),
        ("activity", s(&o.activity)),
        ("screen_w", Value::Num(o.screen_w as f64)),
        ("screen_h", Value::Num(o.screen_h as f64)),
        ("timestamp_ms", Value::Num(o.timestamp_ms as f64)),
        (
            "controls",
            Value::Arr(o.controls.iter().map(control_to_value).collect()),
        ),
        ("screenshot_b64", s(&o.screenshot_b64)),
    ])
}

pub fn observation_to_json(o: &Observation) -> String {
    observation_to_value(o).encode()
}

pub fn observation_from_value(v: &Value) -> Result<Observation, String> {
    if !v.is_obj() {
        return Err("observation must be a JSON object".into());
    }
    let gs = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let gu = |k: &str| v.get(k).and_then(|x| x.as_f64()).map(|x| x.max(0.0) as u64).unwrap_or(0);
    let mut controls = Vec::new();
    if let Some(items) = v.get("controls").and_then(|c| c.as_arr()) {
        for item in items {
            let cs = |k: &str| item.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let cb = |k: &str| item.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
            let mut bounds = [0f32; 4];
            if let Some(b) = item.get("bounds").and_then(|x| x.as_arr()) {
                for (i, slot) in bounds.iter_mut().enumerate() {
                    *slot = b.get(i).and_then(|x| x.as_f64()).unwrap_or(0.0) as f32;
                }
            }
            controls.push(Control {
                id: cs("id"),
                text: cs("text"),
                content_desc: cs("content_desc"),
                class_name: cs("class"),
                clickable: cb("clickable"),
                editable: cb("editable"),
                focused: cb("focused"),
                password: cb("password"),
                bounds,
            });
        }
    }
    Ok(Observation {
        package: gs("package"),
        activity: gs("activity"),
        controls,
        screenshot_b64: gs("screenshot_b64"),
        screen_w: gu("screen_w") as u32,
        screen_h: gu("screen_h") as u32,
        timestamp_ms: gu("timestamp_ms"),
    })
}

pub fn observation_from_json(json: &str) -> Result<Observation, String> {
    observation_from_value(&parse(json)?)
}

pub fn result_to_value(r: &ActionResult) -> Value {
    obj(vec![
        ("ok", Value::Bool(r.ok)),
        ("message", s(&r.message)),
        ("output", s(&r.output)),
    ])
}

pub fn result_to_json(r: &ActionResult) -> String {
    result_to_value(r).encode()
}

pub fn result_from_json(json: &str) -> Result<ActionResult, String> {
    let v = parse(json)?;
    Ok(ActionResult {
        ok: v.get("ok").and_then(|x| x.as_bool()).ok_or("result missing bool 'ok'")?,
        message: v.get("message").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        output: v.get("output").and_then(|x| x.as_str()).unwrap_or("").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_and_escapes() {
        let v = parse(r#"{"a":[1,-2.5e2,true,null,"x\né😀"],"b":{"c":"d"}}"#).unwrap();
        assert_eq!(v.get("b").unwrap().get("c").unwrap().as_str(), Some("d"));
        let arr = v.get("a").unwrap().as_arr().unwrap();
        assert_eq!(arr[1].as_f64(), Some(-250.0));
        assert_eq!(arr[4].as_str(), Some("x\né😀"));
        // Round-trip through the encoder.
        assert_eq!(parse(&v.encode()).unwrap(), v);
    }

    #[test]
    fn rejects_garbage() {
        for bad in ["", "{", "[1,]", "{\"a\":}", "tru", "01", "\"unterminated", "{} extra", "{'a':1}"] {
            assert!(parse(bad).is_err(), "should reject: {bad:?}");
        }
        let deep = "[".repeat(200);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn encode_escapes_control_chars() {
        let v = s("a\"b\\c\u{01}d");
        assert_eq!(v.encode(), "\"a\\\"b\\\\c\\u0001d\"");
        assert_eq!(parse(&v.encode()).unwrap(), v);
    }
}
