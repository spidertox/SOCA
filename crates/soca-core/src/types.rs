//! Controller API types: observations in, actions out.
//!
//! Coordinates are normalized `0.0..=1.0` of the screen so the same plan
//! works across phone resolutions. The Android (Kotlin) layer converts
//! them to pixels; desktop/mock transports use them directly.
//!
//! Three controllers, mirroring the NOCA shape adapted for a phone:
//! * **Computer** — screen input via the Accessibility Service.
//! * **Browser** — CDP-style page operations in a controlled browser.
//! * **Terminal** — shell + files inside the AntiTox sandbox directory.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch (0 if the clock is before it).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One UI control read from the Android Accessibility tree.
#[derive(Debug, Clone, PartialEq)]
pub struct Control {
    /// Stable id within one observation, e.g. `"c7"`. The agent taps by
    /// id when possible; raw coordinates are the fallback.
    pub id: String,
    pub text: String,
    /// Content description (accessibility label), often set when `text`
    /// is empty (icon buttons such as Send).
    pub content_desc: String,
    pub class_name: String,
    pub clickable: bool,
    pub editable: bool,
    pub focused: bool,
    /// True when Android marks the field as a password field.
    pub password: bool,
    /// Normalized bounds: `[left, top, right, bottom]`, each `0.0..=1.0`.
    pub bounds: [f32; 4],
}

impl Control {
    pub fn new(id: impl Into<String>, text: impl Into<String>) -> Self {
        Control {
            id: id.into(),
            text: text.into(),
            content_desc: String::new(),
            class_name: String::new(),
            clickable: false,
            editable: false,
            focused: false,
            password: false,
            bounds: [0.0, 0.0, 0.0, 0.0],
        }
    }

    /// Human label: visible text, else the accessibility description.
    pub fn label(&self) -> &str {
        if self.text.is_empty() {
            &self.content_desc
        } else {
            &self.text
        }
    }

    pub fn center(&self) -> (f32, f32) {
        (
            (self.bounds[0] + self.bounds[2]) / 2.0,
            (self.bounds[1] + self.bounds[3]) / 2.0,
        )
    }

    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.bounds[0] && x <= self.bounds[2] && y >= self.bounds[1] && y <= self.bounds[3]
    }
}

/// What the agent sees at one step.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    /// Foreground app package, e.g. `"com.whatsapp"`.
    pub package: String,
    pub activity: String,
    pub controls: Vec<Control>,
    /// Base64 PNG screenshot (MediaProjection). Empty when not captured
    /// or when the foreground app blocks capture (`FLAG_SECURE`). The
    /// planner prompt references it by size only — never inlines it —
    /// so a vision model integration can attach it out of band.
    pub screenshot_b64: String,
    pub screen_w: u32,
    pub screen_h: u32,
    /// When this observation was taken, ms since epoch.
    pub timestamp_ms: u64,
}

impl Default for Observation {
    fn default() -> Self {
        Observation {
            package: String::new(),
            activity: String::new(),
            controls: Vec::new(),
            screenshot_b64: String::new(),
            screen_w: 0,
            screen_h: 0,
            timestamp_ms: now_ms(),
        }
    }
}

impl Observation {
    pub fn find_by_id(&self, id: &str) -> Option<&Control> {
        self.controls.iter().find(|c| c.id == id)
    }

    pub fn find_by_text(&self, needle: &str) -> Option<&Control> {
        let n = needle.to_lowercase();
        self.controls
            .iter()
            .find(|c| c.label().to_lowercase().contains(&n))
    }

    /// Smallest control containing the point (most specific target).
    pub fn control_at(&self, x: f32, y: f32) -> Option<&Control> {
        self.controls
            .iter()
            .filter(|c| c.contains(x, y))
            .min_by(|a, b| {
                let area = |c: &Control| (c.bounds[2] - c.bounds[0]) * (c.bounds[3] - c.bounds[1]);
                area(a).partial_cmp(&area(b)).unwrap_or(std::cmp::Ordering::Equal)
            })
    }

    pub fn focused_control(&self) -> Option<&Control> {
        self.controls.iter().find(|c| c.focused)
    }
}

/// Computer controller: phone screen input (Accessibility gestures).
#[derive(Debug, Clone, PartialEq)]
pub enum ComputerAction {
    Tap { x: f32, y: f32 },
    TapControl { id: String },
    LongPress { x: f32, y: f32 },
    Swipe { x1: f32, y1: f32, x2: f32, y2: f32, duration_ms: u32 },
    TypeText { text: String },
    /// Named key: "enter", "delete", "tab", "escape", "space", ...
    PressKey { key: String },
    Back,
    Home,
    Recents,
    OpenApp { package: String },
    Wait { ms: u32 },
}

/// Browser controller: CDP-style page operations.
#[derive(Debug, Clone, PartialEq)]
pub enum BrowserAction {
    Navigate { url: String },
    ClickText { text: String },
    ClickSelector { selector: String },
    ReadPage,
    TypeInto { selector: String, text: String },
    Scroll { dy: i32 },
    ListTabs,
    OpenTab { url: String },
    CloseTab { index: u32 },
    SwitchTab { index: u32 },
    Back,
    Forward,
}

/// Terminal controller: sandbox shell + files. Paths are interpreted
/// relative to the sandbox root unless absolute-and-inside it; the
/// terminal controller jails every path (see `terminal` module).
#[derive(Debug, Clone, PartialEq)]
pub enum TerminalAction {
    /// `timeout_ms == 0` means "controller default".
    Exec { command: String, timeout_ms: u32, cwd: String },
    ReadFile { path: String },
    WriteFile { path: String, content: String },
    ListDir { path: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Computer(ComputerAction),
    Browser(BrowserAction),
    Terminal(TerminalAction),
    /// Agent declares the task finished, with a human-readable summary.
    Done { summary: String },
}

impl Action {
    /// Short stable name used in logs, JSON and policy rules.
    pub fn kind(&self) -> &'static str {
        match self {
            Action::Computer(c) => match c {
                ComputerAction::Tap { .. } => "tap",
                ComputerAction::TapControl { .. } => "tap_control",
                ComputerAction::LongPress { .. } => "long_press",
                ComputerAction::Swipe { .. } => "swipe",
                ComputerAction::TypeText { .. } => "type_text",
                ComputerAction::PressKey { .. } => "press_key",
                ComputerAction::Back => "back",
                ComputerAction::Home => "home",
                ComputerAction::Recents => "recents",
                ComputerAction::OpenApp { .. } => "open_app",
                ComputerAction::Wait { .. } => "wait",
            },
            Action::Browser(b) => match b {
                BrowserAction::Navigate { .. } => "browser_navigate",
                BrowserAction::ClickText { .. } => "browser_click",
                BrowserAction::ClickSelector { .. } => "browser_click_selector",
                BrowserAction::ReadPage => "browser_read",
                BrowserAction::TypeInto { .. } => "browser_type",
                BrowserAction::Scroll { .. } => "browser_scroll",
                BrowserAction::ListTabs => "browser_tabs",
                BrowserAction::OpenTab { .. } => "browser_open_tab",
                BrowserAction::CloseTab { .. } => "browser_close_tab",
                BrowserAction::SwitchTab { .. } => "browser_switch_tab",
                BrowserAction::Back => "browser_back",
                BrowserAction::Forward => "browser_forward",
            },
            Action::Terminal(t) => match t {
                TerminalAction::Exec { .. } => "terminal_exec",
                TerminalAction::ReadFile { .. } => "terminal_read_file",
                TerminalAction::WriteFile { .. } => "terminal_write_file",
                TerminalAction::ListDir { .. } => "terminal_list_dir",
            },
            Action::Done { .. } => "done",
        }
    }

    /// True when the action can change state outside the agent
    /// (send, pay, delete, submit, write...). Strict-mode policy
    /// requires approval for these.
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Action::Computer(ComputerAction::Wait { .. })
                | Action::Browser(BrowserAction::ReadPage)
                | Action::Browser(BrowserAction::ListTabs)
                | Action::Terminal(TerminalAction::ReadFile { .. })
                | Action::Terminal(TerminalAction::ListDir { .. })
                | Action::Done { .. }
        )
    }

    /// Typed text carried by this action, if any (for secret checks and
    /// audit redaction).
    pub fn typed_text(&self) -> Option<&str> {
        match self {
            Action::Computer(ComputerAction::TypeText { text }) => Some(text),
            Action::Browser(BrowserAction::TypeInto { text, .. }) => Some(text),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionResult {
    pub ok: bool,
    pub message: String,
    /// Controller output: page text, command stdout, file content...
    pub output: String,
}

impl ActionResult {
    pub fn ok(message: impl Into<String>) -> Self {
        ActionResult { ok: true, message: message.into(), output: String::new() }
    }
    pub fn ok_with(message: impl Into<String>, output: impl Into<String>) -> Self {
        ActionResult { ok: true, message: message.into(), output: output.into() }
    }
    pub fn fail(message: impl Into<String>) -> Self {
        ActionResult { ok: false, message: message.into(), output: String::new() }
    }
    pub fn fail_with(message: impl Into<String>, output: impl Into<String>) -> Self {
        ActionResult { ok: false, message: message.into(), output: output.into() }
    }
}
