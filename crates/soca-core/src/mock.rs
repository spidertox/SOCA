//! In-memory mock phone: launcher + messaging app + settings, with
//! the real terminal controller (sandboxed shell/files) and the mock
//! browser wired in. Lets the full agent loop and the HTTP server run
//! and be tested on desktop Linux with no Android device.
//!
//! Screens:
//! * Launcher (`com.android.launcher`): WhatsApp / Chrome / AntiTox
//!   Code / Settings icons.
//! * WhatsApp chat list -> tap a chat -> conversation with a message
//!   field and a Send button (policy approval applies, as on a real
//!   phone).
//! * Chrome / Settings: minimal single-screen apps.

use crate::browser::{BrowserController, MockBrowser};
use crate::terminal::TerminalController;
use crate::types::{
    now_ms, Action, ActionResult, ComputerAction, Control, Observation,
};
use crate::Transport;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct MockDevice {
    pub package: String,
    /// Open conversation name inside the messaging app, if any.
    pub open_chat: Option<String>,
    /// Text currently in the message field.
    pub typed: String,
    /// Messages actually sent: (chat, text).
    pub sent: Vec<(String, String)>,
    pub browser: BrowserController<MockBrowser>,
    pub terminal: TerminalController,
    pub log: Vec<String>,
}

impl MockDevice {
    /// Mock device with its own throwaway sandbox under the temp dir.
    pub fn new() -> Self {
        let n = SANDBOX_COUNTER.fetch_add(1, Ordering::SeqCst);
        let sandbox = std::env::temp_dir()
            .join(format!("soca-mock-{}-{n}", std::process::id()));
        Self::with_sandbox(sandbox)
    }

    pub fn with_sandbox(sandbox: PathBuf) -> Self {
        let terminal = TerminalController::new(&sandbox)
            .expect("mock sandbox must be creatable");
        MockDevice {
            package: "com.android.launcher".into(),
            open_chat: None,
            typed: String::new(),
            sent: Vec::new(),
            browser: BrowserController::new(MockBrowser::default()),
            terminal,
            log: Vec::new(),
        }
    }

    pub fn sandbox(&self) -> &std::path::Path {
        self.terminal.root()
    }

    fn screen(&self) -> Vec<Control> {
        match self.package.as_str() {
            "com.whatsapp" => match &self.open_chat {
                None => vec![
                    ctrl("c1", "WhatsApp", "TextView", false, false, [0.05, 0.04, 0.60, 0.09]),
                    ctrl("c2", "Shiv", "TextView", true, false, [0.05, 0.12, 0.95, 0.20]),
                    ctrl("c3", "Mom", "TextView", true, false, [0.05, 0.22, 0.95, 0.30]),
                    ctrl("c4", "AntiTox Team", "TextView", true, false, [0.05, 0.32, 0.95, 0.40]),
                ],
                Some(chat) => {
                    let mut field = ctrl(
                        "c2",
                        if self.typed.is_empty() { "Message" } else { &self.typed },
                        "EditText",
                        true,
                        true,
                        [0.05, 0.88, 0.80, 0.95],
                    );
                    field.focused = true;
                    vec![
                        ctrl("c1", chat, "TextView", false, false, [0.05, 0.04, 0.80, 0.09]),
                        field,
                        ctrl("c3", "Send", "ImageButton", true, false, [0.83, 0.88, 0.97, 0.95]),
                    ]
                }
            },
            "com.android.chrome" => vec![ctrl(
                "c1",
                "Search or type URL",
                "EditText",
                true,
                true,
                [0.05, 0.04, 0.95, 0.10],
            )],
            "com.android.settings" => vec![
                ctrl("c1", "Settings", "TextView", false, false, [0.05, 0.04, 0.60, 0.09]),
                ctrl("c2", "Wi-Fi", "TextView", true, false, [0.05, 0.12, 0.95, 0.20]),
                ctrl("c3", "Bluetooth", "TextView", true, false, [0.05, 0.22, 0.95, 0.30]),
            ],
            _ => vec![
                ctrl("c1", "WhatsApp", "TextView", true, false, [0.05, 0.20, 0.25, 0.30]),
                ctrl("c2", "Chrome", "TextView", true, false, [0.30, 0.20, 0.50, 0.30]),
                ctrl("c3", "AntiTox Code", "TextView", true, false, [0.55, 0.20, 0.75, 0.30]),
                ctrl("c4", "Settings", "TextView", true, false, [0.80, 0.20, 0.98, 0.30]),
            ],
        }
    }

    fn tap_control(&mut self, id: &str) -> ActionResult {
        let controls = self.screen();
        let Some(found) = controls.iter().find(|c| c.id == id) else {
            return ActionResult::fail(format!("no control {id} on screen"));
        };
        let label = found.label().to_string();
        match (self.package.as_str(), label.as_str()) {
            ("com.android.launcher", "WhatsApp") => {
                self.package = "com.whatsapp".into();
                ActionResult::ok("opened WhatsApp")
            }
            ("com.android.launcher", "Chrome") => {
                self.package = "com.android.chrome".into();
                ActionResult::ok("opened Chrome")
            }
            ("com.android.launcher", "Settings") => {
                self.package = "com.android.settings".into();
                ActionResult::ok("opened Settings")
            }
            ("com.whatsapp", "Send") => {
                let text = std::mem::take(&mut self.typed);
                let chat = self.open_chat.clone().unwrap_or_default();
                self.sent.push((chat.clone(), text.clone()));
                ActionResult::ok_with(format!("sent message to {chat}"), text)
            }
            ("com.whatsapp", chat) if self.open_chat.is_none() && chat != "WhatsApp" => {
                self.open_chat = Some(chat.to_string());
                ActionResult::ok(format!("opened chat with {chat}"))
            }
            _ => ActionResult::ok(format!("tapped {label}")),
        }
    }
}

impl Default for MockDevice {
    fn default() -> Self {
        Self::new()
    }
}

fn ctrl(
    id: &str,
    text: &str,
    class: &str,
    clickable: bool,
    editable: bool,
    bounds: [f32; 4],
) -> Control {
    Control {
        id: id.into(),
        text: text.into(),
        content_desc: String::new(),
        class_name: format!("android.widget.{class}"),
        clickable,
        editable,
        focused: false,
        password: false,
        bounds,
    }
}

impl Transport for MockDevice {
    fn observe(&mut self) -> Result<Observation, String> {
        Ok(Observation {
            package: self.package.clone(),
            activity: ".MainActivity".into(),
            controls: self.screen(),
            screenshot_b64: String::new(), // mock: no real screenshot
            screen_w: 1080,
            screen_h: 2400,
            timestamp_ms: now_ms(),
        })
    }

    fn execute(&mut self, action: &Action) -> Result<ActionResult, String> {
        self.log.push(action.kind().to_string());
        Ok(match action {
            Action::Computer(c) => match c {
                ComputerAction::OpenApp { package } => {
                    self.package = package.clone();
                    if package != "com.whatsapp" {
                        self.open_chat = None;
                    }
                    ActionResult::ok(format!("opened {package}"))
                }
                ComputerAction::TapControl { id } => self.tap_control(id),
                ComputerAction::Tap { x, y } => {
                    // Resolve coordinates to a control, like a real
                    // Accessibility gesture landing on a view.
                    let controls = self.screen();
                    let hit = controls
                        .iter()
                        .filter(|c| c.contains(*x, *y))
                        .min_by_key(|c| {
                            ((c.bounds[2] - c.bounds[0]) * (c.bounds[3] - c.bounds[1])
                                * 1_000_000.0) as i64
                        })
                        .map(|c| c.id.clone());
                    match hit {
                        Some(id) => self.tap_control(&id),
                        None => ActionResult::ok(format!("tapped {x:.2},{y:.2} (no control)")),
                    }
                }
                ComputerAction::TypeText { text } => {
                    self.typed.push_str(text);
                    ActionResult::ok(format!("typed {} chars", text.chars().count()))
                }
                ComputerAction::PressKey { key } => {
                    if key == "enter" && self.package == "com.whatsapp" && self.open_chat.is_some() {
                        self.tap_control("c3")
                    } else {
                        ActionResult::ok(format!("pressed {key}"))
                    }
                }
                ComputerAction::Back => {
                    if self.open_chat.is_some() {
                        self.open_chat = None;
                        ActionResult::ok("back to chat list")
                    } else {
                        self.package = "com.android.launcher".into();
                        ActionResult::ok("back to launcher")
                    }
                }
                ComputerAction::Home => {
                    self.package = "com.android.launcher".into();
                    self.open_chat = None;
                    ActionResult::ok("home")
                }
                ComputerAction::Wait { ms } => {
                    // Cap real sleeping in the mock so tests stay fast.
                    std::thread::sleep(std::time::Duration::from_millis((*ms).min(50) as u64));
                    ActionResult::ok(format!("waited {ms} ms"))
                }
                other => ActionResult::ok(format!("mock computer: {other:?}")),
            },
            Action::Browser(b) => {
                self.package = "com.android.chrome".into();
                self.browser.execute(b)
            }
            Action::Terminal(t) => self.terminal.execute(t),
            Action::Done { summary } => ActionResult::ok(format!("done: {summary}")),
        })
    }
}
