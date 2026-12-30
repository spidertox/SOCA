//! soca-core — SOCA (SpiderTox Labs Open Computer Agent) core.
//!
//! Std-only on purpose: this crate must cross-compile for Android
//! (aarch64-linux-android) inside the AntiTox Code app, so it carries
//! zero external dependencies. Everything — JSON, WebSocket framing
//! for CDP, the HTTP chat client, SHA-1/base64 for the WS handshake —
//! is implemented here against `std`.
//!
//! Architecture (three controllers + policy + planner):
//! ```text
//!   planner (LLM) --Action--> policy --Allow--> Transport --> controllers
//!        ^                      |  Deny / NeedsApproval          |
//!        |                      v                                v
//!   Observation <--------- audit log (JSONL, append-only) <--- result
//! ```
//! * Computer controller -> Android Accessibility Service + MediaProjection
//! * Browser controller  -> CDP (Chrome DevTools Protocol) over WebSocket
//! * Terminal controller -> AntiTox sandbox shell + jailed files
//!
//! The agent never touches Android directly: it sends [`Action`]s and
//! receives [`Observation`]s through a [`Transport`], and every action
//! passes the [`Policy`] engine first. On desktop/tests,
//! [`mock::MockDevice`] implements the transport in memory.

pub mod android;
pub mod audit;
pub mod browser;
pub mod json;
pub mod mock;
pub mod planner;
pub mod policy;
pub mod session;
pub mod terminal;
pub mod types;

pub use policy::{Decision, Policy};
pub use session::{Agent, AgentConfig, Approver, SessionState, StepOutcome};
pub use types::{
    Action, ActionResult, BrowserAction, ComputerAction, Control, Observation, TerminalAction,
};

/// Transport between the agent loop and the controllers.
///
/// On the phone this is implemented over JNI (Kotlin Accessibility
/// Service) or a localhost socket to the AntiTox app. On desktop/tests
/// [`mock::MockDevice`] implements it in memory.
pub trait Transport {
    /// Current screen/browser/terminal state, as the agent should see it.
    fn observe(&mut self) -> Result<Observation, String>;
    /// Execute one already-policy-checked action.
    fn execute(&mut self, action: &Action) -> Result<ActionResult, String>;
}

/// One full manual step: policy-check against the current screen,
/// then execute if allowed. `approved` is the user's answer when the
/// decision was `NeedsApproval` (pass `false` when not asked).
///
/// Returns the decision alongside the result so callers can surface
/// "needs approval" instead of failing silently.
pub fn step<T: Transport>(
    transport: &mut T,
    policy: &Policy,
    obs: &Observation,
    action: &Action,
    approved: bool,
) -> (Decision, Option<Result<ActionResult, String>>) {
    let decision = policy.check_with_observation(obs, action);
    match &decision {
        Decision::Allow => {
            let result = transport.execute(action);
            (decision, Some(result))
        }
        Decision::NeedsApproval(_) if approved => {
            let result = transport.execute(action);
            (decision, Some(result))
        }
        Decision::Deny(_) | Decision::NeedsApproval(_) => (decision, None),
    }
}
