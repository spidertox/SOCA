//! Agent session state machine: the observe -> plan -> policy ->
//! execute loop, with step limits, retries with backoff, a repair
//! loop for invalid model output, approval handling, token budget
//! and an audit record for every decision.
//!
//! Stop conditions (each lands in a distinct [`SessionState`]):
//! model says `done`, step limit, token budget, too many consecutive
//! failures/denials, model/transport error after retries, or an
//! external stop request via the shared flag.

use crate::audit::{AuditRecord, AuditSink};
use crate::json;
use crate::planner::{
    parse_action, repair_prompt, step_prompt, system_prompt, ChatMessage, ChatModel,
    ChatRequest, HistoryEntry, TokenBudget,
};
use crate::policy::{Decision, Policy};
use crate::types::{now_ms, Action, ActionResult, Observation};
use crate::Transport;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub enum SessionState {
    Idle,
    Running,
    AwaitingApproval,
    Completed { summary: String },
    Failed { reason: String },
    Stopped,
    StepLimitReached,
    BudgetExceeded,
}

impl SessionState {
    pub fn name(&self) -> &'static str {
        match self {
            SessionState::Idle => "idle",
            SessionState::Running => "running",
            SessionState::AwaitingApproval => "awaiting_approval",
            SessionState::Completed { .. } => "completed",
            SessionState::Failed { .. } => "failed",
            SessionState::Stopped => "stopped",
            SessionState::StepLimitReached => "step_limit_reached",
            SessionState::BudgetExceeded => "budget_exceeded",
        }
    }
    pub fn is_terminal(&self) -> bool {
        !matches!(
            self,
            SessionState::Idle | SessionState::Running | SessionState::AwaitingApproval
        )
    }
}

#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Retries after the first attempt (model + transport calls).
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy { max_retries: 2, base_backoff_ms: 500, max_backoff_ms: 8_000 }
    }
}

impl RetryPolicy {
    /// Exponential backoff for retry `attempt` (0-based), capped.
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        let scaled = self
            .base_backoff_ms
            .saturating_mul(1u64.checked_shl(attempt.min(20)).unwrap_or(u64::MAX));
        scaled.min(self.max_backoff_ms)
    }
    pub fn no_delay() -> Self {
        RetryPolicy { max_retries: 2, base_backoff_ms: 0, max_backoff_ms: 0 }
    }
}

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub max_steps: u64,
    /// Re-prompts allowed per step when the model emits invalid JSON.
    pub max_repairs: u32,
    /// 0 = unlimited.
    pub token_budget: u64,
    pub retry: RetryPolicy,
    /// Consecutive policy denials / failed executions before giving up.
    pub max_consecutive_failures: u32,
    pub temperature: f32,
    pub max_tokens_per_reply: u32,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            max_steps: 50,
            max_repairs: 2,
            token_budget: 0,
            retry: RetryPolicy::default(),
            max_consecutive_failures: 3,
            temperature: 0.2,
            max_tokens_per_reply: 1024,
        }
    }
}

/// Who answers "may I do this risky thing?". On the phone this is a
/// UI prompt; in tests a scripted queue; in the HTTP server the
/// pending-approval endpoint.
pub trait Approver {
    fn approve(&mut self, action: &Action, reason: &str) -> bool;
}

pub struct AutoApprove;
impl Approver for AutoApprove {
    fn approve(&mut self, _action: &Action, _reason: &str) -> bool {
        true
    }
}

pub struct AutoDeny;
impl Approver for AutoDeny {
    fn approve(&mut self, _action: &Action, _reason: &str) -> bool {
        false
    }
}

/// Scripted approvals, recording what was asked.
#[derive(Debug, Default)]
pub struct QueueApprover {
    pub answers: std::collections::VecDeque<bool>,
    pub asked: Vec<(String, String)>, // (action kind, reason)
}

impl QueueApprover {
    pub fn new(answers: &[bool]) -> Self {
        QueueApprover {
            answers: answers.iter().copied().collect(),
            asked: Vec::new(),
        }
    }
}

impl Approver for QueueApprover {
    fn approve(&mut self, action: &Action, reason: &str) -> bool {
        self.asked.push((action.kind().to_string(), reason.to_string()));
        self.answers.pop_front().unwrap_or(false)
    }
}

/// Outcome of one manually-driven action (HTTP server path).
#[derive(Debug, Clone)]
pub enum StepOutcome {
    Executed(ActionResult),
    Denied(String),
    NeedsApproval { action: Action, reason: String },
}

#[derive(Debug, Clone)]
pub struct StepRecord {
    pub step: u64,
    pub action: Action,
    pub decision: Decision,
    pub result: Option<ActionResult>,
}

pub struct Agent<T: Transport, M: ChatModel> {
    pub transport: T,
    pub model: M,
    pub policy: Policy,
    pub config: AgentConfig,
    pub state: SessionState,
    pub session_id: String,
    pub step: u64,
    pub history: Vec<HistoryEntry>,
    pub records: Vec<StepRecord>,
    pub budget: TokenBudget,
    audit: Option<Box<dyn AuditSink>>,
    stop_flag: Arc<AtomicBool>,
    consecutive_failures: u32,
}

impl<T: Transport, M: ChatModel> Agent<T, M> {
    pub fn new(transport: T, model: M, policy: Policy, config: AgentConfig) -> Self {
        let budget = TokenBudget::new(config.token_budget);
        Agent {
            transport,
            model,
            policy,
            config,
            state: SessionState::Idle,
            session_id: format!("soca-{}-{}", now_ms(), std::process::id()),
            step: 0,
            history: Vec::new(),
            records: Vec::new(),
            budget,
            audit: None,
            stop_flag: Arc::new(AtomicBool::new(false)),
            consecutive_failures: 0,
        }
    }

    pub fn with_audit(mut self, audit: Box<dyn AuditSink>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Handle another thread can use to request a stop.
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop_flag.clone()
    }

    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }

    fn audit(&mut self, package: &str, action: &Action, decision: &Decision, result: Option<&ActionResult>) {
        if let Some(sink) = &mut self.audit {
            let rec = AuditRecord {
                seq: 0, // sink assigns
                timestamp_ms: 0,
                session_id: self.session_id.clone(),
                step: self.step,
                package: package.to_string(),
                action: action.clone(),
                decision: decision.clone(),
                result: result.cloned(),
            };
            // Audit failure must not crash the loop, but it is
            // surfaced in history so it is never silent.
            if let Err(e) = sink.record(&rec) {
                self.history.push(HistoryEntry {
                    step: self.step,
                    action_json: "\"audit\"".into(),
                    outcome: format!("AUDIT WRITE FAILED: {e}"),
                });
            }
        }
    }

    fn record_history(&mut self, action: &Action, outcome: String) {
        self.history.push(HistoryEntry {
            step: self.step,
            action_json: json::action_to_json(action),
            outcome,
        });
    }

    /// Observe with retries.
    pub fn observe(&mut self) -> Result<Observation, String> {
        let mut attempt = 0;
        loop {
            match self.transport.observe() {
                Ok(obs) => return Ok(obs),
                Err(e) => {
                    if attempt >= self.config.retry.max_retries {
                        return Err(format!("observe failed after retries: {e}"));
                    }
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
            }
        }
    }

    fn sleep_backoff(&self, attempt: u32) {
        let ms = self.config.retry.backoff_ms(attempt);
        if ms > 0 {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }

    fn call_model(&mut self, messages: Vec<ChatMessage>) -> Result<String, String> {
        let request = ChatRequest {
            model: self.model.model_name().to_string(),
            messages,
            temperature: self.config.temperature,
            max_tokens: self.config.max_tokens_per_reply,
        };
        let mut attempt = 0;
        loop {
            match self.model.complete(&request) {
                Ok(response) => {
                    // Budget is recorded even when it then stops us:
                    // the tokens were spent either way.
                    if let Err(e) = self.budget.record(&response) {
                        return Err(format!("BUDGET:{e}"));
                    }
                    return Ok(response.content);
                }
                Err(e) => {
                    if attempt >= self.config.retry.max_retries {
                        return Err(format!("model call failed after retries: {e}"));
                    }
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
            }
        }
    }

    /// Plan one action: prompt -> model -> strict parse, with the
    /// repair loop re-prompting on invalid output.
    fn plan(&mut self, task: &str, obs: &Observation) -> Result<Action, String> {
        let user = step_prompt(task, self.step + 1, self.config.max_steps, obs, &self.history);
        let mut messages = vec![ChatMessage::system(system_prompt()), ChatMessage::user(user)];
        let mut repairs = 0;
        loop {
            let output = self.call_model(messages.clone())?;
            match parse_action(&output, Some(obs)) {
                Ok(action) => return Ok(action),
                Err(error) => {
                    if repairs >= self.config.max_repairs {
                        return Err(format!(
                            "model produced invalid action after {} repairs: {error}",
                            self.config.max_repairs
                        ));
                    }
                    repairs += 1;
                    messages.push(ChatMessage::assistant(output.clone()));
                    messages.push(ChatMessage::user(repair_prompt(&output, &error)));
                }
            }
        }
    }

    /// Execute an already-allowed action with transport retries.
    fn execute_with_retry(&mut self, action: &Action) -> Result<ActionResult, String> {
        let mut attempt = 0;
        loop {
            match self.transport.execute(action) {
                Ok(result) => return Ok(result),
                Err(e) => {
                    if attempt >= self.config.retry.max_retries {
                        return Err(e);
                    }
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
            }
        }
    }

    /// Policy-check and (when allowed/approved) execute one action.
    /// Shared by the autonomous loop and manual/server driving.
    pub fn execute_action(
        &mut self,
        obs: &Observation,
        action: &Action,
        approver: &mut dyn Approver,
    ) -> StepOutcome {
        let decision = self.policy.check_with_observation(obs, action);
        match &decision {
            Decision::Deny(reason) => {
                let reason = reason.clone();
                self.audit(&obs.package, action, &decision, None);
                self.records.push(StepRecord {
                    step: self.step,
                    action: action.clone(),
                    decision,
                    result: None,
                });
                self.record_history(action, format!("DENIED by policy: {reason}"));
                StepOutcome::Denied(reason)
            }
            Decision::NeedsApproval(reason) => {
                let reason = reason.clone();
                self.state = SessionState::AwaitingApproval;
                let approved = approver.approve(action, &reason);
                if self.state == SessionState::AwaitingApproval {
                    self.state = SessionState::Running;
                }
                if !approved {
                    self.audit(&obs.package, action, &decision, None);
                    self.records.push(StepRecord {
                        step: self.step,
                        action: action.clone(),
                        decision,
                        result: None,
                    });
                    self.record_history(
                        action,
                        format!("user declined approval ({reason})"),
                    );
                    return StepOutcome::Denied(format!("approval declined: {reason}"));
                }
                self.execute_allowed(obs, action, decision)
            }
            Decision::Allow => self.execute_allowed(obs, action, decision),
        }
    }

    fn execute_allowed(
        &mut self,
        obs: &Observation,
        action: &Action,
        decision: Decision,
    ) -> StepOutcome {
        match self.execute_with_retry(action) {
            Ok(result) => {
                self.audit(&obs.package, action, &decision, Some(&result));
                let outcome = if result.ok {
                    format!("ok: {}", result.message)
                } else {
                    format!("failed: {}", result.message)
                };
                self.records.push(StepRecord {
                    step: self.step,
                    action: action.clone(),
                    decision,
                    result: Some(result.clone()),
                });
                self.record_history(action, outcome);
                StepOutcome::Executed(result)
            }
            Err(e) => {
                let result = ActionResult::fail(format!("transport error: {e}"));
                self.audit(&obs.package, action, &decision, Some(&result));
                self.records.push(StepRecord {
                    step: self.step,
                    action: action.clone(),
                    decision,
                    result: Some(result.clone()),
                });
                self.record_history(action, format!("transport error: {e}"));
                StepOutcome::Executed(result)
            }
        }
    }

    /// Run the autonomous loop until a stop condition. Returns the
    /// final state (also in `self.state`).
    pub fn run(&mut self, task: &str, approver: &mut dyn Approver) -> SessionState {
        self.state = SessionState::Running;
        self.step = 0;
        self.consecutive_failures = 0;
        self.stop_flag.store(false, Ordering::SeqCst);

        loop {
            if self.stop_flag.load(Ordering::SeqCst) {
                self.state = SessionState::Stopped;
                break;
            }
            if self.step >= self.config.max_steps {
                self.state = SessionState::StepLimitReached;
                break;
            }
            if self.budget.exceeded() {
                self.state = SessionState::BudgetExceeded;
                break;
            }

            let obs = match self.observe() {
                Ok(obs) => obs,
                Err(e) => {
                    self.state = SessionState::Failed { reason: e };
                    break;
                }
            };

            let action = match self.plan(task, &obs) {
                Ok(action) => action,
                Err(e) if e.starts_with("BUDGET:") => {
                    self.state = SessionState::BudgetExceeded;
                    break;
                }
                Err(e) => {
                    self.state = SessionState::Failed { reason: e };
                    break;
                }
            };

            self.step += 1;

            if let Action::Done { summary } = &action {
                let summary = summary.clone();
                self.audit(&obs.package, &action, &Decision::Allow, None);
                self.records.push(StepRecord {
                    step: self.step,
                    action: action.clone(),
                    decision: Decision::Allow,
                    result: None,
                });
                self.record_history(&action, "done".into());
                self.state = SessionState::Completed { summary };
                break;
            }

            match self.execute_action(&obs, &action, approver) {
                StepOutcome::Executed(result) => {
                    if result.ok {
                        self.consecutive_failures = 0;
                    } else {
                        self.consecutive_failures += 1;
                    }
                }
                StepOutcome::Denied(_) | StepOutcome::NeedsApproval { .. } => {
                    self.consecutive_failures += 1;
                }
            }
            if self.consecutive_failures > self.config.max_consecutive_failures {
                self.state = SessionState::Failed {
                    reason: format!(
                        "giving up after {} consecutive failures/denials",
                        self.consecutive_failures
                    ),
                };
                break;
            }
        }
        self.state.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let r = RetryPolicy { max_retries: 5, base_backoff_ms: 100, max_backoff_ms: 1000 };
        assert_eq!(r.backoff_ms(0), 100);
        assert_eq!(r.backoff_ms(1), 200);
        assert_eq!(r.backoff_ms(2), 400);
        assert_eq!(r.backoff_ms(10), 1000);
    }
}
