//! Human-in-the-loop approvals.
//!
//! A tier 2 or 3 action is not executed until a human says so. The trait is
//! intentionally blocking and synchronous: the mission waits, the clock runs,
//! and anything other than an explicit `Approve` means the action does not
//! happen.
//!
//! Failure modes, all fail-closed:
//!
//! * no approver configured → [`RejectAll`];
//! * the operator interface disappears → the channel closes → `Reject`;
//! * nobody answers within the timeout → `Reject`.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Mutex;
use std::time::Duration;

/// Default time an operator has to answer.
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 300;

/// What the operator decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
    /// Stop the mission entirely.
    Abort,
}

impl Decision {
    /// Stable lowercase name, for events and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Abort => "abort",
        }
    }
}

/// What the operator is asked about.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ApprovalRequest {
    pub engagement: String,
    pub agent: String,
    pub action: String,
    pub target: String,
    pub tier: u8,
    /// Why the guard needs a human, in plain words.
    pub reasons: Vec<String>,
}

impl ApprovalRequest {
    /// One-line rendering for a terminal.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "[tier {}] {} {} — {}",
            self.tier,
            self.action,
            self.target,
            self.reasons.join("; ")
        )
    }
}

/// Where approvals come from.
pub trait Approver: Send + Sync {
    fn ask(&self, request: &ApprovalRequest) -> Decision;
}

/// Denies everything. The default, and the only safe default.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectAll;

impl Approver for RejectAll {
    fn ask(&self, _request: &ApprovalRequest) -> Decision {
        Decision::Reject
    }
}

/// Asks a live operator through the mission [`Control`](crate::event::Control).
///
/// This is the approver used by the web UI and the terminal chat: the request
/// is published as an event, and the answer arrives as a command. Every failure
/// mode — timeout, closed UI, abort — is a refusal.
#[derive(Debug)]
pub struct ControlApprover {
    control: std::sync::Arc<crate::event::Control>,
    timeout: Duration,
}

impl ControlApprover {
    #[must_use]
    pub fn new(control: std::sync::Arc<crate::event::Control>, timeout: Duration) -> Self {
        Self { control, timeout }
    }
}

impl Approver for ControlApprover {
    fn ask(&self, request: &ApprovalRequest) -> Decision {
        let id = self.control.begin_approval(request);
        self.control.wait_decision(id, self.timeout)
    }
}

/// Answers from a fixed script, for tests and for `--dry-run` demos.
#[derive(Debug)]
pub struct ScriptedApprover {
    decisions: Mutex<VecDeque<Decision>>,
    requests: Mutex<Vec<ApprovalRequest>>,
}

impl ScriptedApprover {
    #[must_use]
    pub fn new(decisions: impl IntoIterator<Item = Decision>) -> Self {
        Self {
            decisions: Mutex::new(decisions.into_iter().collect()),
            requests: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn requests(&self) -> Vec<ApprovalRequest> {
        self.requests.lock().expect("approver log poisoned").clone()
    }
}

impl Approver for ScriptedApprover {
    fn ask(&self, request: &ApprovalRequest) -> Decision {
        self.requests
            .lock()
            .expect("approver log poisoned")
            .push(request.clone());
        self.decisions
            .lock()
            .expect("approver script poisoned")
            .pop_front()
            .unwrap_or(Decision::Reject)
    }
}

/// The interface the operator uses (the TUI, or a test thread).
#[derive(Debug)]
pub struct ApprovalChannel {
    requests: Receiver<ApprovalRequest>,
    decisions: Sender<Decision>,
}

impl ApprovalChannel {
    /// Block until the mission asks for a decision.
    pub fn next_request(&self) -> Option<ApprovalRequest> {
        self.requests.recv().ok()
    }

    /// Answer the pending request.
    pub fn decide(&self, decision: Decision) {
        let _ = self.decisions.send(decision);
    }
}

/// The mission side of a [`ApprovalChannel`].
#[derive(Debug)]
pub struct ChannelApprover {
    requests: Sender<ApprovalRequest>,
    decisions: Mutex<Receiver<Decision>>,
    timeout: Duration,
}

impl ChannelApprover {
    #[must_use]
    pub fn new(timeout: Duration) -> (Self, ApprovalChannel) {
        let (request_tx, request_rx) = std::sync::mpsc::channel();
        let (decision_tx, decision_rx) = std::sync::mpsc::channel();
        let approver = Self {
            requests: request_tx,
            decisions: Mutex::new(decision_rx),
            timeout,
        };
        let channel = ApprovalChannel {
            requests: request_rx,
            decisions: decision_tx,
        };
        (approver, channel)
    }
}

impl Approver for ChannelApprover {
    fn ask(&self, request: &ApprovalRequest) -> Decision {
        if self.requests.send(request.clone()).is_err() {
            return Decision::Reject;
        }
        let decisions = self.decisions.lock().expect("approval mutex poisoned");
        match decisions.recv_timeout(self.timeout) {
            Ok(decision) => decision,
            Err(RecvTimeoutError::Timeout) => Decision::Reject,
            Err(RecvTimeoutError::Disconnected) => Decision::Reject,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn request(tier: u8) -> ApprovalRequest {
        ApprovalRequest {
            engagement: "eng".to_owned(),
            agent: "audit".to_owned(),
            action: "http-request".to_owned(),
            target: "http://acme.test/admin".to_owned(),
            tier,
            reasons: vec!["tier 2 requires approval".to_owned()],
        }
    }

    #[test]
    fn the_default_approver_refuses_everything() {
        assert_eq!(RejectAll.ask(&request(2)), Decision::Reject);
    }

    #[test]
    fn a_script_is_replayed_in_order_then_refuses() {
        let approver = ScriptedApprover::new([Decision::Approve, Decision::Abort]);
        assert_eq!(approver.ask(&request(2)), Decision::Approve);
        assert_eq!(approver.ask(&request(2)), Decision::Abort);
        assert_eq!(approver.ask(&request(3)), Decision::Reject);
        assert_eq!(approver.requests().len(), 3);
    }

    #[test]
    fn a_channel_approval_unblocks_the_mission() {
        let (approver, channel) = ChannelApprover::new(Duration::from_secs(5));
        let operator = thread::spawn(move || {
            let request = channel.next_request().expect("request");
            assert_eq!(request.tier, 2);
            channel.decide(Decision::Approve);
        });
        assert_eq!(approver.ask(&request(2)), Decision::Approve);
        operator.join().expect("operator");
    }

    #[test]
    fn silence_is_a_refusal() {
        let (approver, _channel) = ChannelApprover::new(Duration::from_millis(50));
        assert_eq!(approver.ask(&request(3)), Decision::Reject);
    }

    #[test]
    fn a_closed_interface_is_a_refusal() {
        let (approver, channel) = ChannelApprover::new(Duration::from_secs(5));
        drop(channel);
        assert_eq!(approver.ask(&request(2)), Decision::Reject);
    }

    #[test]
    fn the_summary_is_readable() {
        let summary = request(2).summary();
        assert!(summary.contains("[tier 2]"));
        assert!(summary.contains("http-request"));
        assert!(summary.contains("requires approval"));
    }
}
