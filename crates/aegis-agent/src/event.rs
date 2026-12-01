//! Live mission events, operator commands, and the state both sides share.
//!
//! The mission is synchronous and blocking; the terminal chat and the web UI
//! are not. This module is the only bridge between them:
//!
//! * the mission [`publish`](Control::publish)es events and reads commands at
//!   explicit checkpoints, so nothing can interleave with the guard;
//! * an [`OperatorHandle`] sends commands and subscribes to events;
//! * [`Control::state`] is the folded snapshot the UI renders on reload.
//!
//! Operator text is *guidance*, never permission: it reaches the planner prompt
//! and nothing else. Every proposed action still goes through [`crate::mission::Gate`].

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::hitl::{ApprovalRequest, Decision};

/// Chat line sent by a human.
pub const OPERATOR: &str = "operator";
/// Chat line sent by AEGIS itself.
pub const AGENT: &str = "agent";

/// How many chat lines are kept for a page reload.
const CHAT_HISTORY: usize = 200;

/// Something the mission did, as the UI should show it.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MissionEvent {
    /// The mission started: what is in scope and who is on the team.
    Session {
        engagement: String,
        target: String,
        scope: String,
        roles: Vec<String>,
    },
    /// A specialist took over the pen.
    Role { role: String, previous: String },
    /// The planner's own words, shown before the action it chose.
    Proposal {
        role: String,
        action: String,
        target: String,
        rationale: String,
    },
    /// The deterministic guard answered.
    Guard {
        action: String,
        target: String,
        verdict: String,
        tier: u8,
        code: String,
        reasons: Vec<String>,
    },
    /// A tier 2/3 action is waiting for a human.
    Approval { id: u64, request: ApprovalRequest },
    /// The pending approval was answered, by a human or by a timeout.
    ApprovalResolved {
        id: u64,
        decision: String,
        source: String,
    },
    /// The worker ran the action through the proxy.
    Executed {
        action: String,
        target: String,
        status: u16,
        bytes_down: u64,
        duration_ms: u64,
    },
    /// What the sanitizer did with the output.
    Sanitized {
        observations: usize,
        anomalies: usize,
        neutralised: usize,
        note: String,
    },
    /// A finding that passed the evidence rule.
    Finding {
        id: String,
        asset: String,
        severity: String,
        title: String,
        replay: String,
        sha256: String,
    },
    /// Current shape of the target graph.
    Graph {
        hosts: usize,
        services: usize,
        endpoints: usize,
        summary: String,
        assets: Vec<crate::graph::AssetView>,
    },
    /// A chat line, from the operator or from the agent.
    Chat { from: String, text: String },
    /// The agent finished a turn and is waiting for the operator.
    ///
    /// An interactive session keeps its history, its graph and its guard: the
    /// next message the operator sends starts a new turn where the last one
    /// stopped. Nothing in between can happen on its own.
    Idle { message: String },
    /// The model is being asked for its next move. Shown as a spinner.
    Thinking { label: String },
    /// The agent asked for a tool.
    ToolCall {
        name: String,
        summary: String,
        rationale: String,
    },
    /// What the tool returned, or why it was refused.
    ToolResult {
        name: String,
        ok: bool,
        summary: String,
        exit_code: Option<i32>,
        duration_ms: u64,
    },
    /// The target answered with an error. An observation, not a stop: the agent
    /// is expected to pivot (closed 443, try 80).
    TargetError {
        action: String,
        target: String,
        error: String,
    },
    /// The mission ended.
    Stopped {
        reason: String,
        steps: usize,
        denials: usize,
        findings: usize,
    },
    /// Something went wrong that the operator should see.
    Error { message: String },
}

/// What an operator can ask for while the mission runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorCommand {
    /// Free text: guidance for the next planner turn.
    Chat(String),
    /// Answer a pending approval.
    Approve(u64),
    Deny(u64),
    Pause,
    Resume,
    Abort,
}

impl OperatorCommand {
    /// Parses a line typed in the terminal or sent by the UI.
    ///
    /// A leading `/` makes it a command; anything else is guidance. Unknown
    /// commands are returned as chat so the agent can answer them explicitly
    /// rather than silently ignoring the operator.
    #[must_use]
    pub fn parse(line: &str) -> Self {
        let trimmed = line.trim();
        let head = trimmed
            .split_once(char::is_whitespace)
            .map_or(trimmed, |(head, _)| head)
            .to_ascii_lowercase();
        match head.as_str() {
            "/pause" | "/stop" => Self::Pause,
            "/resume" | "/continue" => Self::Resume,
            "/abort" | "/quit" | "/exit" => Self::Abort,
            "/approve" | "/yes" | "/y" => Self::Approve(u64::MAX),
            "/deny" | "/no" | "/n" => Self::Deny(u64::MAX),
            _ => Self::Chat(trimmed.to_owned()),
        }
    }
}

/// One verified finding, flattened for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingView {
    pub id: String,
    pub asset: String,
    pub severity: String,
    pub title: String,
    /// Ready-to-run `curl`, straight from the evidence bundle.
    pub replay: String,
    pub sha256: String,
}

/// One chat line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatLine {
    pub from: String,
    pub text: String,
    pub at_ms: u64,
}

/// An approval waiting for a human, with the id that answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingApproval {
    pub id: u64,
    pub request: ApprovalRequest,
}

/// The snapshot a UI renders on first load, and keeps up to date from events.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MissionState {
    pub engagement: String,
    pub target: String,
    pub scope: String,
    pub roles: Vec<String>,
    pub role: String,
    pub steps: usize,
    pub denials: usize,
    pub paused: bool,
    pub stopped: Option<String>,
    pub hosts: usize,
    pub services: usize,
    pub endpoints: usize,
    pub graph_summary: String,
    pub assets: Vec<crate::graph::AssetView>,
    pub findings: Vec<FindingView>,
    pub pending: Option<PendingApproval>,
    /// True between a finished turn and the operator's next message.
    pub idle: bool,
    pub chat: Vec<ChatLine>,
}

#[derive(Debug)]
struct Inner {
    subscribers: Vec<Sender<MissionEvent>>,
    pending: VecDeque<OperatorCommand>,
    guidance: VecDeque<String>,
    state: MissionState,
    paused: bool,
    aborted: bool,
    approvals: u64,
}

/// The mission side of the bridge.
#[derive(Debug)]
pub struct Control {
    inner: Mutex<Inner>,
    /// Wakes a paused mission when it is resumed or aborted.
    resume: Condvar,
    /// The command channel, kept apart from `inner` so a blocking receive never
    /// holds the state lock.
    inbox: Mutex<Receiver<OperatorCommand>>,
}

/// The operator side of the bridge: send commands, subscribe to events.
#[derive(Debug, Clone)]
pub struct OperatorHandle {
    control: Arc<Control>,
    outbox: Sender<OperatorCommand>,
}

impl Control {
    /// Builds a mission/operator pair.
    #[must_use]
    pub fn new() -> (Arc<Self>, OperatorHandle) {
        let (outbox, inbox) = mpsc::channel();
        let control = Arc::new(Self {
            inner: Mutex::new(Inner {
                subscribers: Vec::new(),
                pending: VecDeque::new(),
                guidance: VecDeque::new(),
                state: MissionState::default(),
                paused: false,
                aborted: false,
                approvals: 0,
            }),
            resume: Condvar::new(),
            inbox: Mutex::new(inbox),
        });
        let handle = OperatorHandle {
            control: Arc::clone(&control),
            outbox,
        };
        (control, handle)
    }

    /// A control nobody listens to: commands are refused, events are dropped.
    #[must_use]
    pub fn detached() -> Arc<Self> {
        let (control, handle) = Self::new();
        drop(handle);
        control
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn inbox(&self) -> MutexGuard<'_, Receiver<OperatorCommand>> {
        self.inbox.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publishes one event and folds it into the shared state.
    pub fn publish(&self, event: MissionEvent) {
        {
            let mut inner = self.lock();
            inner.fold(&event);
            inner
                .subscribers
                .retain(|subscriber| subscriber.send(event.clone()).is_ok());
        }
    }

    /// Current snapshot, for a page that just loaded.
    #[must_use]
    pub fn state(&self) -> MissionState {
        self.lock().state.clone()
    }

    /// Updates the session fields, once, before the first step.
    pub fn announce(&self, engagement: &str, target: &str, scope: &str, roles: &[&str]) {
        let roles: Vec<String> = roles.iter().map(|role| (*role).to_owned()).collect();
        self.publish(MissionEvent::Session {
            engagement: engagement.to_owned(),
            target: target.to_owned(),
            scope: scope.to_owned(),
            roles: roles.clone(),
        });
    }

    /// Takes every command that arrived since the last checkpoint.
    pub fn drain(&self) -> Vec<OperatorCommand> {
        let mut out: Vec<OperatorCommand> = self.lock().pending.drain(..).collect();
        let inbox = self.inbox();
        while let Ok(command) = inbox.try_recv() {
            out.push(command);
        }
        out
    }

    /// Guidance queued for the next planner turn.
    pub fn take_guidance(&self) -> Vec<String> {
        self.lock().guidance.drain(..).collect()
    }

    /// True when guidance is waiting. Does not consume it: an idle mission
    /// peeks until it has something to act on, then leaves it for the turn.
    #[must_use]
    pub fn has_guidance(&self) -> bool {
        !self.lock().guidance.is_empty()
    }

    /// Blocks while the mission is paused. `false` means it was aborted.
    pub fn wait_until_running(&self) -> bool {
        let mut inner = self.lock();
        while inner.paused && !inner.aborted {
            let (guard, _) = self
                .resume
                .wait_timeout(inner, Duration::from_millis(200))
                .unwrap_or_else(PoisonError::into_inner);
            inner = guard;
        }
        !inner.aborted
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.lock().paused
    }

    #[must_use]
    pub fn is_aborted(&self) -> bool {
        self.lock().aborted
    }

    pub fn pause(&self) {
        {
            let mut inner = self.lock();
            inner.paused = true;
            inner.state.paused = true;
        }
        self.resume.notify_all();
        self.publish(MissionEvent::Chat {
            from: AGENT.to_owned(),
            text: "mission paused: nothing new is proposed until /resume".to_owned(),
        });
    }

    pub fn resume_run(&self) {
        {
            let mut inner = self.lock();
            inner.paused = false;
            inner.state.paused = false;
        }
        self.resume.notify_all();
    }

    pub fn abort(&self) {
        {
            let mut inner = self.lock();
            inner.aborted = true;
            inner.paused = false;
            inner.state.paused = false;
        }
        self.resume.notify_all();
    }

    /// Queues guidance from the operator and acknowledges it.
    pub fn guide(&self, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        {
            let mut inner = self.lock();
            inner.guidance.push_back(trimmed.to_owned());
            if inner.guidance.len() > 8 {
                inner.guidance.pop_front();
            }
        }
        self.publish(MissionEvent::Chat {
            from: AGENT.to_owned(),
            text: format!("guidance noted, it applies at the next step: {trimmed}"),
        });
    }

    /// Answers a chat line. A slash command gets a deterministic reply from the
    /// state the hub already holds; anything else becomes guidance for the
    /// planner, which still has to pass the gate.
    pub fn answer_chat(&self, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.starts_with('/') {
            self.publish(MissionEvent::Chat {
                from: AGENT.to_owned(),
                text: self.answer(trimmed),
            });
        } else {
            self.guide(trimmed);
        }
    }

    /// Deterministic answers, so the operator gets a reply with no model, no
    /// network and no mission thread running.
    #[must_use]
    pub fn answer(&self, command: &str) -> String {
        let head = command
            .split_once(char::is_whitespace)
            .map_or(command, |(head, _)| head)
            .to_ascii_lowercase();
        let state = self.state();
        match head.as_str() {
            "/summary" | "/status" => format!(
                "{} on {} — role {}, {} action(s), {} refusal(s), {} host(s), {} endpoint(s), \
                 {} verified finding(s), paused: {}",
                state.engagement,
                state.target,
                if state.role.is_empty() {
                    "?"
                } else {
                    &state.role
                },
                state.steps,
                state.denials,
                state.hosts,
                state.endpoints,
                state.findings.len(),
                state.paused
            ),
            "/findings" => {
                if state.findings.is_empty() {
                    "no verified finding yet".to_owned()
                } else {
                    state
                        .findings
                        .iter()
                        .map(|finding| {
                            format!(
                                "[{}] {} — {}",
                                finding.severity, finding.title, finding.asset
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                }
            }
            "/scope" => format!("scope: {}", state.scope),
            "/help" => "commands: /summary /findings /scope /pause /resume /abort. Anything else \
                        is guidance for the planner, which still goes through the guard."
                .to_owned(),
            other => format!(
                "unknown command {other}; try /summary, /findings, /scope, /pause, /resume, \
                 /abort, or plain text as guidance"
            ),
        }
    }

    /// Registers a pending approval and returns its id.
    pub fn begin_approval(&self, request: &ApprovalRequest) -> u64 {
        let id = {
            let mut inner = self.lock();
            inner.approvals += 1;
            let id = inner.approvals;
            inner.state.pending = Some(PendingApproval {
                id,
                request: request.clone(),
            });
            id
        };
        self.publish(MissionEvent::Approval {
            id,
            request: request.clone(),
        });
        id
    }

    /// Waits for a decision on `id`, refusing on timeout or a closed UI.
    ///
    /// Commands that do not answer this approval are queued for the next
    /// checkpoint, so a chat line typed during an approval is not lost. A plain
    /// chat line is answered immediately, because an operator staring at a
    /// prompt deserves an acknowledgement more than strict ordering.
    pub fn wait_decision(&self, id: u64, timeout: Duration) -> Decision {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.finish_approval(id, Decision::Reject, "timeout");
                return Decision::Reject;
            }
            let received = {
                let inbox = self.inbox();
                inbox.recv_timeout(remaining)
            };
            match received {
                Ok(OperatorCommand::Approve(target)) if target == id || target == u64::MAX => {
                    self.finish_approval(id, Decision::Approve, OPERATOR);
                    return Decision::Approve;
                }
                Ok(OperatorCommand::Deny(target)) if target == id || target == u64::MAX => {
                    self.finish_approval(id, Decision::Reject, OPERATOR);
                    return Decision::Reject;
                }
                Ok(OperatorCommand::Abort) => {
                    self.finish_approval(id, Decision::Reject, "abort");
                    self.abort();
                    return Decision::Abort;
                }
                Ok(OperatorCommand::Chat(text)) => self.answer_chat(&text),
                Ok(other) => self.lock().pending.push_back(other),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.finish_approval(id, Decision::Reject, "timeout");
                    return Decision::Reject;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.finish_approval(id, Decision::Reject, "no operator");
                    return Decision::Reject;
                }
            }
        }
    }

    fn finish_approval(&self, id: u64, decision: Decision, source: &str) {
        self.lock().state.pending = None;
        self.publish(MissionEvent::ApprovalResolved {
            id,
            decision: decision.as_str().to_owned(),
            source: source.to_owned(),
        });
    }
}

impl OperatorHandle {
    /// Sends a command to the mission.
    pub fn send(&self, command: OperatorCommand) -> bool {
        self.outbox.send(command).is_ok()
    }

    /// Sends a typed line, applying the `/command` vocabulary.
    pub fn say(&self, line: &str) -> bool {
        let command = OperatorCommand::parse(line);
        if let OperatorCommand::Chat(text) = &command {
            if !text.trim().is_empty() {
                self.control.publish(MissionEvent::Chat {
                    from: OPERATOR.to_owned(),
                    text: text.trim().to_owned(),
                });
            }
        }
        self.send(command)
    }

    /// Subscribes to the live event stream.
    #[must_use]
    pub fn subscribe(&self) -> Receiver<MissionEvent> {
        let (sender, receiver) = mpsc::channel();
        self.control.lock().subscribers.push(sender);
        receiver
    }

    #[must_use]
    pub fn control(&self) -> Arc<Control> {
        Arc::clone(&self.control)
    }
}

impl Inner {
    fn fold(&mut self, event: &MissionEvent) {
        match event {
            MissionEvent::Session {
                engagement,
                target,
                scope,
                roles,
            } => {
                self.state.engagement.clone_from(engagement);
                self.state.target.clone_from(target);
                self.state.scope.clone_from(scope);
                self.state.roles.clone_from(roles);
                if self.state.role.is_empty() {
                    self.state.role = roles.first().cloned().unwrap_or_default();
                }
            }
            MissionEvent::Role { role, .. } => self.state.role.clone_from(role),
            MissionEvent::Approval { id, request } => {
                self.state.pending = Some(PendingApproval {
                    id: *id,
                    request: request.clone(),
                });
            }
            MissionEvent::ApprovalResolved { decision, .. } => {
                self.state.pending = None;
                if decision != "approve" {
                    self.state.denials += 1;
                }
            }
            MissionEvent::Proposal { .. } => {
                self.state.steps += 1;
                self.state.idle = false;
            }
            MissionEvent::Guard { verdict, .. } => {
                if verdict == "deny" {
                    self.state.denials += 1;
                }
            }
            MissionEvent::Graph {
                hosts,
                services,
                endpoints,
                summary,
                assets,
            } => {
                self.state.hosts = *hosts;
                self.state.services = *services;
                self.state.endpoints = *endpoints;
                self.state.graph_summary.clone_from(summary);
                self.state.assets.clone_from(assets);
            }
            MissionEvent::Finding {
                id,
                asset,
                severity,
                title,
                replay,
                sha256,
            } => {
                if !self.state.findings.iter().any(|known| &known.id == id) {
                    self.state.findings.push(FindingView {
                        id: id.clone(),
                        asset: asset.clone(),
                        severity: severity.clone(),
                        title: title.clone(),
                        replay: replay.clone(),
                        sha256: sha256.clone(),
                    });
                }
            }
            MissionEvent::Chat { from, text } => {
                self.state.chat.push(ChatLine {
                    from: from.clone(),
                    text: text.clone(),
                    at_ms: now_ms(),
                });
                if self.state.chat.len() > CHAT_HISTORY {
                    self.state.chat.remove(0);
                }
                if from != AGENT {
                    self.state.idle = false;
                }
            }
            MissionEvent::Idle { .. } => self.state.idle = true,
            MissionEvent::Stopped {
                reason,
                steps,
                denials,
                ..
            } => {
                self.state.idle = false;
                self.state.stopped = Some(reason.clone());
                self.state.steps = *steps;
                self.state.denials = *denials;
            }
            MissionEvent::Thinking { .. }
            | MissionEvent::ToolCall { .. }
            | MissionEvent::ToolResult { .. }
            | MissionEvent::TargetError { .. }
            | MissionEvent::Executed { .. }
            | MissionEvent::Sanitized { .. }
            | MissionEvent::Error { .. } => {
                self.state.idle = false;
            }
        }
    }
}

/// Current time as Unix epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn request(tier: u8) -> ApprovalRequest {
        ApprovalRequest {
            engagement: "LAB".to_owned(),
            agent: "audit".to_owned(),
            action: "http-request".to_owned(),
            target: "http://127.0.0.1:8080/admin".to_owned(),
            tier,
            reasons: vec!["tier 2 requires approval".to_owned()],
        }
    }

    #[test]
    fn an_event_reaches_every_subscriber_and_folds_into_the_state() {
        let (control, operator) = Control::new();
        let first = operator.subscribe();
        let second = operator.subscribe();

        control.announce(
            "LAB",
            "http://127.0.0.1:8080/",
            "domains: localhost",
            &["recon"],
        );
        control.publish(MissionEvent::Graph {
            hosts: 2,
            services: 3,
            endpoints: 4,
            summary: "2 hosts".to_owned(),
            assets: Vec::new(),
        });

        assert!(matches!(
            first.recv().unwrap(),
            MissionEvent::Session { .. }
        ));
        assert!(matches!(first.recv().unwrap(), MissionEvent::Graph { .. }));
        assert!(matches!(
            second.recv().unwrap(),
            MissionEvent::Session { .. }
        ));

        let state = control.state();
        assert_eq!(state.engagement, "LAB");
        assert_eq!(state.hosts, 2);
        assert_eq!(state.roles, vec!["recon".to_owned()]);
    }

    #[test]
    fn a_dead_subscriber_is_dropped_instead_of_blocking_the_mission() {
        let (control, operator) = Control::new();
        let first = operator.subscribe();
        drop(operator.subscribe());
        control.publish(MissionEvent::Chat {
            from: AGENT.to_owned(),
            text: "hello".to_owned(),
        });
        assert!(matches!(first.recv().unwrap(), MissionEvent::Chat { .. }));
        assert_eq!(control.lock().subscribers.len(), 1);
    }

    #[test]
    fn guidance_is_queued_and_bounded() {
        let (control, _operator) = Control::new();
        for index in 0..12 {
            control.guide(&format!("look at /admin{index}"));
        }
        let guidance = control.take_guidance();
        assert_eq!(guidance.len(), 8);
        assert_eq!(guidance.last().unwrap(), "look at /admin11");
        assert!(control.take_guidance().is_empty());
    }

    #[test]
    fn the_hub_answers_slash_commands_from_its_own_state() {
        let (control, _operator) = Control::new();
        control.publish(MissionEvent::Session {
            engagement: "LAB".to_owned(),
            target: "http://127.0.0.1:8080/".to_owned(),
            scope: "cidrs: 127.0.0.0/8".to_owned(),
            roles: vec!["recon".to_owned()],
        });
        control.publish(MissionEvent::Proposal {
            role: "recon".to_owned(),
            action: "http-request".to_owned(),
            target: "http://127.0.0.1:8080/".to_owned(),
            rationale: "read".to_owned(),
        });
        assert!(control.answer("/summary").contains("1 action(s)"));
        assert_eq!(control.answer("/scope"), "scope: cidrs: 127.0.0.0/8");
        assert_eq!(control.answer("/findings"), "no verified finding yet");
        assert!(control.answer("/help").contains("/abort"));
        assert!(control.answer("/nonsense").contains("unknown command"));
    }

    #[test]
    fn a_chat_line_is_acknowledged_while_an_approval_waits() {
        let (control, operator) = Control::new();
        let pending = request(2);
        let id = control.begin_approval(&pending);

        let waiter = {
            let control = Arc::clone(&control);
            std::thread::spawn(move || control.wait_decision(id, Duration::from_secs(5)))
        };

        operator.say("focus on /admin");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let acknowledged = control
                .state()
                .chat
                .iter()
                .any(|line| line.from == AGENT && line.text.contains("guidance noted"));
            if acknowledged {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no acknowledgement while waiting"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        operator.send(OperatorCommand::Approve(id));
        assert_eq!(waiter.join().unwrap(), Decision::Approve);
        assert_eq!(control.take_guidance(), vec!["focus on /admin".to_owned()]);
    }

    #[test]
    fn a_chat_line_travels_from_the_operator_to_the_mission() {
        let (control, operator) = Control::new();
        operator.say("focus on the login form");
        assert_eq!(
            control.drain(),
            vec![OperatorCommand::Chat("focus on the login form".to_owned())]
        );
        assert_eq!(
            control.state().chat.last().unwrap().text,
            "focus on the login form"
        );
    }

    #[test]
    fn a_paused_mission_blocks_until_it_is_resumed() {
        let (control, operator) = Control::new();
        control.pause();
        assert!(control.is_paused());

        let handle = Arc::clone(&control);
        let released = thread::spawn(move || handle.wait_until_running());

        thread::sleep(Duration::from_millis(50));
        assert!(!released.is_finished(), "the mission must still be waiting");

        operator.send(OperatorCommand::Resume);
        // Resume through the control, as the mission checkpoint does.
        control.resume_run();
        assert!(released.join().unwrap());
    }

    #[test]
    fn an_abort_releases_a_paused_mission_with_false() {
        let (control, operator) = Control::new();
        control.pause();
        let handle = Arc::clone(&control);
        let released = thread::spawn(move || handle.wait_until_running());
        operator.send(OperatorCommand::Abort);
        control.abort();
        assert!(!released.join().unwrap());
    }

    #[test]
    fn an_approval_waits_for_the_operator() {
        let (control, operator) = Control::new();
        let pending = request(2);
        let id = control.begin_approval(&pending);
        let shown = control.state().pending.clone().expect("pending");
        assert_eq!(shown.id, id);
        assert_eq!(shown.request, pending);

        let handle = Arc::clone(&control);
        let waiter = thread::spawn(move || handle.wait_decision(id, Duration::from_secs(5)));
        thread::sleep(Duration::from_millis(30));
        operator.send(OperatorCommand::Approve(id));

        assert_eq!(waiter.join().unwrap(), Decision::Approve);
        assert!(control.state().pending.is_none());
    }

    #[test]
    fn a_chat_line_typed_during_an_approval_lands_in_the_guidance() {
        let (control, operator) = Control::new();
        let id = control.begin_approval(&request(2));

        let handle = Arc::clone(&control);
        let waiter = thread::spawn(move || handle.wait_decision(id, Duration::from_secs(5)));

        operator.send(OperatorCommand::Chat("focus on /files".to_owned()));
        operator.send(OperatorCommand::Approve(id));

        assert_eq!(waiter.join().unwrap(), Decision::Approve);
        // Answered straight away rather than queued: the mission is blocked, so
        // a queued line would look ignored.
        assert!(control.drain().is_empty());
        assert_eq!(control.take_guidance(), vec!["focus on /files".to_owned()]);
    }

    #[test]
    fn silence_is_a_refusal() {
        let (control, _operator) = Control::new();
        let id = control.begin_approval(&request(3));
        assert_eq!(
            control.wait_decision(id, Duration::from_millis(30)),
            Decision::Reject
        );
    }

    #[test]
    fn a_closed_ui_is_a_refusal() {
        let (control, operator) = Control::new();
        let id = control.begin_approval(&request(2));
        drop(operator);
        assert_eq!(
            control.wait_decision(id, Duration::from_secs(1)),
            Decision::Reject
        );
    }

    #[test]
    fn typed_lines_become_the_right_command() {
        assert_eq!(OperatorCommand::parse("/pause"), OperatorCommand::Pause);
        assert_eq!(OperatorCommand::parse(" /abort "), OperatorCommand::Abort);
        assert_eq!(
            OperatorCommand::parse("look at the login page"),
            OperatorCommand::Chat("look at the login page".to_owned())
        );
        assert_eq!(
            OperatorCommand::parse("/y"),
            OperatorCommand::Approve(u64::MAX)
        );
    }

    #[test]
    fn a_detached_control_accepts_events_and_refuses_commands() {
        let control = Control::detached();
        control.publish(MissionEvent::Chat {
            from: AGENT.to_owned(),
            text: "alone".to_owned(),
        });
        assert!(control.drain().is_empty());
        assert!(control.wait_until_running());
        let id = control.begin_approval(&request(2));
        assert_eq!(
            control.wait_decision(id, Duration::from_millis(20)),
            Decision::Reject
        );
    }

    #[test]
    fn chat_history_is_capped() {
        let (control, _operator) = Control::new();
        for index in 0..(CHAT_HISTORY + 10) {
            control.publish(MissionEvent::Chat {
                from: OPERATOR.to_owned(),
                text: format!("line {index}"),
            });
        }
        let state = control.state();
        assert_eq!(state.chat.len(), CHAT_HISTORY);
        assert_eq!(
            state.chat.last().unwrap().text,
            format!("line {}", CHAT_HISTORY + 9)
        );
    }
}
