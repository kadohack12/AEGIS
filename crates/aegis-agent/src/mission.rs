//! The mission loop: the only place where the layers meet.
//!
//! Order of operations for every proposed action, and nothing may reorder it:
//!
//! 1. the deterministic [`Gate`] decides — scope, tier, budget;
//! 2. a human decides, for tier 2 and above;
//! 3. the [`Executor`] runs it through the proxy;
//! 4. the sanitizer turns the output into typed facts;
//! 5. the graph absorbs the facts;
//! 6. a finding is created only if the evidence bundle verifies.
//!
//! The mission never sees model text after step 1: it sees a parsed
//! `aegis_core::Action`. The model never sees raw output: it sees the
//! sanitizer's summaries. Every hop narrows what can happen next.

use std::sync::Arc;

use aegis_core::Action;

use crate::event::{Control, MissionEvent, OperatorCommand};
use crate::evidence::{AuditCorrelation, EvidenceBundle, Finding};
use crate::graph::TargetGraph;
use crate::hitl::{ApprovalRequest, Approver, Decision};
use crate::llm::LlmError;
use crate::memory::{ActionRecord, MemoryStore, Severity};
use crate::planner::{
    AgentRole, Planner, PlannerContext, PlannerError, Proposal, Step, StopReason,
};
use crate::sanitizer::{Sanitizer, ToolOutput};
use crate::worker::{ToolRequest, WorkerError};

/// The deterministic gate in front of every action.
///
/// `aegis-guard` implements it; the mission only needs the answer.
pub trait Gate: Send + Sync {
    fn check(&self, action: &Action) -> GateDecision;
}

/// What the gate decided, with enough detail for the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateDecision {
    pub allow: bool,
    /// True when the RoE makes this action human-gated, whatever the tier.
    pub requires_human: bool,
    pub tier: u8,
    pub verdict: String,
    pub scope_code: String,
    pub reasons: Vec<String>,
    pub audit_seq: Option<u64>,
}

impl GateDecision {
    #[must_use]
    pub fn allow(tier: u8) -> Self {
        Self {
            allow: true,
            requires_human: tier >= 2,
            tier,
            verdict: "allow".to_owned(),
            scope_code: "in_scope".to_owned(),
            reasons: Vec::new(),
            audit_seq: None,
        }
    }

    #[must_use]
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            requires_human: false,
            tier: 0,
            verdict: "deny".to_owned(),
            scope_code: "out_of_scope".to_owned(),
            reasons: vec![reason.into()],
            audit_seq: None,
        }
    }
}

/// Runs one action. `aegis_agent::worker::Runner` is the real one.
pub trait Executor: Send + Sync {
    fn run(&self, request: &ToolRequest) -> Result<ToolOutput, WorkerError>;
}

impl Executor for crate::worker::Runner {
    fn run(&self, request: &ToolRequest) -> Result<ToolOutput, WorkerError> {
        crate::worker::Runner::run(self, request)
    }
}

/// How the mission ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopSummary {
    /// The planner returned a valid action until the step budget ran out.
    MaxSteps,
    /// The loop detector stopped a repetition.
    LoopBroken { repeats: usize },
    /// The model never produced a usable proposal.
    InvalidProposals { attempts: usize },
    /// The operator aborted.
    Aborted,
    /// Too many transport failures in a row.
    TooManyErrors { errors: usize },
    /// The model itself failed.
    ModelError(String),
}

impl StopSummary {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MaxSteps => "max_steps",
            Self::LoopBroken { .. } => "loop_broken",
            Self::InvalidProposals { .. } => "invalid_proposals",
            Self::Aborted => "aborted",
            Self::TooManyErrors { .. } => "too_many_errors",
            Self::ModelError(_) => "model_error",
        }
    }
}

/// Mission settings.
#[derive(Debug, Clone)]
pub struct MissionConfig {
    pub engagement: String,
    pub target: String,
    /// Human-readable perimeter, shown to the planner.
    pub scope_summary: String,
    pub max_steps: usize,
    pub max_transport_errors: usize,
}

impl MissionConfig {
    #[must_use]
    pub fn new(engagement: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            engagement: engagement.into(),
            target: target.into(),
            scope_summary: String::new(),
            max_steps: 12,
            max_transport_errors: 3,
        }
    }
}

/// What a finished mission produced.
#[derive(Debug, Clone)]
pub struct MissionOutcome {
    pub engagement: String,
    pub target: String,
    pub steps: usize,
    pub denials: usize,
    pub findings: Vec<Finding>,
    pub unverified: Vec<String>,
    pub stop: StopSummary,
    pub graph: TargetGraph,
}

/// Which specialist should act next. Deterministic, not model-driven.
#[must_use]
pub fn next_role(current: AgentRole, graph: &TargetGraph, findings: &[Finding]) -> AgentRole {
    match current {
        AgentRole::Recon if graph.endpoint_count() > 0 || graph.host_count() > 1 => {
            AgentRole::Audit
        }
        AgentRole::Audit if !findings.is_empty() => AgentRole::Verifier,
        other => other,
    }
}

/// Map an anomaly sentence to a severity. Conservative on purpose: an
/// unconfirmed anomaly is never critical.
#[must_use]
pub fn severity_for(anomaly: &str) -> Severity {
    let lowered = anomaly.to_ascii_lowercase();
    if lowered.contains("passwd") || lowered.contains("database") || lowered.contains("stack trace")
    {
        Severity::High
    } else if lowered.contains("directory listing") || lowered.contains("phpinfo") {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// Whether the loop should keep going after one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Continue,
    Abort,
}

/// The mission itself.
pub struct Mission {
    config: MissionConfig,
    planner: Planner,
    executor: Arc<dyn Executor>,
    sanitizer: Sanitizer,
    memory: Arc<dyn MemoryStore>,
    gate: Arc<dyn Gate>,
    approver: Arc<dyn Approver>,
    graph: TargetGraph,
    role: AgentRole,
    observations: Vec<String>,
    denials: Vec<String>,
    findings: Vec<Finding>,
    unverified: Vec<String>,
    steps: usize,
    denial_count: usize,
    transport_errors: usize,
    control: Arc<Control>,
    guidance: Vec<String>,
}

impl std::fmt::Debug for Mission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mission")
            .field("engagement", &self.config.engagement)
            .field("steps", &self.steps)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl Mission {
    pub fn new(
        config: MissionConfig,
        planner: Planner,
        executor: Arc<dyn Executor>,
        sanitizer: Sanitizer,
        memory: Arc<dyn MemoryStore>,
        gate: Arc<dyn Gate>,
        approver: Arc<dyn Approver>,
    ) -> Self {
        let mut graph = TargetGraph::new();
        if let Ok(target) = aegis_core::Target::parse(&config.target) {
            graph.seed_host(target.host.to_string());
        }
        Self {
            config,
            planner,
            executor,
            sanitizer,
            memory,
            gate,
            approver,
            graph,
            role: AgentRole::Recon,
            observations: Vec::new(),
            denials: Vec::new(),
            findings: Vec::new(),
            unverified: Vec::new(),
            steps: 0,
            denial_count: 0,
            transport_errors: 0,
            control: Control::detached(),
            guidance: Vec::new(),
        }
    }

    /// Attaches the live bridge: events out, operator commands in.
    #[must_use]
    pub fn with_control(mut self, control: Arc<Control>) -> Self {
        self.control = control;
        self
    }

    /// Run until a stop condition. Always returns an outcome: a mission that
    /// fails still has to explain itself.
    pub fn run(&mut self) -> MissionOutcome {
        let stop = self.drive();
        self.control.publish(MissionEvent::Stopped {
            reason: stop.as_str().to_owned(),
            steps: self.steps,
            denials: self.denial_count,
            findings: self.findings.len(),
        });
        if let Err(error) = self.memory.save_graph(&self.config.engagement, &self.graph) {
            self.unverified
                .push(format!("graph not persisted: {error}"));
        }
        MissionOutcome {
            engagement: self.config.engagement.clone(),
            target: self.config.target.clone(),
            steps: self.steps,
            denials: self.denial_count,
            findings: self.findings.clone(),
            unverified: self.unverified.clone(),
            stop,
            graph: self.graph.clone(),
        }
    }

    fn drive(&mut self) -> StopSummary {
        loop {
            // The only place operator input is read. Nothing typed here can
            // reach the guard's decision: it lands in the planner prompt.
            for command in self.control.drain() {
                self.apply(command);
            }
            self.guidance = self.control.take_guidance();
            if !self.control.wait_until_running() {
                return StopSummary::Aborted;
            }
            if self.steps >= self.config.max_steps {
                return StopSummary::MaxSteps;
            }
            let role = next_role(self.role, &self.graph, &self.findings);
            if role != self.role {
                let previous = self.role;
                self.role = role;
                self.planner.reset_loop_detector();
                self.control.publish(MissionEvent::Role {
                    role: role.as_str().to_owned(),
                    previous: previous.as_str().to_owned(),
                });
            }
            let context = self.context();
            let step = match self.planner.next(&context) {
                Ok(step) => step,
                Err(error) => return StopSummary::ModelError(describe_planner_error(&error)),
            };
            match step {
                Step::Act(proposal) => {
                    self.steps += 1;
                    if self.act(&proposal) == Flow::Abort {
                        return StopSummary::Aborted;
                    }
                    if self.transport_errors > self.config.max_transport_errors {
                        return StopSummary::TooManyErrors {
                            errors: self.transport_errors,
                        };
                    }
                }
                Step::Stop(StopReason::LoopBroken { repeats }) => {
                    return StopSummary::LoopBroken { repeats };
                }
                Step::Stop(StopReason::InvalidProposals { attempts }) => {
                    return StopSummary::InvalidProposals { attempts };
                }
            }
        }
    }

    fn context(&self) -> PlannerContext {
        PlannerContext {
            role: self.role,
            scope_summary: self.config.scope_summary.clone(),
            graph_summary: self.graph.summary(),
            observations: self.observations.clone(),
            denials: self.denials.clone(),
            guidance: self.guidance.clone(),
        }
    }

    /// Handles one operator command. Guidance steers the planner; it grants
    /// nothing, and every resulting action is still checked by the gate.
    fn apply(&mut self, command: OperatorCommand) {
        match command {
            OperatorCommand::Chat(text) => self.control.answer_chat(&text),
            OperatorCommand::Pause => self.control.pause(),
            OperatorCommand::Resume => self.control.resume_run(),
            OperatorCommand::Abort => self.control.abort(),
            // An approval that nobody is waiting for any more: ignore it, the
            // pending slot is already resolved or was never opened.
            OperatorCommand::Approve(_) | OperatorCommand::Deny(_) => {}
        }
    }

    /// Execute one allowed action. Only the operator can abort from here;
    /// transport failures are counted and judged by the caller.
    fn act(&mut self, proposal: &Proposal) -> Flow {
        let action = &proposal.action;
        self.control.publish(MissionEvent::Proposal {
            role: self.role.as_str().to_owned(),
            action: action.kind.as_str().to_owned(),
            target: action.target.to_string(),
            rationale: proposal.rationale.clone(),
        });
        let decision = self.gate.check(action);
        self.control.publish(MissionEvent::Guard {
            action: action.kind.as_str().to_owned(),
            target: action.target.to_string(),
            verdict: decision.verdict.clone(),
            tier: decision.tier,
            code: decision.scope_code.clone(),
            reasons: decision.reasons.clone(),
        });
        let _ = self.memory.save_action(&ActionRecord {
            engagement: self.config.engagement.clone(),
            agent: self.role.as_str().to_owned(),
            kind: action.kind.as_str().to_owned(),
            target: action.target.to_string(),
            tier: decision.tier,
            verdict: decision.verdict.clone(),
            scope_code: decision.scope_code.clone(),
        });

        if !decision.allow {
            self.note_denial(format!(
                "{} refused: {}",
                action.signature(),
                decision.reasons.join("; ")
            ));
            return Flow::Continue;
        }

        if decision.requires_human {
            let request = ApprovalRequest {
                engagement: self.config.engagement.clone(),
                agent: self.role.as_str().to_owned(),
                action: action.kind.as_str().to_owned(),
                target: action.target.to_string(),
                tier: decision.tier,
                reasons: if decision.reasons.is_empty() {
                    vec!["tier 2+ requires operator approval".to_owned()]
                } else {
                    decision.reasons.clone()
                },
            };
            match self.approver.ask(&request) {
                Decision::Approve => {}
                Decision::Reject => {
                    self.note_denial(format!("{} refused by the operator", action.signature()));
                    return Flow::Continue;
                }
                Decision::Abort => return Flow::Abort,
            }
        }

        let output = match self.executor.run(&ToolRequest {
            engagement: self.config.engagement.clone(),
            action: action.clone(),
        }) {
            Ok(output) => {
                self.transport_errors = 0;
                output
            }
            Err(error) => {
                self.transport_errors += 1;
                self.unverified
                    .push(format!("{} failed: {error}", action.signature()));
                return Flow::Continue;
            }
        };

        self.control.publish(MissionEvent::Executed {
            action: action.kind.as_str().to_owned(),
            target: action.target.to_string(),
            status: output.status.unwrap_or(0),
            bytes_down: output.body.len() as u64,
            duration_ms: 0,
        });

        let observation = self.sanitizer.sanitize(&output);
        self.graph.merge(&observation);
        self.control.publish(MissionEvent::Sanitized {
            observations: observation.endpoints.len() + observation.hosts.len(),
            anomalies: observation.anomalies.len(),
            neutralised: observation.injection_markers,
            note: observation.summary.clone(),
        });
        self.control.publish(MissionEvent::Graph {
            hosts: self.graph.host_count(),
            services: self.graph.service_count(),
            endpoints: self.graph.endpoint_count(),
            summary: self.graph.summary(),
            assets: self.graph.view(),
        });
        self.observations.push(observation_summary(&observation));
        if self.observations.len() > 5 {
            self.observations.remove(0);
        }

        if !observation.anomalies.is_empty() {
            let bundle = EvidenceBundle::build(
                action,
                &output,
                &observation,
                AuditCorrelation {
                    action: action.signature(),
                    verdict: decision.verdict.clone(),
                    scope_code: decision.scope_code.clone(),
                    audit_seq: decision.audit_seq,
                },
                self.sanitizer.mode(),
            );
            for anomaly in &observation.anomalies {
                self.record_finding(action, anomaly, &observation, &bundle);
            }
        }

        Flow::Continue
    }

    fn record_finding(
        &mut self,
        action: &Action,
        anomaly: &str,
        observation: &crate::sanitizer::SanitizedObservation,
        bundle: &EvidenceBundle,
    ) {
        let finding = Finding {
            asset: action.target.host.to_string(),
            kind: "exposure".to_owned(),
            severity: severity_for(anomaly),
            title: anomaly.to_owned(),
            description: describe_finding(action, anomaly, observation),
            evidence: bundle.clone(),
        };
        match finding.to_record(&self.config.engagement) {
            Ok(record) => {
                if let Err(error) = self.memory.save_finding(&record) {
                    self.unverified
                        .push(format!("{anomaly}: not stored ({error})"));
                    return;
                }
                self.control.publish(MissionEvent::Finding {
                    id: format!("F{:02}", self.findings.len() + 1),
                    asset: finding.asset.clone(),
                    severity: finding.severity.as_str().to_owned(),
                    title: finding.title.clone(),
                    replay: finding.evidence.replay_command(),
                    sha256: finding.evidence.response.body_sha256.clone(),
                });
                self.findings.push(finding);
            }
            Err(error) => self
                .unverified
                .push(format!("{anomaly}: evidence failed verification ({error})")),
        }
    }

    fn note_denial(&mut self, note: String) {
        self.denial_count += 1;
        self.denials.push(note);
        if self.denials.len() > 5 {
            self.denials.remove(0);
        }
    }
}

fn describe_planner_error(error: &PlannerError) -> String {
    match error {
        PlannerError::Llm(LlmError::MockExhausted(calls)) => {
            format!("mock model exhausted after {calls} call(s)")
        }
        PlannerError::Llm(other) => format!("model unavailable: {other}"),
    }
}

fn observation_summary(observation: &crate::sanitizer::SanitizedObservation) -> String {
    let mut parts = vec![observation.summary.clone()];
    if !observation.technologies.is_empty() {
        parts.push(format!("tech: {}", observation.technologies.join(", ")));
    }
    if !observation.endpoints.is_empty() {
        parts.push(format!("{} endpoint(s)", observation.endpoints.len()));
    }
    if observation.injection_markers > 0 {
        parts.push(format!(
            "{} injection marker(s) neutralised",
            observation.injection_markers
        ));
    }
    parts.retain(|part| !part.is_empty());
    parts.join("; ")
}

fn describe_finding(
    action: &Action,
    anomaly: &str,
    observation: &crate::sanitizer::SanitizedObservation,
) -> String {
    let mut description = format!("{anomaly}. Observed while requesting `{}`.", action.target);
    if !observation.technologies.is_empty() {
        description.push_str(&format!(
            " Reported technologies: {}.",
            observation.technologies.join(", ")
        ));
    }
    description
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hitl::ScriptedApprover;
    use crate::llm::{MockLlmClient, MockReply};
    use crate::memory::InMemoryStore;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct FnGate(Box<dyn Fn(&Action) -> GateDecision + Send + Sync>);

    impl Gate for FnGate {
        fn check(&self, action: &Action) -> GateDecision {
            (self.0)(action)
        }
    }

    #[derive(Debug)]
    struct ScriptedExecutor {
        responses: Mutex<VecDeque<Result<ToolOutput, WorkerError>>>,
        calls: Mutex<Vec<String>>,
    }

    impl ScriptedExecutor {
        fn new(responses: Vec<Result<ToolOutput, WorkerError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl Executor for ScriptedExecutor {
        fn run(&self, request: &ToolRequest) -> Result<ToolOutput, WorkerError> {
            self.calls
                .lock()
                .expect("calls")
                .push(request.action.signature());
            self.responses
                .lock()
                .expect("responses")
                .pop_front()
                .unwrap_or(Err(WorkerError::Transport("script exhausted".to_owned())))
        }
    }

    fn proposal(target: &str) -> MockReply {
        MockReply::text(format!(
            r#"{{"kind":"http-request","target":"{target}","method":"GET","intensity":null,"destructive":false,"rationale":"look"}}"#
        ))
    }

    fn page(body: &str) -> ToolOutput {
        ToolOutput::new("http-request", "http://acme.test:80/", body).with_status(200)
    }

    fn mission(
        script: Vec<MockReply>,
        responses: Vec<Result<ToolOutput, WorkerError>>,
        gate: Arc<dyn Gate>,
        approver: Arc<dyn Approver>,
        max_steps: usize,
    ) -> (Mission, Arc<InMemoryStore>, Arc<ScriptedExecutor>) {
        let config = MissionConfig {
            engagement: "eng".to_owned(),
            target: "http://acme.test".to_owned(),
            scope_summary: "domain acme.test, port 80, method GET".to_owned(),
            max_steps,
            max_transport_errors: 3,
        };
        let planner = Planner::new(Arc::new(MockLlmClient::from_script(script)));
        let executor = Arc::new(ScriptedExecutor::new(responses));
        let memory = Arc::new(InMemoryStore::new());
        let mission = Mission::new(
            config,
            planner,
            executor.clone(),
            Sanitizer::deterministic(),
            memory.clone(),
            gate,
            approver,
        );
        (mission, memory, executor)
    }

    fn allow_all() -> Arc<dyn Gate> {
        Arc::new(FnGate(Box::new(|_| GateDecision::allow(1))))
    }

    #[test]
    fn a_mission_discovers_then_verifies_findings() {
        let listing = page(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\n\r\n<title>Index of /files</title>\
             <a href=\"/files\">files</a>",
        );
        let passwd = page("HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/bash");
        let (mut mission, memory, executor) = mission(
            vec![
                proposal("http://acme.test/"),
                proposal("http://acme.test/files"),
            ],
            vec![Ok(listing), Ok(passwd)],
            allow_all(),
            Arc::new(ScriptedApprover::new([])),
            2,
        );

        let outcome = mission.run();
        assert_eq!(outcome.stop, StopSummary::MaxSteps);
        assert_eq!(outcome.steps, 2);
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[1].severity, Severity::High);
        assert_eq!(memory.findings().len(), 2);
        assert!(memory.findings().iter().all(|finding| finding.verified));
        assert!(outcome.graph.endpoint_count() >= 1);
        assert_eq!(executor.calls().len(), 2);
        assert_eq!(memory.actions().len(), 2);
        assert!(memory.graph("eng").is_some());
    }

    #[test]
    fn a_refused_action_is_recorded_and_never_executed() {
        let gate: Arc<dyn Gate> =
            Arc::new(FnGate(Box::new(|_| GateDecision::deny("reserved_address"))));
        let (mut mission, memory, executor) = mission(
            vec![proposal("http://169.254.169.254/latest/meta-data")],
            vec![],
            gate,
            Arc::new(ScriptedApprover::new([])),
            1,
        );
        let outcome = mission.run();
        assert_eq!(outcome.denials, 1);
        assert!(executor.calls().is_empty());
        assert!(outcome.unverified.is_empty());
        assert_eq!(memory.actions()[0].verdict, "deny");
    }

    #[test]
    fn tier_two_actions_wait_for_the_operator() {
        let gate: Arc<dyn Gate> = Arc::new(FnGate(Box::new(|_| {
            let mut decision = GateDecision::allow(2);
            decision.reasons = vec!["destructive method".to_owned()];
            decision
        })));
        let approver = Arc::new(ScriptedApprover::new([Decision::Reject, Decision::Approve]));
        let (mut mission, memory, executor) = mission(
            vec![
                proposal("http://acme.test/admin"),
                proposal("http://acme.test/login"),
            ],
            vec![Ok(page("HTTP/1.1 200 OK\r\n\r\nhello"))],
            gate,
            approver.clone(),
            2,
        );

        let outcome = mission.run();
        assert_eq!(outcome.denials, 1);
        assert_eq!(executor.calls().len(), 1);
        assert_eq!(approver.requests().len(), 2);
        assert_eq!(approver.requests()[0].tier, 2);
        assert_eq!(memory.actions().len(), 2);
    }

    #[test]
    fn an_abort_stops_the_mission() {
        let gate: Arc<dyn Gate> = Arc::new(FnGate(Box::new(|_| GateDecision::allow(3))));
        let (mut mission, _memory, executor) = mission(
            vec![proposal("http://acme.test/")],
            vec![Ok(page("HTTP/1.1 200 OK\r\n\r\n"))],
            gate,
            Arc::new(ScriptedApprover::new([Decision::Abort])),
            5,
        );
        let outcome = mission.run();
        assert_eq!(outcome.stop, StopSummary::Aborted);
        assert!(executor.calls().is_empty());
    }

    #[test]
    fn repeated_transport_failures_end_the_mission() {
        let failure = || Err(WorkerError::Transport("connection refused".to_owned()));
        let (mut mission, _memory, _executor) = mission(
            vec![
                proposal("http://acme.test/a"),
                proposal("http://acme.test/b"),
                proposal("http://acme.test/c"),
                proposal("http://acme.test/d"),
            ],
            vec![failure(), failure(), failure(), failure()],
            allow_all(),
            Arc::new(ScriptedApprover::new([])),
            4,
        );
        let outcome = mission.run();
        assert_eq!(outcome.stop, StopSummary::TooManyErrors { errors: 4 });
        assert_eq!(outcome.unverified.len(), 4);
        assert!(outcome.unverified[0].contains("connection refused"));
    }

    #[test]
    fn a_missing_model_is_reported_as_such() {
        let (mut mission, _memory, _executor) = mission(
            vec![],
            vec![],
            allow_all(),
            Arc::new(ScriptedApprover::new([])),
            3,
        );
        let outcome = mission.run();
        assert!(matches!(outcome.stop, StopSummary::ModelError(_)));
        assert_eq!(outcome.stop.as_str(), "model_error");
    }

    #[test]
    fn roles_hand_off_deterministically() {
        let mut graph = TargetGraph::new();
        graph.seed_host("acme.test");
        assert_eq!(next_role(AgentRole::Recon, &graph, &[]), AgentRole::Recon);

        let mut observed = crate::sanitizer::SanitizedObservation {
            hosts: vec!["acme.test".to_owned()],
            ..Default::default()
        };
        observed.endpoints.push(crate::sanitizer::EndpointFact {
            host: "acme.test".to_owned(),
            port: Some(80),
            method: "GET".to_owned(),
            path: "/login".to_owned(),
            status: Some(200),
        });
        graph.merge(&observed);
        assert_eq!(next_role(AgentRole::Recon, &graph, &[]), AgentRole::Audit);
        assert_eq!(next_role(AgentRole::Audit, &graph, &[]), AgentRole::Audit);
    }

    #[test]
    fn severities_stay_conservative() {
        assert_eq!(severity_for("directory listing exposed"), Severity::Medium);
        assert_eq!(
            severity_for("passwd-style file content in the response"),
            Severity::High
        );
        assert_eq!(severity_for("something odd"), Severity::Low);
    }
}
