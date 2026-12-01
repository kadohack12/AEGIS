//! Everything the three front ends (`mission run`, `mission chat`, `ui`) share.
//!
//! One place builds the guard, the proxy, the audit trail and the control hub,
//! so the scope check can never be wired differently in one front end than in
//! another. The gate below is the only implementation of `Gate` in the binary.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aegis_agent::event::{Control, OperatorHandle};
use aegis_agent::hitl::ControlApprover;
use aegis_agent::llm::{LlmClient, LlmConfig};
use aegis_agent::memory::{InMemoryStore, MemoryStore, PostgresStore};
use aegis_agent::mission::{Gate, GateDecision, Mission, MissionConfig};
use aegis_agent::planner::Planner;
use aegis_agent::report::{render_json, render_markdown, ReportMeta};
use aegis_agent::sandbox::{HttpSandbox, NoSandbox, Sandbox};
use aegis_agent::sanitizer::Sanitizer;
use aegis_agent::worker::{ProxyEndpoint, Runner, RunnerConfig};
use aegis_core::{Action, ActionKind, EngagementMode, HttpMethod, QuickEngagement, RoE, Target};
use aegis_guard::audit::{AuditLog, Signer, Tap};
use aegis_guard::{Decision as GuardDecision, PolicyEngine, Proxy, ScopeSummary};
use anyhow::{anyhow, bail, Context, Result};

/// The deterministic gate, as the mission sees it.
pub struct GuardGate {
    engine: PolicyEngine,
    sequence: AtomicU64,
}

impl GuardGate {
    #[must_use]
    pub fn new(engine: PolicyEngine) -> Self {
        Self {
            engine,
            sequence: AtomicU64::new(0),
        }
    }
}

impl GuardGate {
    fn next_sequence(&self) -> Option<u64> {
        Some(self.sequence.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

impl Gate for GuardGate {
    fn check(&self, action: &Action) -> GateDecision {
        let assessment = self.engine.assess(action);
        let allow = assessment.decision != GuardDecision::Deny;
        GateDecision {
            allow,
            requires_human: assessment.decision == GuardDecision::RequireApproval
                || assessment.tier.as_u8() >= 2,
            tier: assessment.tier.as_u8(),
            verdict: assessment.decision.as_str().to_owned(),
            scope_code: assessment.scope.reason_code().to_owned(),
            reasons: assessment.reasons.clone(),
            audit_seq: self.next_sequence(),
        }
    }

    /// A shell command is judged by the same engine, on the same scope, with
    /// the same tier table: the fact that it arrives as an argv vector instead
    /// of an `Action` changes nothing.
    fn check_command(&self, command: &aegis_core::shell::ShellCommand) -> GateDecision {
        let assessment = self.engine.assess_command(command);
        let allow = assessment.decision != GuardDecision::Deny;
        GateDecision {
            allow,
            requires_human: assessment.decision == GuardDecision::RequireApproval
                || assessment.tier.as_u8() >= 2,
            tier: assessment.tier.as_u8(),
            verdict: assessment.decision.as_str().to_owned(),
            scope_code: assessment.scope.reason_code().to_owned(),
            reasons: assessment.reasons.clone(),
            audit_seq: self.next_sequence(),
        }
    }

    /// Reading and writing inside the worker workspace is local bookkeeping: it
    /// cannot reach the target, so it is allowed at tier 1, but never outside
    /// `/workspace`.
    fn check_workspace(&self, path: &str, write: bool) -> GateDecision {
        let inside = path == "/workspace" || path.starts_with("/workspace/");
        if !inside {
            return GateDecision::deny(format!(
                "{path} is outside /workspace: worker file access is confined"
            ));
        }
        GateDecision {
            allow: true,
            requires_human: false,
            tier: 1,
            verdict: "allow".to_owned(),
            scope_code: "workspace".to_owned(),
            reasons: vec![format!(
                "{} inside the worker workspace",
                if write { "write" } else { "read" }
            )],
            audit_seq: self.next_sequence(),
        }
    }
}

/// How a front end wants its session built.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// A signed RoE, or `None` to synthesise one from `mode`, `target`/`scope`.
    pub roe: Option<PathBuf>,
    /// In-scope pattern used when no RoE file is given.
    pub scope: Option<String>,
    /// Mode of a synthesised engagement.
    pub mode: EngagementMode,
    /// Target, or `None` to take the first in-scope domain.
    pub target: Option<String>,
    /// Worker sandbox URL; `None` disables the shell tools.
    pub sandbox: Option<String>,
    /// `stderr`, `none`, or a path to append JSONL to.
    pub audit_log: String,
    pub audit_key: Option<PathBuf>,
    pub engagement: Option<String>,
    pub max_steps: usize,
    pub approval_timeout: u64,
    /// Where the egress proxy listens. `127.0.0.1:0` picks a free port.
    pub proxy_listen: String,
    pub llm_extraction: bool,
    /// Public key that must verify `<ROE>.sig`, if one is given.
    pub pubkey: Option<PathBuf>,
    /// A front end that keeps talking after a prose answer (`chat`, `ui`).
    /// One-shot runs (`mission run`) end the session instead.
    pub interactive: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            roe: None,
            scope: None,
            mode: EngagementMode::Strict,
            target: None,
            sandbox: None,
            audit_log: "stderr".to_owned(),
            audit_key: None,
            engagement: None,
            max_steps: 12,
            approval_timeout: 300,
            proxy_listen: "127.0.0.1:0".to_owned(),
            llm_extraction: false,
            pubkey: None,
            interactive: false,
        }
    }
}

/// Refuses to build a session on a RoE that does not match `<ROE>.sig`.
///
/// Without a public key the file is trusted as-is — the v0.3 behaviour — but the
/// operator is told so on stderr. With one, a missing signature, a malformed
/// one and a wrong one all stop the session before anything is loaded.
pub fn verify_roe_signature(roe: &Path, pubkey: Option<&Path>) -> Result<()> {
    let Some(pubkey) = pubkey else {
        eprintln!("WARNING: RoE signature not checked (no --pubkey), the file is trusted as-is");
        return Ok(());
    };
    let bytes = std::fs::read(roe).with_context(|| format!("reading {}", roe.display()))?;
    let signature_path = roe_signature_path(roe);
    let signature = std::fs::read_to_string(&signature_path)
        .with_context(|| format!("reading {}", signature_path.display()))?;
    let public =
        std::fs::read_to_string(pubkey).with_context(|| format!("reading {}", pubkey.display()))?;
    aegis_core::sign::verify_roe(&bytes, &public, &signature).with_context(|| {
        format!(
            "the RoE {} does not match its signature: refusing to start",
            roe.display()
        )
    })?;
    eprintln!("RoE signature verified against {}", pubkey.display());
    Ok(())
}

/// `<ROE>.sig`, next to the RoE file.
#[must_use]
pub fn roe_signature_path(roe: &Path) -> PathBuf {
    let mut name = roe.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
}

/// A guard, a proxy, an audit trail and a control hub, ready to run a mission.
pub struct Session {
    pub engine: Arc<PolicyEngine>,
    pub scope_summary: String,
    pub summary: ScopeSummary,
    pub engagement: String,
    pub target: String,
    pub proxy: Arc<Proxy>,
    pub proxy_addr: SocketAddr,
    /// Set when the operator exported `AEGIS_EGRESS_PROXY`: their guard service
    /// is then the chokepoint, and this session's proxy stays idle.
    pub egress: Option<String>,
    pub control: Arc<Control>,
    pub operator: OperatorHandle,
    client: Arc<dyn LlmClient>,
    memory: Arc<dyn MemoryStore>,
    sanitizer: Sanitizer,
    sandbox: Arc<dyn Sandbox>,
    max_steps: usize,
    approval_timeout: Duration,
    interactive: bool,
}

impl Session {
    /// Loads the RoE, compiles the scope, opens the trail and starts the proxy.
    ///
    /// The proxy is always started: the worker gets its address from here and
    /// never from the environment, so there is no path to the target that
    /// bypasses the guard.
    pub fn start(config: &SessionConfig, tap: Option<Tap>) -> Result<Self> {
        let roe = match &config.roe {
            Some(path) => {
                verify_roe_signature(path, config.pubkey.as_deref())?;
                RoE::load(path).with_context(|| format!("loading RoE {}", path.display()))?
            }
            None => {
                if config.target.is_none() && config.scope.is_none() {
                    bail!(
                        "give --roe, or a --target/--scope with --mode to synthesise an engagement"
                    );
                }
                eprintln!(
                    "no RoE file: synthesising a `{}` engagement (the guard is unchanged)",
                    config.mode
                );
                let mut quick = QuickEngagement {
                    mode: config.mode,
                    target: config.target.as_deref(),
                    scope: config.scope.as_deref(),
                    engagement: config.engagement.as_deref(),
                    start: time::OffsetDateTime::now_utc(),
                };
                quick.start = time::OffsetDateTime::now_utc();
                aegis_core::synthesize(&quick).context("synthesising the engagement")?
            }
        };
        if !roe.is_active_now() {
            bail!(
                "the RoE is not active right now (window {} -> {})",
                roe.metadata.valid_from.date(),
                roe.metadata.valid_until.date()
            );
        }

        let engine = Arc::new(PolicyEngine::from_roe(&roe).context("compiling the scope")?);
        let summary = engine.scope().summary();
        let scope_summary = describe_scope(&summary);

        let audit = open_audit(&config.audit_log, config.audit_key.as_deref(), tap)?;
        let proxy = Arc::new(Proxy::new(Arc::clone(&engine), Arc::new(audit)));
        let proxy_addr = spawn_proxy(&proxy, &config.proxy_listen)?;
        // An operator who started `aegis guard serve` and exported
        // AEGIS_EGRESS_PROXY expects that process to be the chokepoint, with
        // its own trail. Honour it instead of silently routing around it.
        let egress = match std::env::var("AEGIS_EGRESS_PROXY") {
            Ok(value) if !value.trim().is_empty() => Some(value.trim().to_owned()),
            _ => None,
        };

        let target = match &config.target {
            Some(target) => target.clone(),
            None => default_target(&summary)?,
        };

        let llm = LlmConfig::from_env().context(
            "reading the model configuration: set AEGIS_LLM_PROVIDER and its companion variables",
        )?;
        let client = llm.shared().context("building the model client")?;

        let memory: Arc<dyn MemoryStore> = match std::env::var("AEGIS_DATABASE_URL") {
            Ok(url) if !url.trim().is_empty() => Arc::new(
                PostgresStore::connect(&url)
                    .context("connecting to PostgreSQL (AEGIS_DATABASE_URL)")?,
            ),
            _ => Arc::new(InMemoryStore::new()),
        };

        let sanitizer = if config.llm_extraction {
            Sanitizer::with_llm(Arc::clone(&client))
        } else {
            Sanitizer::deterministic()
        };

        let sandbox: Arc<dyn Sandbox> = match config.sandbox.as_deref() {
            Some(url) if !url.trim().is_empty() => {
                let token = std::env::var("AEGIS_SANDBOX_TOKEN").ok();
                Arc::new(
                    HttpSandbox::new(url, token, Duration::from_secs(660))
                        .map_err(|error| anyhow!("sandbox {url}: {error}"))?,
                )
            }
            _ => Arc::new(NoSandbox),
        };

        let (control, operator) = Control::new();
        // Announced before anything else, so a console that connects a
        // millisecond later already knows what it is looking at.
        control.announce(
            engine.engagement(),
            &target,
            &scope_summary,
            &[
                aegis_agent::planner::AgentRole::Recon.as_str(),
                aegis_agent::planner::AgentRole::Audit.as_str(),
                aegis_agent::planner::AgentRole::Verifier.as_str(),
            ],
        );

        Ok(Self {
            engagement: config
                .engagement
                .clone()
                .unwrap_or_else(|| engine.engagement().to_owned()),
            engine,
            scope_summary,
            summary,
            target,
            proxy,
            proxy_addr,
            egress,
            control,
            operator,
            client,
            memory,
            sanitizer,
            sandbox,
            max_steps: config.max_steps,
            approval_timeout: Duration::from_secs(config.approval_timeout),
            interactive: config.interactive,
        })
    }

    /// Builds a mission wired to this session: same gate, same proxy, same hub.
    pub fn mission(&self) -> Result<Mission> {
        let approver = Arc::new(ControlApprover::new(
            Arc::clone(&self.control),
            self.approval_timeout,
        ));
        self.mission_with_approver(approver)
    }

    /// Same wiring, with the caller's approver (`mission run --yes` uses one
    /// that approves everything, after an explicit warning).
    pub fn mission_with_approver(
        &self,
        approver: Arc<dyn aegis_agent::hitl::Approver>,
    ) -> Result<Mission> {
        let endpoint = match &self.egress {
            Some(address) => address.clone(),
            None => self.proxy_addr.to_string(),
        };
        let runner = Runner::new(RunnerConfig::new(ProxyEndpoint::parse(&endpoint)?))
            .context("building the restricted runner")?;

        let shell = self.sandbox.describe() != "none (worker_shell disabled)";
        let planner = Planner::new(Arc::clone(&self.client))
            .conversational(self.target.clone(), aegis_agent::tools::specs(shell))
            .interactive(self.interactive);

        let mut mission = Mission::new(
            MissionConfig {
                engagement: self.engagement.clone(),
                target: self.target.clone(),
                scope_summary: self.scope_summary.clone(),
                max_steps: self.max_steps,
                interactive: self.interactive,
            },
            planner,
            Arc::new(runner),
            self.sanitizer.clone(),
            Arc::clone(&self.memory),
            Arc::new(GuardGate::new((*self.engine).clone())),
            approver,
        )
        .with_control(Arc::clone(&self.control))
        .with_sandbox(Arc::clone(&self.sandbox));

        // The operator's own target is probed first, exactly as typed.
        if let Ok(target) = Target::parse(&self.target) {
            mission = mission.with_bootstrap(
                Action::new(ActionKind::HttpRequest, target).with_method(HttpMethod::Get),
            );
        }
        Ok(mission)
    }

    /// Which process is the chokepoint, for the banners.
    #[must_use]
    pub fn proxy_description(&self) -> String {
        match &self.egress {
            Some(address) => {
                format!("{address} (external guard; its audit trail is the one to archive)")
            }
            None => format!(
                "{} (in-process; every worker request goes through it)",
                self.proxy_addr
            ),
        }
    }

    /// Human-readable sandbox description for the banner.
    #[must_use]
    pub fn sandbox(&self) -> &Arc<dyn Sandbox> {
        &self.sandbox
    }

    /// Renders both reports from a finished mission.
    pub fn reports(
        &self,
        outcome: &aegis_agent::mission::MissionOutcome,
    ) -> Result<(String, String)> {
        self.settle_audit();
        let meta = ReportMeta {
            engagement: outcome.engagement.clone(),
            target: outcome.target.clone(),
            generated_at: now(),
            roe_digest: format!(
                "{} ({})",
                self.roe_path_hint(),
                self.summary.domains.join(", ")
            ),
            steps: outcome.steps,
            denials: outcome.denials,
            unverified: outcome.unverified.clone(),
        };
        let markdown = render_markdown(&meta, &outcome.findings);
        let json = render_json(&meta, &outcome.findings).context("rendering the JSON report")?;
        Ok((markdown, json))
    }

    /// Lets the proxy finish the record of the last answer before the report is
    /// built from the trail. The handler writes it after the client got its
    /// bytes, so a mission that stops on the spot can otherwise close the
    /// process first and lose that entry.
    fn settle_audit(&self) {
        if !self.proxy.drain(Duration::from_secs(2)) {
            eprintln!(
                "warning: a proxy handler is still running; the last audit entry may be missing"
            );
        }
    }

    fn roe_path_hint(&self) -> String {
        format!("engagement {}", self.engagement)
    }

    /// Writes both reports under `dir`.
    pub fn write_reports(
        &self,
        outcome: &aegis_agent::mission::MissionOutcome,
        dir: &Path,
    ) -> Result<(PathBuf, PathBuf)> {
        let (markdown, json) = self.reports(outcome)?;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let markdown_path = dir.join(format!("{}.md", self.engagement));
        let json_path = dir.join(format!("{}.json", self.engagement));
        std::fs::write(&markdown_path, markdown)
            .with_context(|| format!("writing {}", markdown_path.display()))?;
        std::fs::write(&json_path, json)
            .with_context(|| format!("writing {}", json_path.display()))?;
        Ok((markdown_path, json_path))
    }
}

/// Opens the audit sink, optionally signing it and optionally tapping it.
pub fn open_audit(spec: &str, audit_key: Option<&Path>, tap: Option<Tap>) -> Result<AuditLog> {
    let signer = match audit_key {
        Some(path) => Some(
            Signer::from_file(path)
                .with_context(|| format!("reading the audit key {}", path.display()))?,
        ),
        None => None,
    };

    let log = match spec {
        "none" | "off" => AuditLog::discard(),
        "stderr" => AuditLog::stderr(),
        path => AuditLog::file(Path::new(path))
            .with_context(|| format!("opening the audit log {path}"))?,
    };

    let log = match tap {
        Some(tap) => log.tap(move |record| tap(record)),
        None => log,
    };

    let log = match signer {
        Some(signer) => {
            eprintln!(
                "  audit trail signed with ed25519 key {}",
                signer.public_hex()
            );
            log.signed(signer)
        }
        None => {
            if !matches!(spec, "none" | "off") {
                eprintln!("  audit trail is chained but unsigned: pass --audit-key to sign it");
            }
            log
        }
    };

    Ok(log)
}

/// Binds the proxy and serves it on its own thread. Returns the real address.
pub fn spawn_proxy(proxy: &Arc<Proxy>, address: &str) -> Result<SocketAddr> {
    let listener = TcpListener::bind(address).with_context(|| format!("cannot bind {address}"))?;
    let bound = listener.local_addr().context("reading the proxy address")?;
    let proxy = Arc::clone(proxy);
    std::thread::spawn(move || {
        if let Err(error) = proxy.serve_http(listener) {
            eprintln!("proxy stopped: {error}");
        }
    });
    Ok(bound)
}

/// The first in-scope domain, as a URL, when no target was given.
pub fn default_target(summary: &ScopeSummary) -> Result<String> {
    let domain = summary
        .domains
        .first()
        .ok_or_else(|| anyhow!("no target given and the scope lists no domain"))?;
    if summary.ports.iter().any(|port| port == "443") {
        Ok(format!("https://{domain}/"))
    } else {
        Ok(format!("http://{domain}/"))
    }
}

/// One-line perimeter, as shown to the planner and to the operator.
#[must_use]
pub fn describe_scope(summary: &ScopeSummary) -> String {
    format!(
        "domains: {}; cidrs: {}; ports: {}; methods: {}; private ranges: {}",
        join(&summary.domains),
        join(&summary.cidrs),
        join(&summary.ports),
        join(&summary.methods),
        summary.allow_private_ranges
    )
}

fn join(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

/// RFC 3339 timestamp, UTC.
#[must_use]
pub fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "unknown".to_owned())
}
