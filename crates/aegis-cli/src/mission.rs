//! `aegis mission` — wire the agent to the guard, the worker and the operator.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aegis_agent::hitl::{ApprovalChannel, Approver, ChannelApprover, Decision};
use aegis_agent::llm::LlmConfig;
use aegis_agent::memory::{InMemoryStore, MemoryStore, PostgresStore};
use aegis_agent::mission::{Mission, MissionConfig};
use aegis_agent::planner::Planner;
use aegis_agent::report::{render_json, render_markdown, ReportMeta};
use aegis_agent::sanitizer::Sanitizer;
use aegis_agent::worker::{Runner, RunnerConfig, WorkerError};
use aegis_core::RoE;
use aegis_guard::PolicyEngine;
use anyhow::{anyhow, Context, Result};
use std::process::ExitCode;

use crate::cli::MissionArgs;
use crate::session::{describe_scope, now, GuardGate};

/// Approves everything. Only reachable through an explicit `--yes`.
struct YesApprover;

impl Approver for YesApprover {
    fn ask(&self, _request: &aegis_agent::hitl::ApprovalRequest) -> Decision {
        Decision::Approve
    }
}

pub fn run(args: &MissionArgs) -> Result<ExitCode> {
    crate::session::verify_roe_signature(&args.roe, args.pubkey.as_deref())?;
    let roe =
        RoE::load(&args.roe).with_context(|| format!("loading RoE {}", args.roe.display()))?;
    let engine = PolicyEngine::from_roe(&roe).context("compiling the scope")?;
    let summary = engine.scope().summary();

    let config = LlmConfig::from_env().context(
        "reading the model configuration: set AEGIS_LLM_PROVIDER and its companion variables",
    )?;
    let client = config.shared().context("building the model client")?;

    let runner_config = match RunnerConfig::from_env() {
        Ok(config) => config,
        Err(WorkerError::NoProxy) => {
            return Err(anyhow!(
                "AEGIS_EGRESS_PROXY is not set. Start `aegis guard serve --roe {}` \
                 and export AEGIS_EGRESS_PROXY=127.0.0.1:8888 before running a mission.",
                args.roe.display()
            ));
        }
        Err(error) => return Err(error).context("reading the worker configuration"),
    };
    let runner = Runner::new(runner_config).context("building the restricted runner")?;

    let memory: Arc<dyn MemoryStore> = match std::env::var("AEGIS_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(
            PostgresStore::connect(&url)
                .context("connecting to PostgreSQL (AEGIS_DATABASE_URL)")?,
        ),
        _ => Arc::new(InMemoryStore::new()),
    };

    let sanitizer = if args.llm_extraction {
        Sanitizer::with_llm(client.clone())
    } else {
        Sanitizer::deterministic()
    };

    let approver: Arc<dyn Approver> = if args.yes {
        eprintln!(
            "warning: --yes approves every human-gated action. \
             Only do this against a lab you own."
        );
        Arc::new(YesApprover)
    } else {
        let (approver, channel) = ChannelApprover::new(Duration::from_secs(args.approval_timeout));
        spawn_operator(channel);
        Arc::new(approver)
    };

    let engagement = args
        .engagement
        .clone()
        .unwrap_or_else(|| engine.engagement().to_owned());

    let mission_config = MissionConfig {
        engagement: engagement.clone(),
        target: args.target.clone(),
        scope_summary: describe_scope(&summary),
        max_steps: args.max_steps,
        max_transport_errors: 3,
    };

    let mut mission = Mission::new(
        mission_config,
        Planner::new(client),
        Arc::new(runner),
        sanitizer,
        memory,
        Arc::new(GuardGate::new(engine)),
        approver,
    );

    let outcome = mission.run();
    let meta = ReportMeta {
        engagement: outcome.engagement.clone(),
        target: outcome.target.clone(),
        generated_at: now(),
        roe_digest: format!("{} ({})", args.roe.display(), summary.domains.join(", ")),
        steps: outcome.steps,
        denials: outcome.denials,
        unverified: outcome.unverified.clone(),
    };

    let markdown = render_markdown(&meta, &outcome.findings);
    let json = render_json(&meta, &outcome.findings).context("rendering the JSON report")?;
    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("creating {}", args.out.display()))?;
    let markdown_path = args.out.join(format!("{engagement}.md"));
    let json_path = args.out.join(format!("{engagement}.json"));
    write_file(&markdown_path, &markdown)?;
    write_file(&json_path, &json)?;

    println!("mission   : {engagement}");
    println!("stopped   : {}", outcome.stop.as_str());
    println!("actions   : {}", outcome.steps);
    println!("refusals  : {}", outcome.denials);
    println!("findings  : {}", outcome.findings.len());
    println!("hosts     : {}", outcome.graph.host_count());
    println!("report    : {}", markdown_path.display());
    println!("machine   : {}", json_path.display());

    Ok(ExitCode::SUCCESS)
}

fn write_file(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))
}

/// Reads operator decisions from the terminal while the mission runs.
fn spawn_operator(channel: ApprovalChannel) {
    std::thread::spawn(move || {
        while let Some(request) = channel.next_request() {
            println!("\napproval required");
            println!("  engagement : {}", request.engagement);
            println!("  agent      : {}", request.agent);
            println!("  action     : {} {}", request.action, request.target);
            println!("  tier       : {}", request.tier);
            for reason in &request.reasons {
                println!("  reason     : {reason}");
            }
            print!("approve? [y]es / [n]o / [a]bort: ");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_err() {
                channel.decide(Decision::Abort);
                return;
            }
            match line.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => channel.decide(Decision::Approve),
                "a" | "abort" => {
                    channel.decide(Decision::Abort);
                    return;
                }
                _ => channel.decide(Decision::Reject),
            }
        }
    });
}
