//! `aegis mission` — wire the agent to the guard, the worker and the operator.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use aegis_agent::hitl::{ApprovalChannel, Approver, ChannelApprover, Decision};
use anyhow::Result;
use std::process::ExitCode;

use crate::cli::MissionArgs;
use crate::session::{Session, SessionConfig};

/// Approves everything. Only reachable through an explicit `--yes`.
struct YesApprover;

impl Approver for YesApprover {
    fn ask(&self, _request: &aegis_agent::hitl::ApprovalRequest) -> Decision {
        Decision::Approve
    }
}

pub fn run(args: &MissionArgs) -> Result<ExitCode> {
    // One wiring for every front end: the guard, the proxy, the model and the
    // sandbox are built by the session, so `mission run` can never enforce a
    // different scope than `ui` or `mission chat`.
    let config = SessionConfig {
        roe: args.roe.clone(),
        scope: args.scope.clone(),
        mode: effective_mode(args.engagement_mode, args.lab),
        target: args.target.clone(),
        sandbox: args.sandbox.clone(),
        audit_log: args.audit_log.clone(),
        audit_key: args.audit_key.clone(),
        engagement: args.engagement.clone(),
        max_steps: args.max_steps,
        approval_timeout: args.approval_timeout,
        proxy_listen: "127.0.0.1:0".to_owned(),
        llm_extraction: args.llm_extraction,
        pubkey: args.pubkey.clone(),
        interactive: false,
    };
    let session = Session::start(&config, None)?;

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

    println!("aegis mission — engagement \"{}\"", session.engagement);
    println!("  target  : {}", session.target);
    println!("  scope   : {}", session.scope_summary);
    println!("  sandbox : {}", session.sandbox().describe());
    println!("  proxy   : {}", session.proxy_description());

    let mut mission = session.mission_with_approver(approver)?;
    let outcome = mission.run();
    let (markdown_path, json_path) = session.write_reports(&outcome, &args.out)?;

    println!("mission   : {}", outcome.engagement);
    println!("stopped   : {}", outcome.stop.reason());
    println!("actions   : {}", outcome.steps);
    println!("refusals  : {}", outcome.denials);
    println!("findings  : {}", outcome.findings.len());
    println!("hosts     : {}", outcome.graph.host_count());
    println!("report    : {}", markdown_path.display());
    println!("machine   : {}", json_path.display());

    Ok(ExitCode::SUCCESS)
}

/// `--lab` wins over the default, and `--mode` wins over both when explicit.
pub fn effective_mode(mode: crate::cli::ModeArg, lab: bool) -> aegis_core::EngagementMode {
    if lab {
        aegis_core::EngagementMode::Lab
    } else {
        mode.into()
    }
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
