//! `aegis mission chat` — the console without a browser.
//!
//! Same session, same guard, same event stream as `aegis ui`: the operator types
//! guidance and commands on stdin, and every decision is printed as it happens.
//! Nothing here can approve an action the guard refused.

use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aegis_agent::event::{MissionEvent, OperatorCommand, OperatorHandle};
use anyhow::Result;

use crate::cli::MissionArgs;
use crate::session::{Session, SessionConfig};

pub fn run(args: &MissionArgs) -> Result<ExitCode> {
    let config = SessionConfig {
        roe: args.roe.clone(),
        scope: args.scope.clone(),
        mode: crate::mission::effective_mode(args.engagement_mode, args.lab),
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
        interactive: true,
    };

    let session = Arc::new(Session::start(&config, None)?);
    println!("aegis mission chat — engagement \"{}\"", session.engagement);
    println!("  target  : {}", session.target);
    println!("  scope   : {}", session.scope_summary);
    println!("  proxy   : {}", session.proxy_description());
    println!("  sandbox : {}", session.sandbox().describe());
    println!("  audit   : {}", args.audit_log);
    println!();
    println!("Type to steer the planner. Commands: /summary /findings /scope /pause");
    println!("/resume /approve /deny /abort /help. Ctrl-D ends the session.");

    let events = session.operator.subscribe();
    let finished = Arc::new(AtomicBool::new(false));

    let printer = {
        let finished = Arc::clone(&finished);
        std::thread::spawn(move || {
            for event in events {
                print_event(&event);
                if matches!(event, MissionEvent::Stopped { .. }) {
                    finished.store(true, Ordering::SeqCst);
                }
            }
        })
    };

    let mission = {
        let session = Arc::clone(&session);
        std::thread::spawn(move || {
            let result = session.mission().and_then(|mut mission| {
                let outcome = mission.run();
                let reports = session.write_reports(&outcome, std::path::Path::new("reports"))?;
                Ok((outcome, reports))
            });
            match result {
                Ok((outcome, (markdown, json))) => {
                    println!();
                    println!("mission   : {}", outcome.engagement);
                    println!("stopped   : {}", outcome.stop.reason());
                    println!("actions   : {}", outcome.steps);
                    println!("refusals  : {}", outcome.denials);
                    println!("findings  : {}", outcome.findings.len());
                    println!("report    : {}", markdown.display());
                    println!("machine   : {}", json.display());
                }
                Err(error) => eprintln!("mission failed: {error:#}"),
            }
        })
    };

    read_loop(&session.operator);

    session.control.abort();
    let _ = mission.join();
    let _ = printer.join();
    Ok(ExitCode::SUCCESS)
}

/// Reads lines until Ctrl-D, the abort command, or the mission ending.
fn read_loop(operator: &OperatorHandle) {
    let stdin = std::io::stdin();
    let mut line = String::new();
    loop {
        print!("> ");
        let _ = std::io::stdout().flush();
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                eprintln!("stdin: {error}");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed.to_ascii_lowercase().as_str(), "/quit" | "/exit") {
            operator.send(OperatorCommand::Abort);
            break;
        }
        operator.say(trimmed);
    }
}

fn print_event(event: &MissionEvent) {
    match event {
        MissionEvent::Session {
            engagement, scope, ..
        } => {
            println!("\n[session] {engagement} — {scope}");
        }
        MissionEvent::Role { role, previous } => {
            println!("\n[handoff] {previous} → {role}");
        }
        MissionEvent::Proposal {
            role,
            action,
            target,
            rationale,
        } => {
            println!("\n[{role}] {rationale}");
            println!("  propose: {action} {target}");
        }
        MissionEvent::Guard {
            verdict,
            tier,
            code,
            reasons,
            ..
        } => {
            let reasons = if reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", reasons.join("; "))
            };
            println!("  guard  : {verdict} tier {tier} [{code}]{reasons}");
        }
        MissionEvent::Approval { request, .. } => {
            println!("\n  APPROVAL REQUIRED — tier {}", request.tier);
            println!("    {} {}", request.action, request.target);
            for reason in &request.reasons {
                println!("    reason: {reason}");
            }
            println!("  answer with /approve or /deny (silence refuses)");
        }
        MissionEvent::ApprovalResolved {
            decision, source, ..
        } => {
            println!("  approval: {decision} ({source})");
        }
        MissionEvent::Executed {
            status, bytes_down, ..
        } => {
            println!("  worker : {status} — {bytes_down} bytes");
        }
        MissionEvent::Sanitized {
            neutralised, note, ..
        } => {
            if *neutralised > 0 {
                println!("  sanitizer: {note} — {neutralised} injection marker(s) neutralised");
            } else {
                println!("  sanitizer: {note}");
            }
        }
        MissionEvent::Finding {
            severity,
            title,
            asset,
            ..
        } => {
            println!("\n  FINDING [{severity}] {title} ({asset})");
        }
        MissionEvent::Graph {
            hosts,
            services,
            endpoints,
            ..
        } => {
            println!("  graph  : {hosts} host(s), {services} service(s), {endpoints} endpoint(s)");
        }
        MissionEvent::Chat { from, text } => {
            println!("  {from}: {text}");
        }
        MissionEvent::Idle { message } => {
            println!("  idle   : {message}");
        }
        MissionEvent::Thinking { label } => {
            print!("  thinking ({label})...\r");
            let _ = std::io::stdout().flush();
        }
        MissionEvent::ToolCall {
            name,
            summary,
            rationale,
        } => {
            println!("  tool   : {name} {summary}");
            if !rationale.is_empty() {
                println!("           {rationale}");
            }
        }
        MissionEvent::ToolResult {
            name,
            ok,
            summary,
            exit_code,
            duration_ms,
        } => {
            let code = exit_code
                .map(|code| format!(" exit {code}"))
                .unwrap_or_default();
            println!(
                "  result : {name} {}{code} ({duration_ms} ms) {summary}",
                if *ok { "ok" } else { "failed" }
            );
        }
        MissionEvent::TargetError { target, error, .. } => {
            println!("  target : {target} — {error} (observation, not a stop)");
        }
        MissionEvent::Stopped {
            reason,
            steps,
            denials,
            findings,
        } => {
            println!(
                "\n[stopped] {reason} — {steps} action(s), {denials} refusal(s), {findings} finding(s)"
            );
        }
        MissionEvent::Error { message } => {
            eprintln!("  error: {message}");
        }
    }
}
