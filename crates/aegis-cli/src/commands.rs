use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use aegis_core::{Action, ActionKind, HttpMethod, Intensity, RoE, Target, Tier};
use aegis_guard::{AuditLog, CompiledScope, PolicyEngine, Proxy};
use anyhow::{anyhow, bail, Context, Result};

use crate::cli::{GuardCommand, PolicyCheckArgs, PolicyCommand, RoeCommand};

pub fn roe(command: &RoeCommand) -> Result<ExitCode> {
    match command {
        RoeCommand::Validate { path, json } => validate(path, *json),
        RoeCommand::Show { path, json } => show(path, *json),
    }
}

fn validate(path: &Path, json: bool) -> Result<ExitCode> {
    let roe = match RoE::load(path) {
        Ok(roe) => roe,
        Err(error) => {
            report_invalid(json, &error.to_string());
            return Ok(ExitCode::FAILURE);
        }
    };

    let scope = match CompiledScope::from_roe(&roe) {
        Ok(scope) => scope,
        Err(error) => {
            report_invalid(json, &format!("scope cannot be compiled: {error}"));
            return Ok(ExitCode::FAILURE);
        }
    };

    let summary = scope.summary();

    if json {
        println!(
            "{}",
            serde_json::json!({
                "valid": true,
                "engagement": roe.metadata.engagement,
                "client": roe.metadata.client,
                "operator": roe.metadata.operator,
                "authorized_by": roe.metadata.authorized_by,
                "authorization_ref": roe.metadata.authorization_ref,
                "valid_from": roe.metadata.valid_from.to_string(),
                "valid_until": roe.metadata.valid_until.to_string(),
                "active": roe.is_active_now(),
                "domains": summary.domains,
                "cidrs": summary.cidrs,
                "ports": summary.ports,
                "port_count": summary.port_count,
                "methods": summary.methods,
                "excluded_domains": summary.excluded_domains,
                "excluded_cidrs": summary.excluded_cidrs,
                "allow_private_ranges": summary.allow_private_ranges,
            })
        );
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "OK   RoE valid - engagement \"{}\" (client {})",
        roe.metadata.engagement, roe.metadata.client
    );
    println!(
        "     validity   : {} -> {} ({})",
        roe.metadata.valid_from.date(),
        roe.metadata.valid_until.date(),
        if roe.is_active_now() {
            "active"
        } else {
            "outside the window"
        }
    );
    println!(
        "     domains    : {} - {}",
        summary.domains.len(),
        join(&summary.domains)
    );
    println!(
        "     networks   : {} - {}",
        summary.cidrs.len(),
        join(&summary.cidrs)
    );
    println!(
        "     ports      : {} port(s) - {}",
        summary.port_count,
        join(&summary.ports)
    );
    println!("     methods    : {}", join(&summary.methods));

    let mut exclusions = summary.excluded_domains.clone();
    exclusions.extend(summary.excluded_cidrs.iter().cloned());
    println!("     exclusions : {}", join(&exclusions));

    println!(
        "     private    : {}",
        if summary.allow_private_ranges {
            "allowed (lab mode)"
        } else {
            "denied (RFC 1918 / loopback / link-local)"
        }
    );
    println!(
        "     tiers      : 0={} 1={} 2={} 3={}",
        roe.approval_for(Tier::T0),
        roe.approval_for(Tier::T1),
        roe.approval_for(Tier::T2),
        roe.approval_for(Tier::T3),
    );

    Ok(ExitCode::SUCCESS)
}

fn report_invalid(json: bool, message: &str) {
    if json {
        println!(
            "{}",
            serde_json::json!({ "valid": false, "error": message })
        );
    } else {
        eprintln!("{message}");
    }
}

fn join(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_owned()
    } else {
        items.join(", ")
    }
}

fn show(path: &Path, json: bool) -> Result<ExitCode> {
    let roe = RoE::load(path).with_context(|| format!("loading RoE {}", path.display()))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&roe)?);
    } else {
        print!("{}", roe.to_yaml_string()?);
    }
    Ok(ExitCode::SUCCESS)
}

pub fn policy(command: &PolicyCommand) -> Result<ExitCode> {
    match command {
        PolicyCommand::Check(args) => check(args),
    }
}

fn check(args: &PolicyCheckArgs) -> Result<ExitCode> {
    let roe =
        RoE::load(&args.roe).with_context(|| format!("loading RoE {}", args.roe.display()))?;
    let engine = PolicyEngine::from_roe(&roe).context("compiling the scope")?;

    let kind: ActionKind = args
        .kind
        .parse()
        .map_err(|message: String| anyhow!(message))?;
    let target = Target::parse(&args.target).map_err(|error| anyhow!(error))?;
    let intensity: Intensity = args
        .intensity
        .parse()
        .map_err(|message: String| anyhow!(message))?;

    let mut action = Action::new(kind, target).with_intensity(intensity);
    if let Some(method) = &args.method {
        let method: HttpMethod = method.parse().map_err(|message: String| anyhow!(message))?;
        action = action.with_method(method);
    }
    if args.destructive {
        action = action.destructive();
    }

    let assessment = engine.assess(&action);

    if args.json {
        println!(
            "{}",
            serde_json::json!({
                "verdict": assessment.decision.as_str(),
                "tier": assessment.tier.as_u8(),
                "scope": assessment.scope.reason_code(),
                "approval": assessment.approval.as_str(),
                "reasons": assessment.reasons,
            })
        );
    } else {
        println!("action    : {} {}", action.kind, action.target);
        println!(
            "tier      : {} - {}",
            assessment.tier.as_u8(),
            assessment.tier.description()
        );
        println!("scope     : {}", assessment.scope.reason_code());
        println!("decision  : {}", assessment.decision.as_str());
        for reason in &assessment.reasons {
            println!("  - {reason}");
        }
    }

    Ok(ExitCode::from(assessment.decision.exit_code()))
}

pub fn guard(command: &GuardCommand) -> Result<ExitCode> {
    match command {
        GuardCommand::Serve {
            roe,
            listen,
            proxy_listen,
            socks5_listen,
            audit_log,
        } => serve(roe, listen, proxy_listen, socks5_listen, audit_log),
    }
}

fn serve(
    roe_path: &Path,
    listen: &str,
    proxy_listen: &str,
    socks5_listen: &str,
    audit_log: &str,
) -> Result<ExitCode> {
    let roe = RoE::load(roe_path).with_context(|| format!("loading RoE {}", roe_path.display()))?;

    if !roe.is_active_now() {
        bail!(
            "the RoE is not active right now (window {} -> {})",
            roe.metadata.valid_from.date(),
            roe.metadata.valid_until.date()
        );
    }

    let engine = Arc::new(PolicyEngine::from_roe(&roe).context("compiling the scope")?);
    let audit = open_audit(audit_log)?;
    let proxy = Arc::new(Proxy::new(Arc::clone(&engine), Arc::new(audit)));
    spawn_proxy(&proxy, proxy_listen, false)?;
    spawn_proxy(&proxy, socks5_listen, true)?;

    let listener = TcpListener::bind(listen).with_context(|| format!("cannot bind {listen}"))?;

    eprintln!(
        "aegis-guard listening on http://{listen} (engagement \"{}\")",
        roe.metadata.engagement
    );
    eprintln!("  POST /v1/evaluate   GET /v1/scope   GET /healthz");

    aegis_guard::serve(listener, engine)?;
    Ok(ExitCode::SUCCESS)
}

fn open_audit(spec: &str) -> Result<AuditLog> {
    match spec {
        "none" | "off" => Ok(AuditLog::discard()),
        "stderr" => Ok(AuditLog::stderr()),
        path => {
            AuditLog::file(Path::new(path)).with_context(|| format!("opening the audit log {path}"))
        }
    }
}

fn spawn_proxy(proxy: &Arc<Proxy>, address: &str, socks5: bool) -> Result<()> {
    if address.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    let listener = TcpListener::bind(address).with_context(|| format!("cannot bind {address}"))?;
    let bound = listener
        .local_addr()
        .map_or_else(|_| address.to_owned(), |addr| addr.to_string());
    let proxy = Arc::clone(proxy);
    if socks5 {
        eprintln!("  SOCKS5 egress proxy on socks5://{bound}");
        thread::spawn(move || {
            if let Err(error) = proxy.serve_socks5(listener) {
                eprintln!("aegis-guard: SOCKS5 proxy stopped: {error}");
            }
        });
    } else {
        eprintln!("  HTTP/CONNECT egress proxy on http://{bound}");
        thread::spawn(move || {
            if let Err(error) = proxy.serve_http(listener) {
                eprintln!("aegis-guard: HTTP proxy stopped: {error}");
            }
        });
    }
    Ok(())
}

pub fn doctor() -> Result<ExitCode> {
    println!(
        "aegis {} - diagnostics",
        option_env!("CARGO_PKG_VERSION").unwrap_or("0.1.0")
    );
    println!("  os        : {}", std::env::consts::OS);
    println!("  arch      : {}", std::env::consts::ARCH);

    let docker = std::process::Command::new("docker")
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());

    match docker {
        Some(version) => println!("  docker    : {version}"),
        None => println!("  docker    : not found (CLI mode only)"),
    }

    let example = Path::new("examples/roe.example.yaml");
    if example.exists() {
        println!("  example   : {} present", example.display());
    } else {
        println!("  example   : missing - run from the repository root");
    }

    Ok(ExitCode::SUCCESS)
}
