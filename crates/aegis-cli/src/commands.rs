use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use aegis_core::{Action, ActionKind, HttpMethod, Intensity, RoE, Target, Tier};
use aegis_guard::audit::key;
use aegis_guard::{AuditLog, CompiledScope, Options, PolicyEngine, Proxy, Signer, VerifyError};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;

use crate::cli::{AuditCommand, GuardCommand, PolicyCheckArgs, PolicyCommand, RoeCommand};

/// Exit code of a trail that fails verification, distinct from a usage error.
pub const TAMPERED: u8 = 5;

pub fn roe(command: &RoeCommand) -> Result<ExitCode> {
    match command {
        RoeCommand::Validate { path, json } => validate(path, *json),
        RoeCommand::Show { path, json } => show(path, *json),
        RoeCommand::Keygen { out } => roe_keygen(out),
        RoeCommand::Sign { path, key } => roe_sign(path, key),
        RoeCommand::Verify { path, pubkey } => roe_verify(path, pubkey),
    }
}

/// Writes `<out>.key` (mode 0600, refuses to overwrite) and `<out>.pub`.
fn roe_keygen(out: &Path) -> Result<ExitCode> {
    let (secret, public) = aegis_core::sign::generate_keypair()?;
    let secret_path = out.with_extension("key");
    let public_path = out.with_extension("pub");
    if secret_path.exists() {
        bail!(
            "{} already exists: refusing to overwrite a key",
            secret_path.display()
        );
    }
    let mut file = create_private(&secret_path).with_context(|| {
        format!(
            "writing {} (refuses to overwrite an existing key)",
            secret_path.display()
        )
    })?;
    file.write_all(format!("{secret}\n").as_bytes())
        .with_context(|| format!("writing {}", secret_path.display()))?;
    std::fs::write(&public_path, format!("{public}\n"))
        .with_context(|| format!("writing {}", public_path.display()))?;
    println!("secret key : {}  (keep it offline)", secret_path.display());
    println!(
        "public key : {}  (give it to the guard)",
        public_path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn roe_sign(path: &Path, key: &Path) -> Result<ExitCode> {
    let roe = RoE::load(path)
        .with_context(|| format!("refusing to sign invalid RoE {}", path.display()))?;
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let secret =
        std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
    let signature = aegis_core::sign::sign_roe(&bytes, &secret)?;
    let out = crate::session::roe_signature_path(path);
    std::fs::write(&out, format!("{signature}\n"))
        .with_context(|| format!("writing {}", out.display()))?;
    println!(
        "signed \"{}\" -> {}",
        roe.metadata.engagement,
        out.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn roe_verify(path: &Path, pubkey: &Path) -> Result<ExitCode> {
    crate::session::verify_roe_signature(path, Some(pubkey))?;
    println!("OK   signature valid for {}", path.display());
    Ok(ExitCode::SUCCESS)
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
            audit_key,
            pubkey,
        } => serve(
            roe,
            listen,
            proxy_listen,
            socks5_listen,
            audit_log,
            audit_key.as_deref(),
            pubkey.as_deref(),
        ),
    }
}

pub fn audit(command: &AuditCommand) -> Result<ExitCode> {
    match command {
        AuditCommand::Keygen { out, force } => keygen(out, *force),
        AuditCommand::Verify {
            log,
            pubkey,
            require_signature,
            expect_count,
            expect_head,
            json,
        } => verify_trail(
            log,
            pubkey.as_deref(),
            *require_signature,
            *expect_count,
            expect_head.as_deref(),
            *json,
        ),
    }
}

fn keygen(out: &Path, force: bool) -> Result<ExitCode> {
    if out.exists() && !force {
        bail!(
            "{} already exists: pass --force to replace it",
            out.display()
        );
    }

    let seed = key::random_seed().context("asking the operating system for randomness")?;
    let signer = Signer::from_seed(&seed);

    let mut file =
        create_private(out).with_context(|| format!("creating the key file {}", out.display()))?;
    writeln!(file, "{}", key::to_hex(&seed))
        .with_context(|| format!("writing {}", out.display()))?;
    file.sync_all().ok();
    restrict_to_owner(out)?;

    println!("secret key : {} (mode 0600)", out.display());
    println!("public key : {}", signer.public_hex());
    println!();
    println!(
        "sign       : aegis guard serve --roe <roe> --audit-log audit.jsonl --audit-key {}",
        out.display()
    );
    println!(
        "verify     : aegis audit verify --log audit.jsonl --pubkey {}",
        signer.public_hex()
    );
    Ok(ExitCode::SUCCESS)
}

fn verify_trail(
    log: &Path,
    pubkey: Option<&str>,
    require_signature: bool,
    expect_count: Option<usize>,
    expect_head: Option<&str>,
    json_output: bool,
) -> Result<ExitCode> {
    let file = File::open(log).with_context(|| format!("opening {}", log.display()))?;
    let options = Options {
        key: pubkey,
        require_signature,
        expect_count,
        expect_head,
    };

    let outcome = aegis_guard::audit::verify(BufReader::new(file), options);

    match outcome {
        Ok(report) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "log": log.display().to_string(),
                        "status": "verified",
                        "records": report.records,
                        "signed": report.signed,
                        "signer": report.key,
                        "head": report.head,
                    }))?
                );
            } else {
                println!("log       : {}", log.display());
                println!("records   : {}", report.records);
                println!("signed    : {}/{}", report.signed, report.records);
                println!(
                    "signer    : {}",
                    report.key.as_deref().unwrap_or("unsigned trail")
                );
                println!("head      : {}", report.head);
                println!("status    : verified");
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(VerifyError::Io(source)) => {
            Err(anyhow!(source)).with_context(|| format!("reading {}", log.display()))
        }
        Err(error) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "log": log.display().to_string(),
                        "status": "tampered",
                        "detail": error.to_string(),
                    }))?
                );
            }
            eprintln!("tampered  : {error}");
            Ok(ExitCode::from(TAMPERED))
        }
    }
}

/// Creates a file only its owner can read.
#[cfg(unix)]
fn create_private(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

/// Tightens the mode even when the file already existed.
#[cfg(unix)]
fn restrict_to_owner(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, mode)
        .with_context(|| format!("setting mode 0600 on {}", path.display()))
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &Path) -> Result<()> {
    Ok(())
}

fn serve(
    roe_path: &Path,
    listen: &str,
    proxy_listen: &str,
    socks5_listen: &str,
    audit_log: &str,
    audit_key: Option<&Path>,
    pubkey: Option<&Path>,
) -> Result<ExitCode> {
    crate::session::verify_roe_signature(roe_path, pubkey)?;
    let roe = RoE::load(roe_path).with_context(|| format!("loading RoE {}", roe_path.display()))?;

    if !roe.is_active_now() {
        bail!(
            "the RoE is not active right now (window {} -> {})",
            roe.metadata.valid_from.date(),
            roe.metadata.valid_until.date()
        );
    }

    let engine = Arc::new(PolicyEngine::from_roe(&roe).context("compiling the scope")?);
    let audit = open_audit(audit_log, audit_key)?;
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

fn open_audit(spec: &str, audit_key: Option<&Path>) -> Result<AuditLog> {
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

pub fn doctor(loaded: &crate::config::Loaded) -> Result<ExitCode> {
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

    println!("  config    : {}", loaded.describe());
    let missing = crate::config::missing_llm_variables();
    if missing.is_empty() {
        let provider = std::env::var("AEGIS_LLM_PROVIDER").unwrap_or_default();
        let model = std::env::var("AEGIS_LLM_MODEL").unwrap_or_default();
        let source = if loaded
            .applied
            .iter()
            .any(|name| name == "AEGIS_LLM_PROVIDER")
        {
            "from the config file"
        } else {
            "from the environment"
        };
        println!("  model     : {provider} / {model} ({source})");
    } else {
        println!(
            "  model     : missing {} (see docs/quickstart.md)",
            missing.join(", ")
        );
    }
    match std::env::var("AEGIS_SANDBOX_URL") {
        Ok(url) => println!("  sandbox   : {url}"),
        Err(_) => println!(
            "  sandbox   : not configured (worker_shell disabled; run `aegis worker serve`)"
        ),
    }

    let example = Path::new("examples/roe.example.yaml");
    if example.exists() {
        println!("  example   : {} present", example.display());
    } else {
        println!("  example   : missing - run from the repository root");
    }

    Ok(ExitCode::SUCCESS)
}
