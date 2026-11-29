use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// AEGIS — autonomous security auditing, bounded by a signed scope.
#[derive(Debug, Parser)]
#[command(
    name = "aegis",
    version,
    about = "Autonomous security auditing, bounded by a signed scope",
    long_about = "AEGIS orchestrates audit agents behind deterministic guardrails.\n\
                  No action runs unless the Rules of Engagement authorise it.",
    propagate_version = true,
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Increase verbosity (repeatable: -v, -vv, -vvv).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inspect and validate a Rules of Engagement file.
    #[command(subcommand)]
    Roe(RoeCommand),

    /// Evaluate an action against the scope and the tier policy.
    #[command(subcommand)]
    Policy(PolicyCommand),

    /// Expose the guardrails as a network service.
    #[command(subcommand)]
    Guard(GuardCommand),

    /// Create or verify the signed audit trail.
    #[command(subcommand)]
    Audit(AuditCommand),

    /// Interactive terminal dashboard.
    Tui {
        /// Rules of Engagement file to watch.
        #[arg(long, value_name = "ROE")]
        roe: PathBuf,
    },

    /// Run an autonomous mission against one in-scope target.
    ///
    /// `aegis mission --roe … --target …` runs it to completion;
    /// `aegis mission chat --roe … --target …` opens a live chat instead.
    Mission(MissionArgs),

    /// Local web console: chat, approvals, target graph and the guard stream.
    Ui(UiArgs),

    /// Report on the local environment.
    Doctor,
}

/// How `aegis mission` drives the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MissionMode {
    /// Run to completion, approvals on the terminal.
    Run,
    /// Chat with the planner while it works.
    Chat,
}

#[derive(Debug, Args)]
pub struct MissionArgs {
    /// `run` (default) or `chat`.
    #[arg(value_name = "MODE", value_enum, default_value_t = MissionMode::Run)]
    pub mode: MissionMode,

    /// Rules of Engagement file that bounds the mission.
    #[arg(long, value_name = "ROE")]
    pub roe: PathBuf,

    /// In-scope target: host, host:port or http(s) URL.
    #[arg(long, value_name = "TARGET")]
    pub target: String,

    /// Engagement identifier; defaults to the RoE engagement name.
    #[arg(long, value_name = "ID")]
    pub engagement: Option<String>,

    /// Maximum number of actions the agent may attempt.
    #[arg(long, value_name = "N", default_value_t = 12)]
    pub max_steps: usize,

    /// Directory for the Markdown and JSON reports.
    #[arg(long, value_name = "DIR", default_value = "reports")]
    pub out: PathBuf,

    /// Approve every human-gated action without asking. Dangerous: only for a
    /// rehearsal against a lab you own.
    #[arg(long)]
    pub yes: bool,

    /// Seconds an operator has to answer an approval prompt.
    #[arg(long, value_name = "SECS", default_value_t = 300)]
    pub approval_timeout: u64,

    /// Public key that must verify `<ROE>.sig`, or the mission refuses to
    /// start. Without it the RoE is trusted as-is, with a warning.
    #[arg(long, value_name = "PUBKEY")]
    pub pubkey: Option<PathBuf>,

    /// Use the model for extraction instead of the deterministic parser.
    #[arg(long)]
    pub llm_extraction: bool,
}

#[derive(Debug, Args)]
pub struct UiArgs {
    /// Rules of Engagement file that bounds the session.
    #[arg(long, value_name = "ROE")]
    pub roe: PathBuf,

    /// Target to audit; defaults to the first in-scope domain.
    #[arg(long, value_name = "TARGET")]
    pub target: Option<String>,

    /// Console address. Loopback only unless --allow-remote is given.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8788")]
    pub listen: String,

    /// Listen on a non-loopback address. The console is token-only: do not
    /// expose it without a tunnel or a reverse proxy in front of it.
    #[arg(long)]
    pub allow_remote: bool,

    /// Audit trail: a path, `stderr` or `none`.
    #[arg(long, value_name = "SPEC", default_value = "aegis-audit.jsonl")]
    pub audit_log: String,

    /// Sign every audit record with this Ed25519 key.
    #[arg(long, value_name = "PATH")]
    pub audit_key: Option<PathBuf>,

    /// Address the in-process egress proxy listens on.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:0")]
    pub proxy_listen: String,

    /// Engagement identifier; defaults to the RoE engagement name.
    #[arg(long, value_name = "ID")]
    pub engagement: Option<String>,

    /// Maximum number of actions the agent may attempt.
    #[arg(long, value_name = "N", default_value_t = 12)]
    pub max_steps: usize,

    /// Seconds an operator has to answer an approval before it is refused.
    #[arg(long, value_name = "SECS", default_value_t = 300)]
    pub approval_timeout: u64,

    /// Public key that must verify `<ROE>.sig`, or the console refuses to
    /// start. Without it the RoE is trusted as-is, with a warning.
    #[arg(long, value_name = "PUBKEY")]
    pub pubkey: Option<PathBuf>,

    /// Use the model for extraction instead of the deterministic parser.
    #[arg(long)]
    pub llm_extraction: bool,

    /// Fixed session token. Only useful for tests: by default one is generated
    /// and printed at start-up.
    #[arg(long, value_name = "HEX")]
    pub token: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum RoeCommand {
    /// Validate a RoE and print the compiled scope.
    Validate {
        #[arg(value_name = "ROE")]
        path: PathBuf,
        /// Machine-readable output for CI.
        #[arg(long)]
        json: bool,
    },

    /// Print a normalised RoE (YAML by default).
    Show {
        #[arg(value_name = "ROE")]
        path: PathBuf,
        /// Emit JSON instead of YAML.
        #[arg(long)]
        json: bool,
    },

    /// Generate an Ed25519 keypair: `<OUT>.key` (secret) and `<OUT>.pub`.
    Keygen {
        /// Prefix of the two files; refuses to overwrite an existing key.
        #[arg(long, value_name = "OUT")]
        out: PathBuf,
    },

    /// Sign a RoE: writes the detached signature to `<ROE>.sig`.
    Sign {
        #[arg(value_name = "ROE")]
        path: PathBuf,
        /// Secret key produced by `roe keygen`.
        #[arg(long, value_name = "KEY")]
        key: PathBuf,
    },

    /// Verify a RoE against `<ROE>.sig`; exit code 0 only if it matches.
    Verify {
        #[arg(value_name = "ROE")]
        path: PathBuf,
        /// Public key produced by `roe keygen`.
        #[arg(long, value_name = "PUBKEY")]
        pubkey: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Evaluate one action; the exit code is CI-friendly.
    Check(PolicyCheckArgs),
}

#[derive(Debug, Args)]
pub struct PolicyCheckArgs {
    /// Rules of Engagement file to enforce.
    #[arg(long, value_name = "ROE")]
    pub roe: PathBuf,

    /// Action kind: passive-analysis, dns-lookup, tls-handshake, http-request,
    /// port-scan, service-probe, content-discovery, vulnerability-scan,
    /// exploit-attempt, credential-attack, data-exfiltration, file-write.
    #[arg(long, value_name = "KIND")]
    pub kind: String,

    /// Target: hostname, IP or URL.
    #[arg(long, value_name = "TARGET")]
    pub target: String,

    /// HTTP verb for an http-request action (GET, HEAD, POST, ...).
    #[arg(long, value_name = "METHOD")]
    pub method: Option<String>,

    /// Intensity: light, normal, aggressive.
    #[arg(long, value_name = "LEVEL", default_value = "normal")]
    pub intensity: String,

    /// Flag the action as destructive (forces tier 3).
    #[arg(long)]
    pub destructive: bool,

    /// Machine-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum GuardCommand {
    /// Serve the evaluation API and the egress proxy.
    Serve {
        #[arg(long, value_name = "ROE")]
        roe: PathBuf,

        /// Listen address of the evaluation API. Loopback by default.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8787")]
        listen: String,

        /// Listen address of the HTTP/CONNECT egress proxy, or `none`.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8888")]
        proxy_listen: String,

        /// Listen address of the SOCKS5 egress proxy, or `none`.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:1080")]
        socks5_listen: String,

        /// JSONL audit trail: a path, `stderr` or `none`.
        #[arg(long, value_name = "PATH", default_value = "stderr")]
        audit_log: String,

        /// Ed25519 secret key (64 hex characters) that signs every record.
        #[arg(long, value_name = "PATH", env = "AEGIS_AUDIT_KEY")]
        audit_key: Option<PathBuf>,

        /// Public key: refuse to start unless `<ROE>.sig` verifies against it.
        /// Without it the RoE is trusted as-is and a warning is printed.
        #[arg(long, value_name = "PUBKEY", env = "AEGIS_ROE_PUBKEY")]
        pubkey: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Generate an Ed25519 key pair for signing the audit trail.
    Keygen {
        /// Where to write the secret key. Created with mode 0600.
        #[arg(long, value_name = "PATH", default_value = "audit.key")]
        out: PathBuf,

        /// Overwrite an existing key file.
        #[arg(long)]
        force: bool,
    },

    /// Walk a JSONL audit trail and check every link, hash and signature.
    Verify {
        /// The trail written by `aegis guard serve --audit-log`.
        #[arg(long, value_name = "PATH")]
        log: PathBuf,

        /// Expected signer, as hex. Records signed by another key are refused.
        #[arg(long, value_name = "HEX", env = "AEGIS_AUDIT_PUBKEY")]
        pubkey: Option<String>,

        /// Fail when a record carries no signature.
        #[arg(long)]
        require_signature: bool,

        /// Expected number of records: catches a truncated tail.
        #[arg(long, value_name = "N")]
        expect_count: Option<usize>,

        /// Expected head hash: catches a truncated or extended tail.
        #[arg(long, value_name = "HEX")]
        expect_head: Option<String>,

        /// Machine-readable report.
        #[arg(long)]
        json: bool,
    },
}
