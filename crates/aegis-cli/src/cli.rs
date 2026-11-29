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

    /// Configuration file. Defaults to `$XDG_CONFIG_HOME/aegis/config.toml`
    /// (or `~/.config/aegis/config.toml`); a `.env` in the working directory is
    /// read first. Variables already exported always win.
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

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

    /// Web console on a target you own, in lab mode: private ranges allowed,
    /// one command, no RoE file to write.
    Lab(UiArgs),

    /// Web console for a bug-bounty scope: `--scope "*.example.com"`, pentest
    /// tiers, no private ranges.
    Hunt(UiArgs),

    /// Worker side: the process that executes commands for the agent.
    #[command(subcommand)]
    Worker(WorkerCommand),

    /// Report on the local environment.
    Doctor,
}

/// How much freedom the engagement grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ModeArg {
    /// Read-only: tier 2 needs a human, tier 3 never runs.
    Strict,
    /// Ordinary pentest traffic: tier 2 unattended, tier 3 needs a human.
    Pentest,
    /// Pentest tiers plus private ranges, for a lab you own.
    Lab,
}

impl From<ModeArg> for aegis_core::EngagementMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Strict => Self::Strict,
            ModeArg::Pentest => Self::Pentest,
            ModeArg::Lab => Self::Lab,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum WorkerCommand {
    /// Run the sandbox worker: argv only, no shell, one workspace directory.
    Serve(WorkerServeArgs),
}

#[derive(Debug, Args)]
pub struct WorkerServeArgs {
    /// Address to listen on. Loopback only unless AEGIS_SANDBOX_ALLOW_REMOTE=1.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8789")]
    pub listen: String,

    /// Bearer token. Generated and printed when absent.
    #[arg(long, value_name = "HEX", env = "AEGIS_SANDBOX_TOKEN")]
    pub token: Option<String>,

    /// Directory commands run in and files are confined to.
    #[arg(long, value_name = "DIR", default_value = "workspace")]
    pub workspace: PathBuf,

    /// Proxy exported to every command, so curl goes through the guard.
    #[arg(long, value_name = "URL", env = "AEGIS_SANDBOX_PROXY")]
    pub proxy: Option<String>,

    /// Maximum bytes kept per output stream.
    #[arg(long, value_name = "N", default_value_t = 262_144)]
    pub max_output_bytes: usize,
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

    /// Rules of Engagement file that bounds the mission. Without one, the
    /// engagement is synthesised from --target or --scope and --mode.
    #[arg(long, value_name = "ROE")]
    pub roe: Option<PathBuf>,

    /// In-scope target: host, host:port or http(s) URL.
    #[arg(long, value_name = "TARGET")]
    pub target: Option<String>,

    /// In-scope pattern, e.g. `*.example.com`. Alternative to --target.
    #[arg(long, value_name = "PATTERN")]
    pub scope: Option<String>,

    /// Engagement mode used when no RoE file is given.
    #[arg(
        long = "mode",
        value_name = "MODE",
        value_enum,
        default_value_t = ModeArg::Pentest,
        env = "AEGIS_DEFAULT_MODE"
    )]
    pub engagement_mode: ModeArg,

    /// Shorthand for --mode lab.
    #[arg(long, conflicts_with = "engagement_mode")]
    pub lab: bool,

    /// Worker sandbox URL, e.g. `http://127.0.0.1:8789`. Without it,
    /// `worker_shell` is not offered to the model.
    #[arg(long, value_name = "URL", env = "AEGIS_SANDBOX_URL")]
    pub sandbox: Option<String>,

    /// Engagement identifier; defaults to the RoE engagement name.
    #[arg(long, value_name = "ID")]
    pub engagement: Option<String>,

    /// Maximum number of actions the agent may attempt.
    #[arg(long, value_name = "N", default_value_t = 12, env = "AEGIS_MAX_STEPS")]
    pub max_steps: usize,

    /// Directory for the Markdown and JSON reports.
    #[arg(long, value_name = "DIR", default_value = "reports")]
    pub out: PathBuf,

    /// Approve every human-gated action without asking. Dangerous: only for a
    /// rehearsal against a lab you own.
    #[arg(long)]
    pub yes: bool,

    /// Seconds an operator has to answer an approval prompt.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = 300,
        env = "AEGIS_APPROVAL_TIMEOUT"
    )]
    pub approval_timeout: u64,

    /// Public key that must verify `<ROE>.sig`, or the mission refuses to
    /// start. Without it the RoE is trusted as-is, with a warning.
    #[arg(long, value_name = "PUBKEY")]
    pub pubkey: Option<PathBuf>,

    /// Use the model for extraction instead of the deterministic parser.
    #[arg(long)]
    pub llm_extraction: bool,

    /// JSONL audit trail: a path, `stderr` or `none`.
    #[arg(
        long,
        value_name = "SPEC",
        default_value = "aegis-audit.jsonl",
        env = "AEGIS_AUDIT_LOG"
    )]
    pub audit_log: String,

    /// Sign every audit record with this Ed25519 key.
    #[arg(long, value_name = "PATH", env = "AEGIS_AUDIT_KEY")]
    pub audit_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct UiArgs {
    /// Rules of Engagement file that bounds the session. Without one, the
    /// engagement is synthesised from --target or --scope and --mode.
    #[arg(long, value_name = "ROE")]
    pub roe: Option<PathBuf>,

    /// Target to audit; defaults to the first in-scope domain.
    #[arg(long, value_name = "TARGET")]
    pub target: Option<String>,

    /// In-scope pattern, e.g. `*.example.com`. Alternative to --target.
    #[arg(long, value_name = "PATTERN")]
    pub scope: Option<String>,

    /// Engagement mode used when no RoE file is given.
    #[arg(long, value_name = "MODE", value_enum, default_value_t = ModeArg::Pentest)]
    pub mode: ModeArg,

    /// Shorthand for --mode lab.
    #[arg(long, conflicts_with = "mode")]
    pub lab: bool,

    /// Worker sandbox URL, e.g. `http://127.0.0.1:8789`. Without it,
    /// `worker_shell` is not offered to the model.
    #[arg(long, value_name = "URL", env = "AEGIS_SANDBOX_URL")]
    pub sandbox: Option<String>,

    /// Console address. Loopback only unless --allow-remote is given.
    #[arg(
        long,
        value_name = "ADDR",
        default_value = "127.0.0.1:8788",
        env = "AEGIS_UI_LISTEN"
    )]
    pub listen: String,

    /// Listen on a non-loopback address. The console is token-only: do not
    /// expose it without a tunnel or a reverse proxy in front of it.
    #[arg(long)]
    pub allow_remote: bool,

    /// Audit trail: a path, `stderr` or `none`.
    #[arg(
        long,
        value_name = "SPEC",
        default_value = "aegis-audit.jsonl",
        env = "AEGIS_AUDIT_LOG"
    )]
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
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = 300,
        env = "AEGIS_APPROVAL_TIMEOUT"
    )]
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
