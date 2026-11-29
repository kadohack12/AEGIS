//! Deterministic analysis of a shell command, before it reaches a worker.
//!
//! This is vocabulary, not enforcement: it turns an argv vector into typed
//! [`Action`]s. `aegis-guard` judges those actions against the scope.
//!
//! The agent wants to run `curl`, `ffuf`, `nuclei` or a Python PoC. Handing a
//! model a shell would hand it the whole host, so instead every command is
//! parsed here first: a small allow-list of programs, no shell launcher, every
//! URL and `host:port` argument extracted and turned into an [`Action`] that the
//! scope compiler can judge, and a tier derived from what the command can do.
//!
//! Two properties matter and are tested:
//!
//! 1. **Nothing executes unanalysed.** A command with no recognised target is
//!    only allowed when its program is a purely local text tool.
//! 2. **The worker never needs a shell.** Commands are executed as an argv
//!    vector, so `;`, `|`, `$()` and friends are inert data, and a redirection
//!    can only be a path we checked.

use std::fmt;

use crate::action::{Action, ActionKind, Host, HttpMethod, Target};

/// Why a command was refused before execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShellError {
    #[error("empty command")]
    Empty,
    #[error("program `{0}` is not on the worker allow-list")]
    ProgramNotAllowed(String),
    #[error(
        "`{0}` is a shell or launcher: AEGIS runs commands as an argv vector, not through a shell"
    )]
    ShellLauncher(String),
    #[error("argument {index} contains a control character")]
    ControlCharacter { index: usize },
    #[error("`{program}` needs at least one target argument")]
    MissingTarget { program: String },
    #[error("`{program}` can only run a script under /workspace (got `{argument}`)")]
    ScriptOutsideWorkspace { program: String, argument: String },
    #[error("inline code is refused: write a script with worker_write_file first")]
    InlineCode,
    #[error("cannot parse `{argument}` as a target: {reason}")]
    BadTarget { argument: String, reason: String },
    #[error("output path `{path}` must stay under /workspace or /tmp")]
    WriteOutsideWorkspace { path: String },
    #[error("`{argument}`: AEGIS checks one address at a time, expand the CIDR")]
    CidrNotSupported { argument: String },
    #[error("`{program}` needs explicit ports with -p (AEGIS checks each port against the scope)")]
    MissingPorts { program: String },
}

/// What a command is for. Drives the minimum tier, so a fuzzer can never be
/// classified as passive recon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CommandClass {
    /// Local text processing, no network.
    Local,
    /// DNS or certificate inspection.
    Passive,
    /// A single HTTP fetch.
    Fetch,
    /// Scripted interaction, or a template/content scanner.
    Active,
}

impl CommandClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Passive => "passive",
            Self::Fetch => "fetch",
            Self::Active => "active",
        }
    }
}

/// One network target found in the arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellTarget {
    pub host: Host,
    pub port: u16,
    pub https: bool,
    /// The argument it came from, for the audit trail.
    pub origin: String,
}

/// A parsed, analysed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellCommand {
    pub argv: Vec<String>,
    pub program: String,
    pub class: CommandClass,
    pub targets: Vec<ShellTarget>,
    /// HTTP verbs the command will use.
    pub methods: Vec<HttpMethod>,
    /// Paths the command writes to.
    pub writes: Vec<String>,
}

impl ShellCommand {
    /// The single action that represents this command for the scope compiler.
    ///
    /// Returns one action per distinct target; the caller checks all of them.
    #[must_use]
    pub fn actions(&self) -> Vec<Action> {
        let methods = if self.methods.is_empty() {
            vec![HttpMethod::Get]
        } else {
            self.methods.clone()
        };
        let mut actions = Vec::new();
        for target in &self.targets {
            for method in &methods {
                let kind = if is_dns_program(&self.program) {
                    ActionKind::DnsLookup
                } else {
                    match self.class {
                        CommandClass::Passive => ActionKind::TlsHandshake,
                        CommandClass::Local => ActionKind::PassiveAnalysis,
                        CommandClass::Fetch | CommandClass::Active => ActionKind::HttpRequest,
                    }
                };
                let parsed = Target {
                    host: target.host.clone(),
                    port: Some(target.port),
                    path: None,
                    scheme: Some(if target.https {
                        crate::Scheme::Https
                    } else {
                        crate::Scheme::Http
                    }),
                };
                let mut action = Action::new(kind, parsed);
                if matches!(kind, ActionKind::HttpRequest) {
                    action = action.with_method(*method);
                }
                actions.push(action);
            }
        }
        actions
    }

    /// Minimum tier implied by the command class.
    #[must_use]
    pub const fn tier_floor(&self) -> crate::tier::Tier {
        use crate::tier::Tier;
        match self.class {
            CommandClass::Local => Tier::T1,
            CommandClass::Passive => Tier::T1,
            CommandClass::Fetch => Tier::T1,
            CommandClass::Active => Tier::T2,
        }
    }

    /// One line for the audit trail and the operator console.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} [{}]", self.program, self.class.as_str())];
        if !self.targets.is_empty() {
            let targets: Vec<String> = self
                .targets
                .iter()
                .map(|target| {
                    format!(
                        "{}://{}:{}",
                        if target.https { "https" } else { "http" },
                        target.host,
                        target.port
                    )
                })
                .collect();
            parts.push(targets.join(", "));
        }
        if !self.methods.is_empty() {
            parts.push(format!(
                "methods {}",
                self.methods
                    .iter()
                    .map(|method| method.as_str().to_owned())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        parts.join(" · ")
    }
}

/// Programs that may run in the worker, and what they are.
fn classify_program(program: &str) -> Option<CommandClass> {
    let class = match program {
        "cat" | "ls" | "head" | "tail" | "grep" | "jq" | "wc" | "sort" | "uniq" | "cut" | "tr"
        | "file" | "xxd" | "base64" => CommandClass::Local,
        "dig" | "host" | "nslookup" | "whois" => CommandClass::Passive,
        "openssl" => CommandClass::Passive,
        "curl" | "wget" => CommandClass::Fetch,
        "nmap" | "ffuf" | "nuclei" | "whatweb" | "httpx" | "gobuster" | "nikto" | "python3"
        | "python" => CommandClass::Active,
        _ => return None,
    };
    Some(class)
}

/// DNS-only tools: their bare hostname arguments are targets, and a name lookup
/// never needs a port.
fn is_dns_program(program: &str) -> bool {
    matches!(program, "dig" | "host" | "nslookup" | "whois")
}

/// Programs that would turn an argv vector back into a shell or a privilege
/// escalation. Refused by name even if they somehow reach the allow-list.
const LAUNCHERS: [&str; 16] = [
    "sh", "bash", "dash", "zsh", "ksh", "csh", "env", "xargs", "sudo", "su", "doas", "docker",
    "podman", "nsenter", "chroot", "busybox",
];

/// Parses and analyses one command.
pub fn analyse_command(argv: &[String]) -> Result<ShellCommand, ShellError> {
    let argv: Vec<String> = argv
        .iter()
        .map(|argument| argument.trim().to_owned())
        .filter(|argument| !argument.is_empty())
        .collect();
    if argv.is_empty() {
        return Err(ShellError::Empty);
    }
    for (index, argument) in argv.iter().enumerate() {
        if argument.chars().any(|character| character.is_control()) {
            return Err(ShellError::ControlCharacter { index });
        }
    }

    let program = argv[0]
        .rsplit('/')
        .next()
        .unwrap_or(argv[0].as_str())
        .to_owned();
    if LAUNCHERS.contains(&program.as_str()) {
        return Err(ShellError::ShellLauncher(program));
    }
    let class =
        classify_program(&program).ok_or_else(|| ShellError::ProgramNotAllowed(program.clone()))?;

    let mut command = ShellCommand {
        argv: argv.clone(),
        program: program.clone(),
        class,
        targets: Vec::new(),
        methods: Vec::new(),
        writes: Vec::new(),
    };

    if matches!(program.as_str(), "python3" | "python") {
        check_python(&argv)?;
    }

    let mut declared_ports: Vec<u16> = Vec::new();
    let mut bare_hosts: Vec<Host> = Vec::new();
    let mut index = 1;
    while index < argv.len() {
        let argument = &argv[index];
        match argument.as_str() {
            "-p" | "--ports" => {
                if let Some(spec) = argv.get(index + 1) {
                    declared_ports = parse_port_spec(spec)?;
                    index += 1;
                }
            }
            "-X" | "--request" => {
                if let Some(method) = argv.get(index + 1) {
                    command.methods.push(parse_method(method)?);
                    index += 1;
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "-F" | "--form" => {
                command.methods.push(HttpMethod::Post);
                index += 1;
            }
            "-T" | "--upload-file" => {
                command.methods.push(HttpMethod::Put);
                index += 1;
            }
            "-o" | "--output" | "-O" | "--output-document" => {
                if let Some(path) = argv.get(index + 1) {
                    check_write_path(path)?;
                    command.writes.push(path.clone());
                    index += 1;
                }
            }
            "-u" | "--url" => {
                if let Some(url) = argv.get(index + 1) {
                    if let Some(target) = parse_target(url)? {
                        command.targets.push(target);
                    }
                    index += 1;
                }
            }
            _ => {
                if let Some(target) = parse_target(argument)? {
                    command.targets.push(target);
                } else if let Some(host) = parse_bare_host(argument)? {
                    bare_hosts.push(host);
                } else if let Some(host) = parse_bare_name(argument, &program) {
                    command.targets.push(ShellTarget {
                        host,
                        port: 53,
                        https: false,
                        origin: argument.clone(),
                    });
                }
            }
        }
        index += 1;
    }

    if !bare_hosts.is_empty() {
        // `nmap -p 443 10.0.0.5`: one action per (address, port) pair so the
        // scope compiler judges each port separately.
        if declared_ports.is_empty() {
            return Err(ShellError::MissingPorts {
                program: program.clone(),
            });
        }
        for host in bare_hosts {
            for port in &declared_ports {
                command.targets.push(ShellTarget {
                    host: host.clone(),
                    port: *port,
                    https: *port == 443,
                    origin: format!("{host}:{port}"),
                });
            }
        }
    }

    if command.targets.is_empty() && class != CommandClass::Local {
        return Err(ShellError::MissingTarget {
            program: program.clone(),
        });
    }
    command.methods.sort_by_key(|method| method.as_str());
    command.methods.dedup();
    dedup_targets(&mut command.targets);

    // A script may reach anything; refuse to guess and require the target list.
    if command.targets.is_empty() && matches!(program.as_str(), "python3" | "python") {
        return Err(ShellError::MissingTarget { program });
    }
    Ok(command)
}

fn dedup_targets(targets: &mut Vec<ShellTarget>) {
    let mut seen: Vec<(String, u16, bool)> = Vec::new();
    targets.retain(|target| {
        let key = (target.host.to_string(), target.port, target.https);
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
}

fn check_python(argv: &[String]) -> Result<(), ShellError> {
    let mut script: Option<&String> = None;
    for argument in &argv[1..] {
        if argument == "-c" || argument == "-m" || argument.starts_with("-c") {
            return Err(ShellError::InlineCode);
        }
        if !argument.starts_with('-') && script.is_none() {
            script = Some(argument);
        }
    }
    match script {
        Some(path) if path.starts_with("/workspace/") => Ok(()),
        Some(path) => Err(ShellError::ScriptOutsideWorkspace {
            program: "python3".to_owned(),
            argument: path.clone(),
        }),
        None => Err(ShellError::InlineCode),
    }
}

fn check_write_path(path: &str) -> Result<(), ShellError> {
    if path.starts_with("/workspace/") || path.starts_with("/tmp/") {
        Ok(())
    } else {
        Err(ShellError::WriteOutsideWorkspace {
            path: path.to_owned(),
        })
    }
}

fn parse_port_spec(spec: &str) -> Result<Vec<u16>, ShellError> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((start, end)) => {
                let start: u16 = start.trim().parse().map_err(|_| ShellError::BadTarget {
                    argument: part.to_owned(),
                    reason: "invalid port".to_owned(),
                })?;
                let end: u16 = end.trim().parse().map_err(|_| ShellError::BadTarget {
                    argument: part.to_owned(),
                    reason: "invalid port".to_owned(),
                })?;
                if start > end || end - start > 256 {
                    return Err(ShellError::BadTarget {
                        argument: part.to_owned(),
                        reason: "range too wide: AEGIS checks ports one by one".to_owned(),
                    });
                }
                ports.extend(start..=end);
            }
            None => ports.push(part.parse::<u16>().map_err(|_| ShellError::BadTarget {
                argument: part.to_owned(),
                reason: "invalid port".to_owned(),
            })?),
        }
    }
    if ports.is_empty() {
        return Err(ShellError::BadTarget {
            argument: spec.to_owned(),
            reason: "empty port list".to_owned(),
        });
    }
    Ok(ports)
}

/// A bare IP argument, as `nmap` takes them. Names are refused: without a port
/// there is nothing for the scope compiler to judge.
fn parse_bare_host(argument: &str) -> Result<Option<Host>, ShellError> {
    if argument.starts_with('-') {
        return Ok(None);
    }
    if argument.contains('/') && argument.parse::<ipnet::IpNet>().is_ok() {
        return Err(ShellError::CidrNotSupported {
            argument: argument.to_owned(),
        });
    }
    match argument.parse::<std::net::IpAddr>() {
        Ok(ip) => Ok(Some(Host::Ip(ip))),
        Err(_) => Ok(None),
    }
}

/// A bare name, only for tools whose whole job is to resolve it.
fn parse_bare_name(argument: &str, program: &str) -> Option<Host> {
    if !is_dns_program(program) || argument.starts_with('-') || argument.contains(':') {
        return None;
    }
    let looks_like_name = argument.contains('.')
        && argument
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !looks_like_name {
        return None;
    }
    crate::net::validate_domain(argument).ok().map(Host::Domain)
}

fn parse_method(raw: &str) -> Result<HttpMethod, ShellError> {
    raw.parse::<HttpMethod>()
        .map_err(|_| ShellError::BadTarget {
            argument: raw.to_owned(),
            reason: "unknown HTTP method".to_owned(),
        })
}

/// Extracts a target from one argument, if it looks like one.
fn parse_target(argument: &str) -> Result<Option<ShellTarget>, ShellError> {
    if argument.starts_with('-') {
        return Ok(None);
    }
    let (candidate, _https) = if let Some(rest) = argument.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = argument.strip_prefix("http://") {
        (rest, false)
    } else {
        (argument, false)
    };
    let authority = candidate
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(candidate)
        .rsplit('@')
        .next()
        .unwrap_or(candidate);

    let has_scheme = candidate.len() != argument.len();
    let looks_like_host_port = authority.contains(':')
        && authority
            .rsplit(':')
            .next()
            .is_some_and(|port| port.parse::<u16>().is_ok());
    if !has_scheme && !looks_like_host_port {
        return Ok(None);
    }

    let parsed = Target::parse(argument).map_err(|error| ShellError::BadTarget {
        argument: argument.to_owned(),
        reason: error.to_string(),
    })?;
    Ok(Some(ShellTarget {
        host: parsed.host.clone(),
        port: parsed.effective_port(),
        https: parsed.is_https(),
        origin: argument.to_owned(),
    }))
}

impl fmt::Display for ShellCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.argv.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    #[test]
    fn a_shell_is_never_an_option() {
        for launcher in ["sh", "bash", "/bin/sh", "env", "sudo"] {
            let error = analyse_command(&argv(&[launcher, "-c", "curl http://a.test"]))
                .expect_err("refused");
            assert!(
                matches!(error, ShellError::ShellLauncher(_)),
                "{launcher}: {error}"
            );
        }
    }

    #[test]
    fn unknown_programs_are_refused_by_name() {
        let error = analyse_command(&argv(&["msfconsole", "-x", "run"])).expect_err("refused");
        assert!(matches!(error, ShellError::ProgramNotAllowed(program) if program == "msfconsole"));
    }

    #[test]
    fn a_curl_fetch_yields_one_target_and_its_method() {
        let command =
            analyse_command(&argv(&["curl", "-sS", "http://10.0.0.5:8080/login"])).expect("ok");
        assert_eq!(command.class, CommandClass::Fetch);
        assert_eq!(command.targets.len(), 1);
        assert_eq!(command.targets[0].port, 8080);
        assert!(!command.targets[0].https);
        assert!(command.methods.is_empty(), "GET is the default");

        let post = analyse_command(&argv(&[
            "curl",
            "-X",
            "POST",
            "-d",
            "user=a",
            "https://shop.test/api",
        ]))
        .expect("ok");
        assert_eq!(post.methods, vec![HttpMethod::Post]);
        assert_eq!(post.targets[0].port, 443);
        assert!(post.targets[0].https);
    }

    #[test]
    fn every_url_argument_is_collected_not_just_the_first() {
        let command = analyse_command(&argv(&[
            "nuclei",
            "-u",
            "https://a.test",
            "-u",
            "https://b.test:8443",
        ]))
        .expect("ok");
        let ports: Vec<u16> = command.targets.iter().map(|target| target.port).collect();
        assert_eq!(ports, vec![443, 8443]);
    }

    #[test]
    fn inline_python_is_refused_but_a_workspace_script_is_fine() {
        let inline = analyse_command(&argv(&["python3", "-c", "import os"])).expect_err("refused");
        assert!(matches!(inline, ShellError::InlineCode));

        let outside = analyse_command(&argv(&["python3", "/etc/passwd"])).expect_err("refused");
        assert!(matches!(outside, ShellError::ScriptOutsideWorkspace { .. }));

        let good = analyse_command(&argv(&[
            "python3",
            "/workspace/poc.py",
            "http://10.0.0.5:8000",
        ]))
        .expect("ok");
        assert_eq!(good.targets.len(), 1);
    }

    #[test]
    fn output_paths_stay_in_the_workspace() {
        assert!(analyse_command(&argv(&["curl", "-o", "/etc/shadow", "http://a.test"])).is_err());
        let ok = analyse_command(&argv(&[
            "curl",
            "-o",
            "/workspace/out.html",
            "http://a.test",
        ]))
        .expect("ok");
        assert_eq!(ok.writes, vec!["/workspace/out.html".to_owned()]);
    }

    #[test]
    fn a_local_text_tool_needs_no_target() {
        let command = analyse_command(&argv(&["jq", ".items", "/workspace/out.json"])).expect("ok");
        assert_eq!(command.class, CommandClass::Local);
        assert!(command.targets.is_empty());
    }

    #[test]
    fn control_characters_are_refused() {
        let error =
            analyse_command(&argv(&["curl", "http://a.test/\nrm -rf /"])).expect_err("refused");
        assert!(matches!(error, ShellError::ControlCharacter { .. }));
    }

    #[test]
    fn the_tier_floor_follows_the_command_class() {
        let fuzz = analyse_command(&argv(&["ffuf", "-u", "http://a.test/FUZZ"])).expect("ok");
        assert_eq!(fuzz.tier_floor(), crate::tier::Tier::T2);
        let dns = analyse_command(&argv(&["dig", "+short", "a.test"])).expect("ok");
        assert_eq!(dns.tier_floor(), crate::tier::Tier::T1);
    }

    #[test]
    fn actions_carry_the_scheme_port_and_method() {
        let command =
            analyse_command(&argv(&["curl", "-X", "DELETE", "https://a.test:8443/x"])).expect("ok");
        let actions = command.actions();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].target.effective_port(), 8443);
        assert!(actions[0].target.is_https());
        assert_eq!(actions[0].method, Some(HttpMethod::Delete));
    }
}
