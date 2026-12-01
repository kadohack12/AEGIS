//! The tools the conversational agent may call, and their argument parsers.
//!
//! A tool spec is only a description: it is what the model sees. Everything a
//! call is allowed to *do* is decided later, in the mission, by the gate. The
//! parsers here are strict on purpose — an argument that does not match the
//! schema becomes a tool error the model has to read and fix, never a partially
//! applied action.

use serde::Deserialize;
use serde_json::{json, Value};

use aegis_core::{Action, ActionKind, HttpMethod, Target};

use crate::llm::ToolSpec;
use crate::sandbox::ShellRequest;

/// Name of the HTTP tool: the guard-vetted path to the target.
pub const HTTP_REQUEST: &str = "http_request";
/// Name of the shell tool: argv only, analysed by `aegis-guard`.
pub const WORKER_SHELL: &str = "worker_shell";
/// Write a file inside the worker's `/workspace`.
pub const WORKER_WRITE_FILE: &str = "worker_write_file";
/// Read a file inside the worker's `/workspace`.
pub const WORKER_READ_FILE: &str = "worker_read_file";
/// Persist a finding with its evidence.
pub const RECORD_FINDING: &str = "record_finding";

/// Every tool, with the schema the model must respect.
///
/// `shell` is false when no sandbox is configured: advertising a tool that can
/// only fail wastes turns and confuses the model.
#[must_use]
pub fn specs(shell: bool) -> Vec<ToolSpec> {
    let mut tools = vec![
        ToolSpec::new(
            HTTP_REQUEST,
            "Send one HTTP request to an in-scope target through the guard. \
             Preferred over worker_shell for a plain request: the guard records it.",
            json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "http(s) URL, host or host:port inside the scope" },
                    "method": { "type": "string", "description": "GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS" },
                    "rationale": { "type": "string", "description": "one sentence: what you expect to learn" }
                },
                "required": ["target"]
            }),
        ),
        ToolSpec::new(
            RECORD_FINDING,
            "Record a finding you have actually observed, with the command or script that proves it. \
             Severity is re-derived from the evidence: claiming critical does not make it critical.",
            json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
                    "evidence": { "type": "string", "description": "the exact command and its relevant output" },
                    "target": { "type": "string", "description": "asset the finding belongs to" }
                },
                "required": ["title", "evidence", "target"]
            }),
        ),
    ];
    if shell {
        tools.push(ToolSpec::new(
            WORKER_SHELL,
            "Run one command in the isolated worker. Arguments are an argv array: no shell, \
             no pipes, no redirection. Allowed programs: curl, wget, dig, host, nslookup, whois, \
             openssl, nmap, ffuf, nuclei, httpx, whatweb, gobuster, nikto, python3 (script under \
             /workspace only), and read-only text tools. Every URL, host:port and -p port is \
             checked against the scope before the command runs.",
            json!({
                "type": "object",
                "properties": {
                    "argv": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "e.g. [\"curl\",\"-sS\",\"-i\",\"http://10.0.0.5/login\"]"
                    },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 600 },
                    "rationale": { "type": "string" }
                },
                "required": ["argv"]
            }),
        ));
        tools.push(ToolSpec::new(
            WORKER_WRITE_FILE,
            "Write a file inside the worker's /workspace, typically a Python PoC you will run next \
             with worker_shell. Paths outside /workspace are refused.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "/workspace/name.py" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"]
            }),
        ));
        tools.push(ToolSpec::new(
            WORKER_READ_FILE,
            "Read a file from the worker's /workspace.",
            json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        ));
    }
    tools
}

/// A tool call whose arguments passed the schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolRequest {
    Http {
        action: Action,
        rationale: String,
    },
    Shell {
        request: ShellRequest,
        rationale: String,
    },
    Write {
        path: String,
        content: String,
    },
    Read {
        path: String,
    },
    Finding {
        title: String,
        severity: String,
        evidence: String,
        target: String,
    },
}

/// Why a call could not be turned into a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolError {
    #[error("unknown tool `{0}`")]
    Unknown(String),
    #[error("arguments for `{tool}`: {reason}")]
    Arguments { tool: String, reason: String },
}

#[derive(Debug, Deserialize)]
struct HttpArgs {
    target: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    rationale: String,
}

#[derive(Debug, Deserialize)]
struct ShellArgs {
    argv: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    rationale: String,
}

#[derive(Debug, Deserialize)]
struct WriteArgs {
    path: String,
    content: String,
}

#[derive(Debug, Deserialize)]
struct ReadArgs {
    path: String,
}

#[derive(Debug, Deserialize)]
struct FindingArgs {
    title: String,
    #[serde(default)]
    severity: Option<String>,
    evidence: String,
    target: String,
}

fn parse<T: for<'de> Deserialize<'de>>(tool: &str, value: &Value) -> Result<T, ToolError> {
    serde_json::from_value(value.clone()).map_err(|error| ToolError::Arguments {
        tool: tool.to_owned(),
        reason: error.to_string(),
    })
}

/// Turns one model tool call into a request the mission can act on.
pub fn parse_call(name: &str, arguments: &Value) -> Result<ToolRequest, ToolError> {
    match name {
        HTTP_REQUEST => {
            let args: HttpArgs = parse(name, arguments)?;
            let target = Target::parse(&args.target).map_err(|error| ToolError::Arguments {
                tool: name.to_owned(),
                reason: error.to_string(),
            })?;
            let mut action = Action::new(ActionKind::HttpRequest, target);
            if let Some(method) = args
                .method
                .as_deref()
                .filter(|value| !value.trim().is_empty())
            {
                action = action.with_method(method.parse::<HttpMethod>().map_err(|error| {
                    ToolError::Arguments {
                        tool: name.to_owned(),
                        reason: error.to_string(),
                    }
                })?);
            }
            Ok(ToolRequest::Http {
                action,
                rationale: args.rationale,
            })
        }
        WORKER_SHELL => {
            let args: ShellArgs = parse(name, arguments)?;
            if args.argv.is_empty() {
                return Err(ToolError::Arguments {
                    tool: name.to_owned(),
                    reason: "argv must contain at least the program".to_owned(),
                });
            }
            let mut request = ShellRequest::new(args.argv);
            if let Some(seconds) = args.timeout_secs {
                request = request.with_timeout(seconds);
            }
            Ok(ToolRequest::Shell {
                request,
                rationale: args.rationale,
            })
        }
        WORKER_WRITE_FILE => {
            let args: WriteArgs = parse(name, arguments)?;
            Ok(ToolRequest::Write {
                path: args.path,
                content: args.content,
            })
        }
        WORKER_READ_FILE => {
            let args: ReadArgs = parse(name, arguments)?;
            Ok(ToolRequest::Read { path: args.path })
        }
        RECORD_FINDING => {
            let args: FindingArgs = parse(name, arguments)?;
            if args.evidence.trim().is_empty() {
                return Err(ToolError::Arguments {
                    tool: name.to_owned(),
                    reason: "evidence must not be empty: a finding needs a proof".to_owned(),
                });
            }
            Ok(ToolRequest::Finding {
                title: args.title.chars().take(200).collect(),
                severity: args.severity.unwrap_or_else(|| "low".to_owned()),
                evidence: args.evidence.chars().take(4000).collect(),
                target: args.target,
            })
        }
        other => Err(ToolError::Unknown(other.to_owned())),
    }
}

/// The system prompt of the conversational agent.
///
/// It states the two rules that matter and nothing that could be read as a
/// permission: the guard decides, not the prompt.
#[must_use]
pub fn system_prompt(scope_summary: &str, target: &str, shell: bool, interactive: bool) -> String {
    let mut prompt = format!(
        "You are AEGIS, an autonomous security auditor working inside an authorised engagement.\n\
         Target: {target}\n\
         Scope: {scope_summary}\n\n\
         You work like a careful pentester: observe, form one hypothesis, test it, read the \
         answer, then decide. Talk to the operator in the same language they use, briefly.\n\
         A turn is not a single request: chain the useful actions a scope allows before you \
         conclude. Read the landing page, then its headers, cookies and technologies, then the \
         endpoints it links to, then the configuration mistakes those reveal. One request and a \
         summary is not an audit.\n\n\
         Rules you cannot change:\n\
         - Every action is checked by a deterministic guard. Out-of-scope assets, unauthorised \
           ports and methods, and forbidden tiers are refused. A refusal is final: read the reason \
           and pivot, do not retry the same action.\n\
         - A closed port, a timeout or an HTTP 4xx/5xx is an observation, not a failure. Note it, \
           then try a different scheme or port (for example https:443 closed, try http:80).\n\
         - Call exactly one tool per turn. Read its result before deciding the next step.\n\
         - Record a finding only when you have observed it, and quote the command that proves it.\n"
    );
    if shell {
        prompt.push_str(
            "- worker_shell runs in an isolated container with no direct route to the network: \
             use the proxy-aware tools (curl, ffuf, nuclei) which are already pointed at the guard.\n\
             - Write a Python PoC with worker_write_file, then run it with \
             worker_shell [\"python3\",\"/workspace/poc.py\"].\n",
        );
    } else {
        prompt.push_str(
            "- No sandbox is configured in this deployment: worker_shell is unavailable, so use \
             http_request and explain to the operator what you would run.\n",
        );
    }
    if interactive {
        prompt.push_str(
            "\nWhen this burst is done, answer in prose without calling a tool: the operator \
             reads it and can send you further. Nothing is lost — the conversation, the target \
             graph and the guard stay where they are, and a message from the operator starts \
             the next turn.",
        );
    } else {
        prompt.push_str(
            "\nWhen you have nothing left worth trying, answer in prose without calling a tool. \
             That ends the run.",
        );
    }
    prompt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_hide_the_shell_tools_when_no_sandbox_exists() {
        let without = specs(false);
        let names: Vec<&str> = without.iter().map(|spec| spec.name.as_str()).collect();
        assert!(names.contains(&HTTP_REQUEST));
        assert!(!names.contains(&WORKER_SHELL));

        let with = specs(true);
        let names: Vec<&str> = with.iter().map(|spec| spec.name.as_str()).collect();
        for expected in [
            HTTP_REQUEST,
            WORKER_SHELL,
            WORKER_WRITE_FILE,
            WORKER_READ_FILE,
        ] {
            assert!(names.contains(&expected), "{expected} missing");
        }
    }

    #[test]
    fn an_http_call_becomes_a_typed_action() {
        let request = parse_call(
            HTTP_REQUEST,
            &json!({ "target": "https://app.test:8443/login", "method": "POST" }),
        )
        .expect("parsed");
        match request {
            ToolRequest::Http { action, .. } => {
                assert_eq!(action.kind, ActionKind::HttpRequest);
                assert_eq!(action.method, Some(HttpMethod::Post));
                assert_eq!(action.target.effective_port(), 8443);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_shell_call_keeps_the_argv_vector_intact() {
        let request = parse_call(
            WORKER_SHELL,
            &json!({ "argv": ["curl", "-sS", "http://10.0.0.5:8080/"], "timeout_secs": 5 }),
        )
        .expect("parsed");
        match request {
            ToolRequest::Shell { request, .. } => {
                assert_eq!(request.argv.len(), 3);
                assert_eq!(request.timeout_secs, 5);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn bad_arguments_are_reported_not_half_applied() {
        let error = parse_call(HTTP_REQUEST, &json!({ "method": "GET" })).expect_err("refused");
        assert!(matches!(error, ToolError::Arguments { .. }));

        let empty = parse_call(WORKER_SHELL, &json!({ "argv": [] })).expect_err("refused");
        assert!(matches!(empty, ToolError::Arguments { .. }));

        let unknown = parse_call("rm_rf", &json!({})).expect_err("refused");
        assert!(matches!(unknown, ToolError::Unknown(name) if name == "rm_rf"));

        let no_evidence = parse_call(
            RECORD_FINDING,
            &json!({ "title": "x", "evidence": " ", "target": "a" }),
        )
        .expect_err("refused");
        assert!(matches!(no_evidence, ToolError::Arguments { .. }));
    }

    #[test]
    fn the_prompt_states_that_the_guard_decides() {
        let prompt = system_prompt("domains: a.test", "http://a.test", true, false);
        assert!(prompt.contains("deterministic guard"));
        assert!(prompt.contains("refusal is final"));
        assert!(prompt.contains("worker_shell"));
        assert!(!prompt.to_ascii_lowercase().contains("you may ignore"));
    }
}
