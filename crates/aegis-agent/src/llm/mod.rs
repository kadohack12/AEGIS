//! Provider-agnostic chat completion client.
//!
//! Supported providers:
//!
//! | `AEGIS_LLM_PROVIDER` | Endpoint | Key |
//! | --- | --- | --- |
//! | `openai` | `{base}/chat/completions` | required |
//! | `openrouter` | `{base}/chat/completions` | required |
//! | `ollama` | `{base}/chat/completions` | optional |
//! | `anthropic` | `{base}/messages` | required |
//! | `mock` | none | none |
//!
//! Settings come from the environment only. A key is never read from a file in
//! the repository, never logged, and never printed by `Debug`.

mod anthropic;
pub mod inline;
mod mock;
mod openai;

#[cfg(test)]
pub(crate) mod test_server;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

pub use anthropic::AnthropicClient;
pub use mock::{MockLlmClient, MockReply};
pub use openai::OpenAiClient;

/// Default ceiling when `AEGIS_LLM_MAX_TOKENS` is unset.
pub const DEFAULT_MAX_TOKENS: u32 = 1024;
/// Default HTTP timeout when `AEGIS_LLM_TIMEOUT_SECS` is unset.
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;

/// Who wrote a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    System,
    User,
    Assistant,
    /// The result of a tool call, addressed back to the model.
    Tool,
}

impl Role {
    #[must_use]
    pub const fn as_openai(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

/// One tool the model may call, described the way both providers expect.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// JSON Schema of the arguments object.
    pub parameters: serde_json::Value,
}

impl ToolSpec {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        parameters: serde_json::Value,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            parameters,
        }
    }
}

/// A tool invocation requested by the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// Raw JSON arguments, exactly as the provider sent them.
    pub arguments: String,
}

impl ToolCall {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            arguments: arguments.into(),
        }
    }

    /// Parsed arguments, or an empty object when the model sent none.
    pub fn arguments_json(&self) -> Result<serde_json::Value, LlmError> {
        if self.arguments.trim().is_empty() {
            return Ok(serde_json::Value::Object(serde_json::Map::new()));
        }
        serde_json::from_str(&self.arguments)
            .map_err(|error| LlmError::Decode(format!("tool `{}` arguments: {error}", self.name)))
    }
}

/// One message in the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: Role,
    pub content: String,
    /// Set on an assistant turn that asks for tools.
    pub tool_calls: Vec<ToolCall>,
    /// Set on a [`Role::Tool`] turn: which call it answers.
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self::plain(Role::System, content)
    }

    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self::plain(Role::User, content)
    }

    #[must_use]
    pub fn assistant(content: impl Into<String>) -> Self {
        Self::plain(Role::Assistant, content)
    }

    fn plain(role: Role, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    /// An assistant turn that both says something and asks for tools.
    #[must_use]
    pub fn assistant_with_tools(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
            tool_calls,
            tool_call_id: None,
        }
    }

    /// The answer to one tool call.
    #[must_use]
    pub fn tool(call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(call_id.into()),
        }
    }

    /// True when this turn asks for at least one tool.
    #[must_use]
    pub fn wants_tools(&self) -> bool {
        !self.tool_calls.is_empty()
    }
}

/// What to ask the model.
#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub messages: Vec<ChatMessage>,
    pub max_tokens: u32,
    pub temperature: f32,
    /// Ask the provider for a JSON object when it supports it. Anthropic has no
    /// such switch, so callers must also state the schema in the prompt.
    pub json: bool,
    /// Tools the model may call. Empty means "answer in prose".
    pub tools: Vec<ToolSpec>,
}

impl LlmRequest {
    #[must_use]
    pub fn new(messages: Vec<ChatMessage>) -> Self {
        Self {
            messages,
            max_tokens: DEFAULT_MAX_TOKENS,
            temperature: 0.2,
            json: false,
            tools: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_tools(mut self, tools: Vec<ToolSpec>) -> Self {
        self.tools = tools;
        self
    }

    #[must_use]
    pub fn json(mut self) -> Self {
        self.json = true;
        self
    }

    #[must_use]
    pub fn max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens;
        self
    }
}

/// Token accounting, when the provider reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// What the model answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmResponse {
    pub content: String,
    pub model: String,
    pub usage: Option<TokenUsage>,
    /// Tool calls the model asked for, in order.
    pub tool_calls: Vec<ToolCall>,
}

impl LlmResponse {
    /// A response with text and no tool call.
    #[must_use]
    pub fn text(content: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            model: model.into(),
            usage: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn wants_tools(&self) -> bool {
        !self.tool_calls.is_empty()
    }
}

/// Everything that can go wrong before the planner sees an answer.
#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error(
        "no LLM provider configured: set AEGIS_LLM_PROVIDER to openai, openrouter, ollama or anthropic"
    )]
    NotConfigured,
    #[error("unknown LLM provider `{0}`")]
    UnknownProvider(String),
    #[error("missing environment variable {0}")]
    MissingEnv(&'static str),
    #[error("invalid value for {name}: {reason}")]
    InvalidEnv { name: &'static str, reason: String },
    #[error("http failure: {0}")]
    Http(String),
    #[error("provider returned {status}: {message}")]
    Provider { status: u16, message: String },
    #[error("could not decode the provider response: {0}")]
    Decode(String),
    #[error("the model returned no content")]
    Empty,
    #[error("the mock script is exhausted after {0} replies")]
    MockExhausted(usize),
}

/// A completion backend.
///
/// Implementations are synchronous on purpose: the planner runs on a worker
/// thread and the CLI decides how many missions run at once. `Send + Sync` lets
/// one client be shared behind an `Arc` by every agent in a mission.
pub trait LlmClient: Send + Sync {
    fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError>;
    fn model(&self) -> &str;
    fn provider(&self) -> &'static str;
}

/// The providers this crate knows how to talk to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    OpenAi,
    OpenRouter,
    Ollama,
    Anthropic,
    Mock,
}

impl Provider {
    pub fn parse(raw: &str) -> Result<Self, LlmError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai" => Ok(Self::OpenAi),
            "openrouter" => Ok(Self::OpenRouter),
            "ollama" => Ok(Self::Ollama),
            "anthropic" => Ok(Self::Anthropic),
            "mock" => Ok(Self::Mock),
            other => Err(LlmError::UnknownProvider(other.to_owned())),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::OpenRouter => "openrouter",
            Self::Ollama => "ollama",
            Self::Anthropic => "anthropic",
            Self::Mock => "mock",
        }
    }

    /// `None` for the mock provider, which never opens a socket.
    #[must_use]
    pub const fn default_base_url(self) -> Option<&'static str> {
        match self {
            Self::OpenAi => Some("https://api.openai.com/v1"),
            Self::OpenRouter => Some("https://openrouter.ai/api/v1"),
            Self::Ollama => Some("http://127.0.0.1:11434/v1"),
            Self::Anthropic => Some("https://api.anthropic.com/v1"),
            Self::Mock => None,
        }
    }

    /// Local Ollama instances usually have no key; hosted providers require one.
    #[must_use]
    pub const fn requires_key(self) -> bool {
        matches!(self, Self::OpenAi | Self::OpenRouter | Self::Anthropic)
    }

    #[must_use]
    pub const fn requires_model(self) -> bool {
        !matches!(self, Self::Mock)
    }
}

/// Provider settings, resolved from the environment.
pub struct LlmConfig {
    provider: Provider,
    base_url: String,
    api_key: Option<String>,
    model: String,
    timeout: Duration,
    max_tokens: u32,
}

impl LlmConfig {
    /// Read `AEGIS_LLM_*` from the process environment.
    pub fn from_env() -> Result<Self, LlmError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Same as [`Self::from_env`], with an injected lookup so tests never touch
    /// the process environment.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, LlmError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let read = |key: &str| lookup(key).filter(|value| !value.trim().is_empty());

        let raw_provider = read("AEGIS_LLM_PROVIDER").ok_or(LlmError::NotConfigured)?;
        let provider = Provider::parse(&raw_provider)?;

        let base_url = match read("AEGIS_LLM_BASE_URL") {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => provider.default_base_url().unwrap_or_default().to_owned(),
        };

        let api_key = read("AEGIS_LLM_API_KEY");
        if api_key.is_none() && provider.requires_key() {
            return Err(LlmError::MissingEnv("AEGIS_LLM_API_KEY"));
        }

        let model = match read("AEGIS_LLM_MODEL") {
            Some(model) => model,
            None if provider.requires_model() => {
                return Err(LlmError::MissingEnv("AEGIS_LLM_MODEL"))
            }
            None => "mock-model".to_owned(),
        };

        let timeout_secs = parse_number(&read, "AEGIS_LLM_TIMEOUT_SECS", DEFAULT_TIMEOUT_SECS)?;
        let max_tokens =
            parse_number(&read, "AEGIS_LLM_MAX_TOKENS", u64::from(DEFAULT_MAX_TOKENS))?;
        let max_tokens = u32::try_from(max_tokens).map_err(|_| LlmError::InvalidEnv {
            name: "AEGIS_LLM_MAX_TOKENS",
            reason: "value does not fit in a u32".to_owned(),
        })?;

        Ok(Self {
            provider,
            base_url,
            api_key,
            model,
            timeout: Duration::from_secs(timeout_secs),
            max_tokens,
        })
    }

    #[must_use]
    pub const fn provider(&self) -> Provider {
        self.provider
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    #[must_use]
    pub const fn max_tokens(&self) -> u32 {
        self.max_tokens
    }

    /// Build the client matching the configured provider.
    ///
    /// `mock` cannot be built from the environment: a scripted mock has no
    /// default behaviour, so the caller must construct [`MockLlmClient`]
    /// directly.
    pub fn client(&self) -> Result<Box<dyn LlmClient>, LlmError> {
        match self.provider {
            Provider::OpenAi | Provider::OpenRouter | Provider::Ollama => {
                Ok(Box::new(OpenAiClient::from_config(self)?))
            }
            Provider::Anthropic => Ok(Box::new(AnthropicClient::from_config(self)?)),
            Provider::Mock => {
                let script = std::env::var("AEGIS_LLM_MOCK_SCRIPT").ok();
                Ok(Box::new(mock_from_script(script.as_deref())?))
            }
        }
    }

    /// Same as [`Self::client`] but shareable between agents.
    pub fn shared(&self) -> Result<Arc<dyn LlmClient>, LlmError> {
        self.client().map(Arc::from)
    }

    pub(crate) fn require_key(&self) -> Result<&str, LlmError> {
        self.api_key
            .as_deref()
            .ok_or(LlmError::MissingEnv("AEGIS_LLM_API_KEY"))
    }
}

impl fmt::Debug for LlmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field(
                "api_key",
                &if self.api_key.is_some() {
                    "<redacted>"
                } else {
                    "<none>"
                },
            )
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .field("max_tokens", &self.max_tokens)
            .finish()
    }
}

fn parse_number<F>(read: &F, name: &'static str, default: u64) -> Result<u64, LlmError>
where
    F: Fn(&str) -> Option<String>,
{
    match read(name) {
        None => Ok(default),
        Some(raw) => raw
            .trim()
            .parse::<u64>()
            .map_err(|error| LlmError::InvalidEnv {
                name,
                reason: error.to_string(),
            }),
    }
}

/// Parse `AEGIS_LLM_MOCK_SCRIPT`: a JSON array of strings, or `@file`.
pub(crate) fn mock_from_script(script: Option<&str>) -> Result<MockLlmClient, LlmError> {
    let Some(script) = script else {
        return Err(LlmError::MissingEnv("AEGIS_LLM_MOCK_SCRIPT"));
    };
    let raw = match script.trim().strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).map_err(|error| LlmError::InvalidEnv {
            name: "AEGIS_LLM_MOCK_SCRIPT",
            reason: format!("cannot read {path}: {error}"),
        })?,
        None => script.to_owned(),
    };
    // An entry is either a string (a plain answer) or an object with
    // `content` and/or `tool_calls`, so a CI run can exercise the tool path
    // without a provider.
    let entries: Vec<serde_json::Value> =
        serde_json::from_str(&raw).map_err(|error| LlmError::InvalidEnv {
            name: "AEGIS_LLM_MOCK_SCRIPT",
            reason: format!("expected a JSON array: {error}"),
        })?;
    let mut replies = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        match entry {
            serde_json::Value::String(content) => replies.push(MockReply::text(content)),
            serde_json::Value::Object(mut object) => {
                let content = object
                    .remove("content")
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_default();
                let calls = object
                    .remove("tool_calls")
                    .and_then(|value| value.as_array().cloned())
                    .unwrap_or_default()
                    .into_iter()
                    .enumerate()
                    .map(|(position, call)| {
                        let id = call["id"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("call_{index}_{position}"));
                        let name = call["name"].as_str().unwrap_or_default().to_owned();
                        let arguments = match &call["arguments"] {
                            serde_json::Value::String(raw) => raw.clone(),
                            serde_json::Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        ToolCall::new(id, name, arguments)
                    })
                    .collect::<Vec<_>>();
                replies.push(MockReply::say_and_call(content, calls));
            }
            other => {
                return Err(LlmError::InvalidEnv {
                    name: "AEGIS_LLM_MOCK_SCRIPT",
                    reason: format!("entry {index} is neither a string nor an object: {other}"),
                })
            }
        }
    }
    Ok(MockLlmClient::from_script(replies))
}

/// Provider error bodies are echoed back, so keep them short and on one line.
pub(crate) fn snippet(text: &str) -> String {
    const MAX_CHARS: usize = 400;
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= MAX_CHARS {
        flat
    } else {
        let mut truncated: String = flat.chars().take(MAX_CHARS).collect();
        truncated.push('…');
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |key| {
            pairs
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn missing_provider_is_not_configured() {
        let error = LlmConfig::from_lookup(lookup(&[])).expect_err("must fail");
        assert!(matches!(error, LlmError::NotConfigured));
    }

    #[test]
    fn openai_requires_key_and_model() {
        let no_key = LlmConfig::from_lookup(lookup(&[("AEGIS_LLM_PROVIDER", "openai")]));
        assert!(matches!(
            no_key,
            Err(LlmError::MissingEnv("AEGIS_LLM_API_KEY"))
        ));

        let no_model = LlmConfig::from_lookup(lookup(&[
            ("AEGIS_LLM_PROVIDER", "openai"),
            ("AEGIS_LLM_API_KEY", "sk-test"),
        ]));
        assert!(matches!(
            no_model,
            Err(LlmError::MissingEnv("AEGIS_LLM_MODEL"))
        ));
    }

    #[test]
    fn ollama_needs_no_key_and_defaults_to_loopback() {
        let config = LlmConfig::from_lookup(lookup(&[
            ("AEGIS_LLM_PROVIDER", "ollama"),
            ("AEGIS_LLM_MODEL", "llama3"),
        ]))
        .expect("ollama config");
        assert_eq!(config.base_url(), "http://127.0.0.1:11434/v1");
        assert_eq!(config.provider(), Provider::Ollama);
        assert_eq!(config.timeout(), Duration::from_secs(DEFAULT_TIMEOUT_SECS));
        assert_eq!(config.max_tokens(), DEFAULT_MAX_TOKENS);
    }

    #[test]
    fn debug_never_prints_the_api_key() {
        let config = LlmConfig::from_lookup(lookup(&[
            ("AEGIS_LLM_PROVIDER", "anthropic"),
            ("AEGIS_LLM_API_KEY", "sk-ant-secret-value"),
            ("AEGIS_LLM_MODEL", "claude-test"),
        ]))
        .expect("anthropic config");
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("sk-ant-secret-value"));
    }

    #[test]
    fn invalid_timeout_is_rejected() {
        let error = LlmConfig::from_lookup(lookup(&[
            ("AEGIS_LLM_PROVIDER", "ollama"),
            ("AEGIS_LLM_MODEL", "llama3"),
            ("AEGIS_LLM_TIMEOUT_SECS", "soon"),
        ]))
        .expect_err("must fail");
        assert!(matches!(
            error,
            LlmError::InvalidEnv {
                name: "AEGIS_LLM_TIMEOUT_SECS",
                ..
            }
        ));
    }

    #[test]
    fn mock_script_is_replayed_in_order() {
        let client =
            MockLlmClient::from_script([MockReply::text("first"), MockReply::text("second")]);
        let request = LlmRequest::new(vec![ChatMessage::user("hello")]);
        assert_eq!(client.complete(&request).expect("first").content, "first");
        assert_eq!(client.complete(&request).expect("second").content, "second");
        assert_eq!(client.remaining(), 0);
        assert_eq!(client.requests().len(), 2);
        assert!(matches!(
            client.complete(&request),
            Err(LlmError::MockExhausted(3))
        ));
    }

    #[test]
    fn snippet_flattens_and_truncates() {
        let flat = snippet("line one\nline two\tline three");
        assert_eq!(flat, "line one line two line three");
        let long = "x".repeat(1000);
        let cut = snippet(&long);
        assert!(cut.ends_with('…'));
        assert_eq!(cut.chars().count(), 401);
    }
}
