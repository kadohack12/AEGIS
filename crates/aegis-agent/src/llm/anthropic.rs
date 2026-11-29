//! Anthropic Messages API.
//!
//! Two differences from the OpenAI dialect matter here: the system prompt is a
//! top-level field rather than a message, and there is no `response_format`
//! switch, so JSON output is obtained by prompting.

use serde_json::{json, Value};
use std::time::Duration;
use ureq::Agent;

use super::{snippet, LlmClient, LlmConfig, LlmError, LlmRequest, LlmResponse, Role, TokenUsage};

const API_VERSION: &str = "2023-06-01";

/// Client for `https://api.anthropic.com/v1/messages`.
pub struct AnthropicClient {
    agent: Agent,
    endpoint: String,
    api_key: String,
    model: String,
    default_max_tokens: u32,
}

impl AnthropicClient {
    pub fn from_config(config: &LlmConfig) -> Result<Self, LlmError> {
        Ok(Self {
            agent: build_agent(config.timeout()),
            endpoint: format!("{}/messages", config.base_url()),
            api_key: config.require_key()?.to_owned(),
            model: config.model().to_owned(),
            default_max_tokens: config.max_tokens(),
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl std::fmt::Debug for AnthropicClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnthropicClient")
            .field("endpoint", &self.endpoint)
            .field("api_key", &"<redacted>")
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

fn build_agent(timeout: Duration) -> Agent {
    Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build()
        .new_agent()
}

fn request_body(model: &str, request: &LlmRequest, default_max_tokens: u32) -> String {
    let mut system_parts = Vec::new();
    let mut messages = Vec::new();
    for message in &request.messages {
        match message.role {
            Role::System => system_parts.push(message.content.clone()),
            Role::User => messages.push(json!({ "role": "user", "content": message.content })),
            Role::Assistant => {
                messages.push(json!({ "role": "assistant", "content": message.content }));
            }
        }
    }
    let max_tokens = if request.max_tokens == 0 {
        default_max_tokens
    } else {
        request.max_tokens
    };
    let mut body = json!({
        "model": model,
        "max_tokens": max_tokens,
        "temperature": request.temperature,
        "messages": messages,
    });
    if !system_parts.is_empty() {
        body["system"] = json!(system_parts.join("\n\n"));
    }
    body.to_string()
}

fn parse_response(text: &str) -> Result<LlmResponse, LlmError> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| LlmError::Decode(error.to_string()))?;
    let content = value["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|block| block["text"].as_str())
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_default();
    if content.trim().is_empty() {
        return Err(LlmError::Empty);
    }
    let usage = value
        .get("usage")
        .filter(|usage| !usage.is_null())
        .map(|usage| TokenUsage {
            input_tokens: usage["input_tokens"].as_u64().unwrap_or(0),
            output_tokens: usage["output_tokens"].as_u64().unwrap_or(0),
        });
    Ok(LlmResponse {
        content,
        model: value["model"].as_str().unwrap_or("unknown").to_owned(),
        usage,
    })
}

impl LlmClient for AnthropicClient {
    fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let body = request_body(&self.model, request, self.default_max_tokens);
        let mut response = self
            .agent
            .post(&self.endpoint)
            .header("content-type", "application/json")
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", API_VERSION)
            .send(body)
            .map_err(|error| LlmError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|error| LlmError::Http(error.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(LlmError::Provider {
                status,
                message: snippet(&text),
            });
        }
        parse_response(&text)
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn provider(&self) -> &'static str {
        "anthropic"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::test_server::{Reply, TestServer};
    use crate::llm::ChatMessage;

    fn config_for(base_url: &str) -> LlmConfig {
        let base = base_url.to_owned();
        LlmConfig::from_lookup(move |key| match key {
            "AEGIS_LLM_PROVIDER" => Some("anthropic".to_owned()),
            "AEGIS_LLM_API_KEY" => Some("sk-ant-test".to_owned()),
            "AEGIS_LLM_MODEL" => Some("claude-test".to_owned()),
            "AEGIS_LLM_BASE_URL" => Some(base.clone()),
            _ => None,
        })
        .expect("test config")
    }

    fn answer() -> String {
        json!({
            "model": "claude-test-2026",
            "content": [
                { "type": "text", "text": "{\"hosts\":" },
                { "type": "text", "text": "[]}" }
            ],
            "usage": { "input_tokens": 21, "output_tokens": 5 }
        })
        .to_string()
    }

    #[test]
    fn hoists_the_system_prompt_and_sends_the_headers() {
        let server = TestServer::start(Reply::json(200, answer()));
        let client = AnthropicClient::from_config(&config_for(&server.url)).expect("client");
        assert_eq!(client.endpoint(), format!("{}/messages", server.url));

        let request = LlmRequest::new(vec![
            ChatMessage::system("extract facts only"),
            ChatMessage::user("parse this"),
        ]);
        let response = client.complete(&request).expect("completion");
        assert_eq!(response.content, "{\"hosts\":[]}");
        assert_eq!(
            response.usage,
            Some(TokenUsage {
                input_tokens: 21,
                output_tokens: 5
            })
        );

        let raw = server.request();
        let lowered = raw.to_ascii_lowercase();
        assert!(raw.starts_with("POST /v1/messages HTTP/1.1"));
        assert!(lowered.contains("x-api-key: sk-ant-test"));
        assert!(lowered.contains("anthropic-version: 2023-06-01"));
        let body: Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("json body");
        assert_eq!(body["system"], "extract facts only");
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["messages"][0]["content"], "parse this");
        assert_eq!(body["messages"].as_array().expect("messages").len(), 1);
    }

    #[test]
    fn server_errors_become_provider_errors() {
        let server = TestServer::start(Reply::json(503, r#"{"error":"overloaded"}"#));
        let client = AnthropicClient::from_config(&config_for(&server.url)).expect("client");
        let request = LlmRequest::new(vec![ChatMessage::user("hi")]);
        match client.complete(&request) {
            Err(LlmError::Provider { status, message }) => {
                assert_eq!(status, 503);
                assert!(message.contains("overloaded"));
            }
            other => panic!("expected a provider error, got {other:?}"),
        }
        server.request();
    }
}
