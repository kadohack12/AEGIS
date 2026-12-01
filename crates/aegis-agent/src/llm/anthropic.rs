//! Anthropic Messages API.
//!
//! Two differences from the OpenAI dialect matter here: the system prompt is a
//! top-level field rather than a message, and there is no `response_format`
//! switch, so JSON output is obtained by prompting.

use serde_json::{json, Value};
use std::time::Duration;
use ureq::Agent;

use super::{
    snippet, LlmClient, LlmConfig, LlmError, LlmRequest, LlmResponse, Role, TokenUsage, ToolCall,
};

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
                if message.tool_calls.is_empty() {
                    messages.push(json!({ "role": "assistant", "content": message.content }));
                } else {
                    // A tool request is a list of content blocks, and the text
                    // block is optional: sending an empty one is rejected.
                    let mut blocks = Vec::new();
                    if !message.content.trim().is_empty() {
                        blocks.push(json!({ "type": "text", "text": message.content }));
                    }
                    for call in &message.tool_calls {
                        let input: Value = serde_json::from_str(&call.arguments)
                            .unwrap_or_else(|_| json!({ "__raw": call.arguments }));
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": call.id,
                            "name": call.name,
                            "input": input,
                        }));
                    }
                    messages.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            Role::Tool => {
                // Tool results travel as a user turn, one block per result.
                let block = json!({
                    "type": "tool_result",
                    "tool_use_id": message.tool_call_id.clone().unwrap_or_default(),
                    "content": message.content,
                });
                match messages.last_mut() {
                    Some(Value::Object(last))
                        if last.get("role") == Some(&json!("user"))
                            && last.get("content").is_some_and(Value::is_array) =>
                    {
                        if let Some(Value::Array(blocks)) = last.get_mut("content") {
                            blocks.push(block);
                        }
                    }
                    _ => messages.push(json!({ "role": "user", "content": [block] })),
                }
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
    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.parameters,
                })
            })
            .collect();
        body["tools"] = json!(tools);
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
    let tool_calls: Vec<ToolCall> = value["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter(|block| block["type"] == json!("tool_use"))
                .filter_map(|block| {
                    Some(ToolCall {
                        id: block["id"].as_str()?.to_owned(),
                        name: block["name"].as_str()?.to_owned(),
                        arguments: block["input"].to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if content.trim().is_empty() && tool_calls.is_empty() {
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
        tool_calls,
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
    fn tool_use_and_tool_results_use_content_blocks() {
        let server = TestServer::start(Reply::json(
            200,
            json!({
                "model": "claude-test",
                "content": [
                    { "type": "text", "text": "checking" },
                    { "type": "tool_use", "id": "tu_1", "name": "worker_shell", "input": { "argv": ["curl", "http://a.test"] } }
                ]
            })
            .to_string(),
        ));
        let client = AnthropicClient::from_config(&config_for(&server.url)).expect("client");
        let request = LlmRequest::new(vec![
            ChatMessage::system("sys"),
            ChatMessage::user("go"),
            ChatMessage::assistant_with_tools(
                "checking",
                vec![super::ToolCall::new(
                    "tu_1",
                    "worker_shell",
                    "{\"argv\":[\"curl\"]}",
                )],
            ),
            ChatMessage::tool("tu_1", "HTTP 200"),
        ])
        .with_tools(vec![super::super::ToolSpec::new(
            "worker_shell",
            "run",
            json!({ "type": "object" }),
        )]);
        let response = client.complete(&request).expect("completion");
        assert_eq!(response.content, "checking");
        assert_eq!(response.tool_calls[0].id, "tu_1");
        assert_eq!(response.tool_calls[0].name, "worker_shell");
        assert_eq!(
            response.tool_calls[0].arguments_json().expect("input")["argv"][0],
            "curl"
        );

        let raw = server.request();
        let body: Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("json");
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(body["messages"][1]["content"][1]["type"], "tool_use");
        // The tool result is folded into one user turn as a tool_result block.
        assert_eq!(body["messages"][2]["role"], "user");
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert_eq!(body["messages"][2]["content"][0]["tool_use_id"], "tu_1");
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
