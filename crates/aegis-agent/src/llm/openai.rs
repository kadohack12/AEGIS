//! OpenAI-compatible chat completions.
//!
//! Covers OpenAI itself, OpenRouter, Groq, vLLM and a local Ollama through its
//! `/v1` compatibility layer: they all accept the same request body and return
//! the same `choices[0].message.content` shape.

use serde_json::{json, Value};
use std::time::Duration;
use ureq::Agent;

use super::{
    snippet, LlmClient, LlmConfig, LlmError, LlmRequest, LlmResponse, TokenUsage, ToolCall,
};

/// Client for any endpoint that speaks the OpenAI chat completions dialect.
pub struct OpenAiClient {
    agent: Agent,
    endpoint: String,
    api_key: Option<String>,
    model: String,
    default_max_tokens: u32,
}

impl OpenAiClient {
    pub fn from_config(config: &LlmConfig) -> Result<Self, LlmError> {
        let api_key = if config.provider().requires_key() {
            Some(config.require_key()?.to_owned())
        } else {
            None
        };
        Ok(Self {
            agent: build_agent(config.timeout()),
            endpoint: format!("{}/chat/completions", config.base_url()),
            api_key,
            model: config.model().to_owned(),
            default_max_tokens: config.max_tokens(),
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl std::fmt::Debug for OpenAiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenAiClient")
            .field("endpoint", &self.endpoint)
            .field(
                "api_key",
                &if self.api_key.is_some() {
                    "<redacted>"
                } else {
                    "<none>"
                },
            )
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
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|message| {
            let mut value = json!({
                "role": message.role.as_openai(),
                "content": message.content,
            });
            if !message.tool_calls.is_empty() {
                let calls: Vec<Value> = message
                    .tool_calls
                    .iter()
                    .map(|call| {
                        json!({
                            "id": call.id,
                            "type": "function",
                            "function": { "name": call.name, "arguments": call.arguments },
                        })
                    })
                    .collect();
                value["tool_calls"] = json!(calls);
            }
            if let Some(id) = &message.tool_call_id {
                value["tool_call_id"] = json!(id);
            }
            value
        })
        .collect();
    let max_tokens = if request.max_tokens == 0 {
        default_max_tokens
    } else {
        request.max_tokens
    };
    let mut body = json!({
        "model": model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": request.temperature,
    });
    if request.json && request.tools.is_empty() {
        body["response_format"] = json!({ "type": "json_object" });
    }
    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters,
                    },
                })
            })
            .collect();
        body["tools"] = json!(tools);
        body["tool_choice"] = json!("auto");
    }
    body.to_string()
}

fn parse_response(text: &str) -> Result<LlmResponse, LlmError> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| LlmError::Decode(error.to_string()))?;
    let content = value["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let tool_calls: Vec<ToolCall> = value["choices"][0]["message"]["tool_calls"]
        .as_array()
        .map(|calls| {
            calls
                .iter()
                .filter_map(|call| {
                    Some(ToolCall {
                        id: call["id"].as_str()?.to_owned(),
                        name: call["function"]["name"].as_str()?.to_owned(),
                        arguments: match &call["function"]["arguments"] {
                            Value::String(raw) => raw.clone(),
                            Value::Null => String::new(),
                            other => other.to_string(),
                        },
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
            input_tokens: usage["prompt_tokens"].as_u64().unwrap_or(0),
            output_tokens: usage["completion_tokens"].as_u64().unwrap_or(0),
        });
    Ok(LlmResponse {
        content,
        model: value["model"].as_str().unwrap_or("unknown").to_owned(),
        usage,
        tool_calls,
    })
}

impl LlmClient for OpenAiClient {
    fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let body = request_body(&self.model, request, self.default_max_tokens);
        let mut call = self
            .agent
            .post(&self.endpoint)
            .header("content-type", "application/json");
        if let Some(key) = &self.api_key {
            call = call.header("authorization", format!("Bearer {key}"));
        }
        let mut response = call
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
        "openai"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::test_server::{Reply, TestServer};
    use crate::llm::{ChatMessage, Provider};

    fn config_for(base_url: &str) -> LlmConfig {
        let base = base_url.to_owned();
        LlmConfig::from_lookup(move |key| match key {
            "AEGIS_LLM_PROVIDER" => Some("openai".to_owned()),
            "AEGIS_LLM_API_KEY" => Some("sk-test-key".to_owned()),
            "AEGIS_LLM_MODEL" => Some("gpt-test".to_owned()),
            "AEGIS_LLM_BASE_URL" => Some(base.clone()),
            _ => None,
        })
        .expect("test config")
    }

    fn answer() -> String {
        json!({
            "model": "gpt-test-2026",
            "choices": [{ "message": { "role": "assistant", "content": "{\"ok\":true}" } }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 7 }
        })
        .to_string()
    }

    #[test]
    fn sends_the_openai_shape_and_parses_the_answer() {
        let server = TestServer::start(Reply::json(200, answer()));
        let config = config_for(&server.url);
        assert_eq!(config.provider(), Provider::OpenAi);
        let client = OpenAiClient::from_config(&config).expect("client");
        assert_eq!(
            client.endpoint(),
            format!("{}/chat/completions", server.url)
        );

        let request = LlmRequest::new(vec![
            ChatMessage::system("be terse"),
            ChatMessage::user("say ok"),
        ])
        .max_tokens(64);
        let response = client.complete(&request).expect("completion");
        assert_eq!(response.content, "{\"ok\":true}");
        assert_eq!(response.model, "gpt-test-2026");
        assert_eq!(
            response.usage,
            Some(TokenUsage {
                input_tokens: 11,
                output_tokens: 7
            })
        );

        let raw = server.request();
        let lowered = raw.to_ascii_lowercase();
        assert!(raw.starts_with("POST /v1/chat/completions HTTP/1.1"));
        assert!(lowered.contains("authorization: bearer sk-test-key"));
        let body: Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("json body");
        assert_eq!(body["model"], "gpt-test");
        assert_eq!(body["max_tokens"], 64);
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][1]["content"], "say ok");
        assert!(body.get("response_format").is_none());
    }

    #[test]
    fn json_mode_sets_the_response_format() {
        let server = TestServer::start(Reply::json(200, answer()));
        let client = OpenAiClient::from_config(&config_for(&server.url)).expect("client");
        let request = LlmRequest::new(vec![ChatMessage::user("json please")]).json();
        client.complete(&request).expect("completion");
        let raw = server.request();
        let body: Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("json body");
        assert_eq!(body["response_format"]["type"], "json_object");
    }

    #[test]
    fn provider_status_is_reported_with_a_short_body() {
        let server = TestServer::start(Reply::json(429, r#"{"error":{"message":"slow down"}}"#));
        let client = OpenAiClient::from_config(&config_for(&server.url)).expect("client");
        let request = LlmRequest::new(vec![ChatMessage::user("hi")]);
        match client.complete(&request) {
            Err(LlmError::Provider { status, message }) => {
                assert_eq!(status, 429);
                assert!(message.contains("slow down"));
            }
            other => panic!("expected a provider error, got {other:?}"),
        }
        server.request();
    }

    #[test]
    fn tools_are_sent_and_tool_calls_are_parsed() {
        let body = json!({
            "model": "gpt-test",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "worker_shell", "arguments": "{\"argv\":[\"curl\",\"http://a.test\"]}" }
                    }]
                }
            }]
        })
        .to_string();
        let server = TestServer::start(Reply::json(200, body));
        let client = OpenAiClient::from_config(&config_for(&server.url)).expect("client");
        let request = LlmRequest::new(vec![
            ChatMessage::system("sys"),
            ChatMessage::assistant_with_tools(
                "",
                vec![super::ToolCall::new("call_0", "worker_shell", "{}")],
            ),
            ChatMessage::tool("call_0", "done"),
        ])
        .with_tools(vec![super::super::ToolSpec::new(
            "worker_shell",
            "run a command",
            json!({ "type": "object" }),
        )]);
        let response = client.complete(&request).expect("completion");
        assert_eq!(response.content, "");
        assert_eq!(response.tool_calls.len(), 1);
        assert_eq!(response.tool_calls[0].name, "worker_shell");
        assert_eq!(
            response.tool_calls[0].arguments_json().expect("arguments")["argv"][0],
            "curl"
        );

        let raw = server.request();
        let body: Value =
            serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("body")).expect("json");
        assert_eq!(body["tools"][0]["function"]["name"], "worker_shell");
        assert_eq!(body["tool_choice"], "auto");
        // The assistant turn carries its tool call, the tool turn its id.
        assert_eq!(body["messages"][1]["tool_calls"][0]["id"], "call_0");
        assert_eq!(body["messages"][2]["role"], "tool");
        assert_eq!(body["messages"][2]["tool_call_id"], "call_0");
    }

    #[test]
    fn empty_content_is_rejected() {
        let body =
            json!({ "model": "m", "choices": [{ "message": { "content": "  " } }] }).to_string();
        let server = TestServer::start(Reply::json(200, body));
        let client = OpenAiClient::from_config(&config_for(&server.url)).expect("client");
        let request = LlmRequest::new(vec![ChatMessage::user("hi")]);
        assert!(matches!(client.complete(&request), Err(LlmError::Empty)));
        server.request();
    }
}
