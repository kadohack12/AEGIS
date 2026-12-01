//! Deterministic, offline completion client.
//!
//! Used by unit tests and by the CI demo: it replays a script and records every
//! request it received, so a test can assert *what the planner asked* as well
//! as what it did with the answer. No socket, no token, no network.

use std::collections::VecDeque;
use std::sync::Mutex;

use super::{LlmClient, LlmError, LlmRequest, LlmResponse, ToolCall};

/// One canned answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockReply {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
}

impl MockReply {
    #[must_use]
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            tool_calls: Vec::new(),
        }
    }

    /// A reply that asks for one or more tools.
    #[must_use]
    pub fn tools(calls: impl IntoIterator<Item = ToolCall>) -> Self {
        Self {
            content: String::new(),
            tool_calls: calls.into_iter().collect(),
        }
    }

    /// A reply that says something *and* asks for tools.
    #[must_use]
    pub fn say_and_call(
        content: impl Into<String>,
        calls: impl IntoIterator<Item = ToolCall>,
    ) -> Self {
        Self {
            content: content.into(),
            tool_calls: calls.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn json(value: &serde_json::Value) -> Self {
        Self::text(value.to_string())
    }
}

/// A client that answers from a fixed script, in order.
#[derive(Debug)]
pub struct MockLlmClient {
    model: String,
    replies: Mutex<VecDeque<MockReply>>,
    requests: Mutex<Vec<LlmRequest>>,
}

impl MockLlmClient {
    #[must_use]
    pub fn from_script(replies: impl IntoIterator<Item = MockReply>) -> Self {
        Self {
            model: "mock-model".to_owned(),
            replies: Mutex::new(replies.into_iter().collect()),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Answer every request with the same content.
    #[must_use]
    pub fn constant(content: impl Into<String>) -> Self {
        let reply = MockReply::text(content);
        Self {
            model: "mock-model".to_owned(),
            replies: Mutex::new(VecDeque::from([reply])),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Requests received so far, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<LlmRequest> {
        self.requests
            .lock()
            .expect("mock request log poisoned")
            .clone()
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.replies.lock().expect("mock script poisoned").len()
    }
}

impl LlmClient for MockLlmClient {
    fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        self.requests
            .lock()
            .expect("mock request log poisoned")
            .push(request.clone());
        let reply = self
            .replies
            .lock()
            .expect("mock script poisoned")
            .pop_front();
        let Some(reply) = reply else {
            return Err(LlmError::MockExhausted(self.requests().len()));
        };
        Ok(LlmResponse {
            content: reply.content,
            model: self.model.clone(),
            usage: None,
            tool_calls: reply.tool_calls,
        })
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn provider(&self) -> &'static str {
        "mock"
    }
}
