//! Rescue of tool calls written into prose.
//!
//! Small local models served by Ollama ignore the `tool_calls` field and paste
//! the call into `message.content`, either as a bare JSON object, inside a
//! `<tool_call>` block, or inside a ```json fence:
//!
//! ```text
//! Let's start by checking the index page. {"name": "http_request", "arguments": {"target": "http://192.168.100.1/"}}
//! ```
//!
//! Read literally, that is a model answering in prose: the run ends after one
//! action and the operator watches JSON scroll by. This module turns the text
//! back into a typed call, so the same turn reaches the tools and the guard as
//! if the provider had filled the field.
//!
//! Two rules keep the rescue from becoming a way in:
//!
//! - only names in the tool list the model was given are accepted, so a page
//!   that talks a model into writing `{"name": "shell"}` gets nothing;
//! - what is rescued is an ordinary [`ToolCall`]: it goes through the same
//!   gate, the same loop detector and the same audit trail.
//!
//! The scan is pure and deterministic: no model, no network, no regex engine.

use serde_json::Value;

use super::ToolCall;

/// How many calls one message may smuggle in before the rest is ignored.
const MAX_INLINE_CALLS: usize = 8;

/// What a message turned into: the prose that is left, and the calls found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rescued {
    pub prose: String,
    pub calls: Vec<ToolCall>,
}

/// Extracts inline tool calls from `content`, keeping only known tool names.
///
/// Returns the message with the call text removed, so the operator reads the
/// sentence and not the JSON.
#[must_use]
pub fn rescue(content: &str, known: &[&str]) -> Rescued {
    let mut calls = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();

    // Explicitly tagged calls first: the text inside belongs to the model, not
    // to the page it was reading.
    for ((start, end), body) in tagged(content) {
        if calls.len() >= MAX_INLINE_CALLS {
            break;
        }
        let Ok(value) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        if collect(&value, known, &mut calls) > 0 {
            spans.push((start, end));
        }
    }

    for ((start, end), object) in objects(content) {
        if calls.len() >= MAX_INLINE_CALLS {
            break;
        }
        // Already removed with its tag: the same call must not count twice.
        if spans
            .iter()
            .any(|(open, close)| start >= *open && start < *close)
        {
            continue;
        }
        if collect(&object, known, &mut calls) > 0 {
            spans.push((start, end));
        }
    }

    // Spans are byte offsets into the original text: cut from the end so each
    // one still points where it was found.
    let mut prose = content.to_owned();
    spans.sort_unstable();
    for (start, end) in spans.iter().rev() {
        prose.replace_range(*start..*end, " ");
    }

    Rescued {
        prose: tidy(&prose),
        calls,
    }
}

/// `<tool_call>` and `<tool_calls>` blocks, with their byte ranges.
fn tagged(text: &str) -> Vec<((usize, usize), String)> {
    let mut blocks = Vec::new();
    let mut cursor = 0;
    while cursor < text.len() {
        let Some(open) = next_open(&text[cursor..]) else {
            break;
        };
        let start = cursor + open.0;
        let inner = cursor + open.0 + open.1;
        let Some(close) = text[inner..].find("</tool_call") else {
            break;
        };
        let end = inner + close;
        // Past the `>` that closes the tag, when there is one.
        let end = text[end..]
            .find('>')
            .map_or(text.len(), |offset| end + offset + 1);
        blocks.push(((start, end), text[inner..inner + close].to_owned()));
        cursor = end;
    }
    blocks
}

/// Offset of the content start of the next opening tag, and its length.
fn next_open(text: &str) -> Option<(usize, usize)> {
    let single = text.find("<tool_call>").map(|at| (at, "<tool_call>".len()));
    let plural = text
        .find("<tool_calls>")
        .map(|at| (at, "<tool_calls>".len()));
    match (single, plural) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Every balanced `{...}` object in `text`, with byte ranges and parsed value.
fn objects(text: &str) -> Vec<((usize, usize), Value)> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'{' {
            index += 1;
            continue;
        }
        match end_of_object(bytes, index) {
            Some(end) => {
                if let Ok(value) = serde_json::from_str::<Value>(&text[index..end]) {
                    found.push(((index, end), value));
                }
                index = end;
            }
            None => index += 1,
        }
    }
    found
}

/// Byte offset just past the `}` matching the `{` at `start`.
///
/// Braces inside strings do not count, and a backslash escapes the next byte,
/// so a page body quoted by the model cannot unbalance the scan.
fn end_of_object(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, byte) in bytes.iter().enumerate().skip(start) {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(offset + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Appends the calls a JSON value describes, and returns how many were added.
fn collect(value: &Value, known: &[&str], calls: &mut Vec<ToolCall>) -> usize {
    let before = calls.len();
    match value {
        Value::Object(map) => {
            if let Some(envelope) = map.get("tool_calls").and_then(Value::as_array) {
                for item in envelope {
                    if calls.len() >= MAX_INLINE_CALLS {
                        break;
                    }
                    push_call(item, known, calls);
                }
            } else {
                push_call(value, known, calls);
            }
        }
        Value::Array(items) => {
            for item in items {
                if calls.len() >= MAX_INLINE_CALLS {
                    break;
                }
                push_call(item, known, calls);
            }
        }
        _ => {}
    }
    calls.len() - before
}

fn push_call(value: &Value, known: &[&str], calls: &mut Vec<ToolCall>) {
    // `{"type": "function", "function": {"name": …, "arguments": …}}` and the
    // flat `{"name": …, "arguments": …}` are both produced by local models.
    let target = value.get("function").filter(|inner| inner.is_object());
    let target = target.unwrap_or(value);

    let Some(name) = target.get("name").and_then(Value::as_str) else {
        return;
    };
    if !known.contains(&name) {
        return;
    }
    let arguments = ["arguments", "parameters", "input"]
        .iter()
        .find_map(|key| target.get(*key))
        .map_or_else(String::new, |value| match value {
            Value::String(raw) => raw.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        });

    if calls
        .iter()
        .any(|existing| existing.name == name && existing.arguments == arguments)
    {
        return;
    }
    calls.push(ToolCall::new(
        format!("inline-{}", calls.len() + 1),
        name,
        arguments,
    ));
}

/// Puts the sentence back in shape after the JSON was cut out of it.
fn tidy(text: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        // Cutting a call out of the middle of a sentence leaves runs of spaces.
        let trimmed = line.split_whitespace().collect::<Vec<_>>().join(" ");
        // A fence or a label that now wraps nothing.
        if trimmed.is_empty() || trimmed == "```" || trimmed == "```json" {
            if lines.last().is_some_and(|last| last.is_empty()) {
                continue;
            }
            lines.push(String::new());
            continue;
        }
        lines.push(trimmed);
    }
    while lines.first().is_some_and(|line| line.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let joined = lines.join("\n");
    joined
        .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ':' | ',' | ';' | '-' | '—'))
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOOLS: &[&str] = &["http_request", "worker_shell", "record_finding"];

    #[test]
    fn a_call_pasted_after_a_sentence_is_rescued() {
        let content = "Let's start by checking the index page of the target. \
                       {\"name\": \"http_request\", \"arguments\": {\"target\": \"http://192.168.100.1/\", \
                       \"method\": \"GET\", \"rationale\": \"read the landing page\"}}";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 1);
        assert_eq!(rescued.calls[0].name, "http_request");
        let arguments = rescued.calls[0].arguments_json().expect("object");
        assert_eq!(arguments["target"], "http://192.168.100.1/");
        assert_eq!(arguments["method"], "GET");
        assert_eq!(
            rescued.prose,
            "Let's start by checking the index page of the target."
        );
        assert!(!rescued.prose.contains('{'));
    }

    #[test]
    fn a_qwen_style_tagged_call_is_rescued() {
        let content = "I will enumerate the web root.\n\
                       <tool_call>\n{\"name\": \"http_request\", \"arguments\": {\"target\": \"http://10.0.0.5/\"}}\n</tool_call>";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 1);
        assert_eq!(rescued.calls[0].name, "http_request");
        assert_eq!(rescued.prose, "I will enumerate the web root.");
    }

    #[test]
    fn a_fenced_envelope_is_rescued_and_the_fence_disappears() {
        let content = "Next step:\n```json\n{\"tool_calls\": [{\"type\": \"function\", \
                       \"function\": {\"name\": \"record_finding\", \"arguments\": \"{\\\"title\\\": \\\"x\\\"}\"}}]}\n```";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 1);
        assert_eq!(rescued.calls[0].name, "record_finding");
        assert_eq!(rescued.calls[0].arguments, "{\"title\": \"x\"}");
        assert_eq!(rescued.prose, "Next step");
    }

    #[test]
    fn a_name_outside_the_tool_list_is_left_as_text() {
        let content = "Use {\"name\": \"shell\", \"arguments\": {\"argv\": [\"id\"]}} to escalate.";
        let rescued = rescue(content, TOOLS);

        assert!(rescued.calls.is_empty());
        assert!(rescued.prose.contains("shell"));
    }

    #[test]
    fn a_json_body_quoted_from_a_page_is_not_a_call() {
        let content = "The page returned {\"name\": \"user\", \"arguments\": null} for the form.";
        let rescued = rescue(content, TOOLS);

        assert!(rescued.calls.is_empty());
        assert_eq!(rescued.prose, content);
    }

    #[test]
    fn braces_inside_strings_do_not_break_the_scan() {
        let content =
            "Calling {\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/}\", \
                       \"rationale\": \"a } in the url\"}}";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 1);
        let arguments = rescued.calls[0].arguments_json().expect("object");
        assert_eq!(arguments["target"], "http://x/}");
    }

    #[test]
    fn the_same_call_smuggled_twice_is_kept_once() {
        let content = "{\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/\"}} \
                       {\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/\"}}";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 1);
    }

    #[test]
    fn two_calls_on_one_line_are_both_rescued_without_shifting() {
        let content = "Start {\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/a\"}} \
                       then {\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/b\"}} now";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 2);
        let targets: Vec<String> = rescued
            .calls
            .iter()
            .map(|call| {
                call.arguments_json().expect("object")["target"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(targets, ["http://x/a", "http://x/b"]);
        assert_eq!(rescued.prose, "Start then now");
    }

    #[test]
    fn several_tagged_blocks_are_all_rescued() {
        let content = "<tool_call>{\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/1\"}}</tool_call> \
                       and <tool_call>{\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/2\"}}</tool_call>";
        let rescued = rescue(content, TOOLS);

        assert_eq!(rescued.calls.len(), 2);
        assert_eq!(rescued.prose, "and");
    }

    #[test]
    fn a_flood_of_calls_is_capped() {
        let content = (1..=20)
            .map(|index| {
                format!("{{\"name\": \"http_request\", \"arguments\": {{\"target\": \"http://x/{index}\"}}}}")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let rescued = rescue(&content, TOOLS);

        assert_eq!(rescued.calls.len(), MAX_INLINE_CALLS);
    }

    #[test]
    fn prose_without_json_is_returned_unchanged() {
        let rescued = rescue("  nothing to call here  ", TOOLS);
        assert!(rescued.calls.is_empty());
        assert_eq!(rescued.prose, "nothing to call here");
    }

    #[test]
    fn truncated_json_is_not_mistaken_for_a_call() {
        let content = "{\"name\": \"http_request\", \"arguments\": {\"target\": \"http://x/";
        let rescued = rescue(content, TOOLS);
        assert!(rescued.calls.is_empty());
    }
}
