//! Deterministic extraction, for when no model is available.
//!
//! It understands two shapes that cover the v0.3 tool set: an HTTP response
//! (status line, headers, HTML links, forms) and a port scan listing. Anything
//! else is reported as unrecognised rather than guessed at.

use aegis_core::Target;

use super::{RawEndpoint, RawExtraction, RawService, ToolOutput};

/// Markers that deserve a mention in `anomalies`.
const SIGNALS: &[(&str, &str)] = &[
    ("Index of /", "directory listing exposed"),
    ("phpinfo()", "phpinfo page exposed"),
    ("SQL syntax", "database error leaked to the client"),
    ("Warning: mysql_", "PHP database warning leaked"),
    ("root:x:0:0", "passwd-style file content in the response"),
    ("server-status", "server status page referenced"),
    ("adminer", "adminer login page referenced"),
    ("/.git/", "version control directory referenced"),
    ("stack trace", "stack trace leaked to the client"),
];

pub fn extract(output: &ToolOutput, text: &str, rejected: &mut Vec<String>) -> RawExtraction {
    let mut extraction = RawExtraction::default();
    let target = Target::parse(&output.target).ok();

    let host = target
        .as_ref()
        .map(|target| target.host.to_string())
        .unwrap_or_else(|| output.target.clone());
    let port = output
        .status
        .map(|_| target.as_ref().map(Target::effective_port));
    let port = port.flatten();

    if text.trim_start().starts_with("HTTP/") {
        extraction.hosts.push(host.clone());
        parse_http(&host, port, text, &mut extraction, rejected);
    } else if let Some(services) = parse_port_listing(&host, text) {
        extraction.hosts.push(host.clone());
        extraction.services = services;
    } else {
        rejected.push("unrecognised_output: no HTTP response or port listing".to_owned());
    }

    for (needle, description) in SIGNALS {
        if text
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
        {
            extraction.anomalies.push((*description).to_owned());
        }
    }

    extraction
}

fn parse_http(
    host: &str,
    port: Option<u16>,
    text: &str,
    extraction: &mut RawExtraction,
    rejected: &mut Vec<String>,
) {
    let mut lines = text.split('\n');
    if let Some(status_line) = lines.next() {
        if let Some(summary) = status_line.split_whitespace().nth(1) {
            extraction.summary = format!("HTTP {summary}");
        }
    }

    let mut body_start = 0;
    for line in text.split_inclusive('\n') {
        body_start += line.len();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "server" | "x-powered-by" | "x-generator" => {
                    extraction.technologies.push(value.to_owned());
                }
                "content-type" => {
                    if let Some(mime) = value.split(';').next() {
                        extraction.technologies.push(mime.trim().to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    let body = text.get(body_start..).unwrap_or_default();

    if let Some(title) = between(body, "<title>", "</title>") {
        let title = title.trim();
        if !title.is_empty() {
            extraction.summary = title.chars().take(200).collect();
        }
    }

    for (attribute, method) in [("href", "GET"), ("src", "GET"), ("action", "POST")] {
        for value in attribute_values(body, attribute) {
            if value.starts_with('/') {
                push_endpoint(extraction, host, port, method, &value);
            } else if value.starts_with("http://") || value.starts_with("https://") {
                match Target::parse(&value) {
                    Ok(link) if link.host.to_string() == host => {
                        let path = link.path.clone().unwrap_or_else(|| "/".to_owned());
                        push_endpoint(extraction, host, link.port.or(port), method, &path);
                    }
                    Ok(link) => rejected.push(format!(
                        "cross_origin_link: `{}` points outside the observed host",
                        link.host
                    )),
                    Err(_) => rejected.push(format!("link `{value}`: not a valid target")),
                }
            }
        }
    }
}

fn push_endpoint(
    extraction: &mut RawExtraction,
    host: &str,
    port: Option<u16>,
    method: &str,
    path: &str,
) {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    if extraction
        .endpoints
        .iter()
        .any(|existing| existing.path == path && existing.method == method)
    {
        return;
    }
    extraction.endpoints.push(RawEndpoint {
        host: host.to_owned(),
        port,
        method: method.to_owned(),
        path: path.to_owned(),
        status: None,
    });
}

fn parse_port_listing(host: &str, text: &str) -> Option<Vec<RawService>> {
    let mut services = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(port_proto) = parts.next() else {
            continue;
        };
        let Some((port, protocol)) = port_proto.split_once('/') else {
            continue;
        };
        if !matches!(protocol, "tcp" | "udp") {
            continue;
        }
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let state = parts.next().unwrap_or_default();
        if state != "open" {
            continue;
        }
        let service = parts.next().map(|value| value.to_ascii_lowercase());
        services.push(RawService {
            host: host.to_owned(),
            port,
            protocol: protocol.to_owned(),
            service,
        });
    }
    (!services.is_empty()).then_some(services)
}

fn between<'a>(haystack: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = haystack.find(start)? + start.len();
    let rest = &haystack[from..];
    let to = rest.find(end)?;
    Some(&rest[..to])
}

fn attribute_values(body: &str, attribute: &str) -> Vec<String> {
    let mut values = Vec::new();
    let needle = format!("{attribute}=\"");
    let mut cursor = 0;
    while let Some(found) = body[cursor..].find(&needle) {
        let start = cursor + found + needle.len();
        let Some(end) = body[start..].find('"') else {
            break;
        };
        values.push(body[start..start + end].to_owned());
        cursor = start + end;
    }
    values
}
