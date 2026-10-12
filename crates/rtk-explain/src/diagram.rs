//! Local Mermaid source from the already filtered report. No renderer or network client.
use crate::{Error, explain::ExplainReport};
use serde_json::Value;

// Leave room for the final omission notice below Mermaid's default 500 edges / 50,000 chars.
const MAX_NODES: usize = 450;
const MAX_SOURCE_BYTES: usize = 48_000;
const MAX_LABEL_CHARS: usize = 256;

/// Emit a deterministic metadata tree. Edges mean containment, never inferred causation.
/// Object keys have a stable order; arrays retain the trace's recorded event order. Every
/// label is quoted and Mermaid-escaped, including labels derived from untrusted display text.
pub fn mermaid(report: &ExplainReport) -> Result<String, Error> {
    let value = serde_json::to_value(report).map_err(|_| Error(rtk_types::Outcome::Malformed))?;
    metadata_mermaid(&value)
}

/// Render an executor's already authorized API metadata with the same local escaping and
/// output bounds as the tier-1 report. The caller must never supply content or credentials.
pub fn metadata_mermaid(value: &Value) -> Result<String, Error> {
    let mut output = String::from("flowchart TD\n");
    let mut next = 0;
    if !node(
        &mut output,
        &mut next,
        None,
        "explanation (edges contain metadata)",
        value,
    ) {
        output.push_str(&format!(
            "  n{next}[\"Additional metadata omitted - see full JSON report\"]\n  n0 --- n{next}\n"
        ));
    }
    Ok(output)
}

fn node(
    out: &mut String,
    next: &mut usize,
    parent: Option<usize>,
    key: &str,
    value: &Value,
) -> bool {
    if *next >= MAX_NODES {
        return false;
    }
    let id = *next;
    let label = match value {
        Value::Object(_) | Value::Array(_) => key.to_owned(),
        Value::String(s) => format!("{key}: {s}"),
        other => format!("{key}: {other}"),
    };
    let mut source = format!("  n{id}[\"{}\"]\n", escape(&label));
    if let Some(parent) = parent {
        source.push_str(&format!("  n{parent} --- n{id}\n"));
    }
    if out.len() + source.len() > MAX_SOURCE_BYTES {
        return false;
    }
    out.push_str(&source);
    *next += 1;
    match value {
        Value::Object(fields) => {
            // Sort explicitly even if a downstream serde_json feature enables preserve_order.
            let fields: std::collections::BTreeMap<_, _> = fields.iter().collect();
            for (key, value) in fields {
                if !node(out, next, Some(id), key, value) {
                    return false;
                }
            }
        }
        // Byte-array identifiers stay compact, instead of becoming dozens of numeric nodes.
        Value::Array(values) if values.iter().all(Value::is_number) && !values.is_empty() => {
            let text = Value::Array(values.clone()).to_string();
            return node(out, next, Some(id), "value", &Value::String(text));
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                if !node(out, next, Some(id), &index.to_string(), value) {
                    return false;
                }
            }
        }
        _ => {}
    }
    true
}
fn escape(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars();
    for ch in chars.by_ref().take(MAX_LABEL_CHARS) {
        if ch.is_ascii_alphanumeric() || ch == ' ' || ch == '_' || ch == '-' || ch == '.' {
            result.push(ch);
        } else {
            // Mermaid's decimal entity syntax. Escaping '#' itself also prevents a display
            // field from injecting a pre-encoded quote; HTML and directives cannot escape.
            result.push_str(&format!("#{};", u32::from(ch)));
        }
    }
    if chars.next().is_some() {
        result.push_str(" ... truncated");
    }
    result
}
