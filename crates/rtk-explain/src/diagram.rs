//! Local Mermaid source from the already filtered report. No renderer or network client.
use crate::{Error, explain::ExplainReport};
use serde_json::Value;

/// Emit a deterministic metadata tree. Edges mean containment, never inferred causation.
/// Object keys have a stable order; arrays retain the trace's recorded event order. Every
/// label is quoted and Mermaid-escaped, including labels derived from untrusted display text.
pub fn mermaid(report: &ExplainReport) -> Result<String, Error> {
    let value = serde_json::to_value(report).map_err(|_| Error(rtk_types::Outcome::Malformed))?;
    let mut output = String::from("flowchart TD\n");
    let mut next = 0;
    node(
        &mut output,
        &mut next,
        None,
        "explanation (edges contain metadata)",
        &value,
    );
    Ok(output)
}

fn node(out: &mut String, next: &mut usize, parent: Option<usize>, key: &str, value: &Value) {
    let id = *next;
    *next += 1;
    let label = match value {
        Value::Object(_) | Value::Array(_) => key.to_owned(),
        Value::String(s) => format!("{key}: {s}"),
        other => format!("{key}: {other}"),
    };
    out.push_str(&format!("  n{id}[\"{}\"]\n", escape(&label)));
    if let Some(parent) = parent {
        out.push_str(&format!("  n{parent} --- n{id}\n"));
    }
    match value {
        Value::Object(fields) => {
            // Sort explicitly even if a downstream serde_json feature enables preserve_order.
            let fields: std::collections::BTreeMap<_, _> = fields.iter().collect();
            for (key, value) in fields {
                node(out, next, Some(id), key, value);
            }
        }
        // Byte-array identifiers stay compact, instead of becoming dozens of numeric nodes.
        Value::Array(values) if values.iter().all(Value::is_number) && !values.is_empty() => {
            let text = Value::Array(values.clone()).to_string();
            node(out, next, Some(id), "value", &Value::String(text));
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                node(out, next, Some(id), &index.to_string(), value);
            }
        }
        _ => {}
    }
}
fn escape(text: &str) -> String {
    let mut result = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == ' ' || ch == '_' || ch == '-' || ch == '.' {
            result.push(ch);
        } else {
            // Mermaid's decimal entity syntax. Escaping '#' itself also prevents a display
            // field from injecting a pre-encoded quote; HTML and directives cannot escape.
            result.push_str(&format!("#{};", u32::from(ch)));
        }
    }
    result
}
