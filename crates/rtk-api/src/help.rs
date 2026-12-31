//! What somebody whose arguments did not fit is told: which one, and what goes there instead.
//! Every surface says the same (PRD §17.5), so a person at the command line, a tool call and a
//! plain HTTP request can all be corrected from the answer alone.
use crate::{OperationId, OperationSpec};
use serde_json::Value;

impl OperationSpec {
    /// The argument at fault in `arguments`, where it can be told, and what this operation takes.
    /// Names of fields only: the values given may be private.
    pub fn argument_help(&self, arguments: &[u8]) -> String {
        let takes = self.expected_arguments();
        if serde_json::from_slice::<serde::de::IgnoredAny>(arguments).is_err() {
            return format!("This is not valid JSON. {takes}");
        }
        match self.invalid_argument_path(arguments) {
            Some(path) => format!("Check the argument at {path:?} (JSON Pointer). {takes}"),
            None => takes,
        }
    }

    /// The JSON object this operation takes: what has to be there, with its kind, and the names
    /// of what may be.
    pub fn expected_arguments(&self) -> String {
        let schema = self.request_schema();
        let empty = Vec::new();
        let required: Vec<&str> = schema["required"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let Some(properties) = schema["properties"].as_object() else {
            return match variants(&schema) {
                Some(names) => format!("`{}` takes one of: {names}.", self.id),
                None => format!("`{}` takes a JSON object.", self.id),
            };
        };
        if properties.is_empty() {
            return format!("`{}` takes an empty JSON object, `{{}}`.", self.id);
        }
        let mut text = if required.is_empty() {
            format!("`{}` takes a JSON object, which may be empty", self.id)
        } else {
            let needed: Vec<_> = required
                .iter()
                .map(|name| match kind(&properties[*name], &schema["$defs"], 0) {
                    Some(kind) => format!("`{name}` ({kind})"),
                    None => format!("`{name}`"),
                })
                .collect();
            format!(
                "`{}` takes a JSON object with {}",
                self.id,
                needed.join(", ")
            )
        };
        let optional: Vec<_> = properties
            .keys()
            .filter(|name| !required.contains(&name.as_str()))
            .map(|name| format!("`{name}`"))
            .collect();
        if !optional.is_empty() {
            text += &format!("; it may also have {}", optional.join(", "));
        }
        text.push('.');
        text.push_str(match self.id {
            OperationId::RequestSubmit => {
                " `args` is what the registered operation named in `operation` takes."
            }
            OperationId::Result => {
                " `result.status` is a result such as \"completed\", and `generation` the integer that claim returned."
            }
            _ => "",
        });
        text
    }
}

/// The alternatives of a request that is one of several, by the value that tells them apart.
fn variants(schema: &Value) -> Option<String> {
    let names: Vec<_> = schema["oneOf"]
        .as_array()
        .or_else(|| schema["anyOf"].as_array())?
        .iter()
        .filter_map(|variant| {
            variant["properties"]
                .as_object()?
                .iter()
                .find_map(|(field, value)| {
                    Some(format!("`{{\"{field}\":{}, …}}`", value.get("const")?))
                })
        })
        .collect();
    (!names.is_empty()).then(|| names.join(", "))
}

/// What belongs in a field, in a few words.
fn kind(schema: &Value, definitions: &Value, depth: u8) -> Option<String> {
    if depth > 4 {
        return None;
    }
    if let Some(name) = schema["$ref"]
        .as_str()
        .and_then(|target| target.rsplit('/').next())
    {
        return match name {
            "Timestamp" => Some("Unix time in milliseconds".into()),
            "DurationMs" => Some("milliseconds".into()),
            _ => kind(&definitions[name], definitions, depth + 1),
        };
    }
    if let Some(options) = schema["anyOf"].as_array() {
        // Optional in the usual way: one kind, or null.
        let mut given = options.iter().filter(|option| option["type"] != "null");
        let first = given.next()?;
        return match given.next() {
            None => kind(first, definitions, depth + 1),
            Some(_) => None,
        };
    }
    if let Some(values) = schema["enum"]
        .as_array()
        .filter(|values| values.len() <= 12)
    {
        let values: Vec<_> = values.iter().filter_map(Value::as_str).collect();
        return Some(format!("one of {}", values.join(", ")));
    }
    if let Some(names) = variants(schema) {
        // The names alone: an object with many forms is what --schema and the contract are for.
        return (names.len() <= 200).then(|| format!("one of {names}"));
    }
    match schema["type"].as_str()? {
        "integer" => Some(
            match (schema["minimum"].as_u64(), schema["maximum"].as_u64()) {
                (Some(least), Some(most)) if most <= 1 << 32 => {
                    format!("integer from {least} to {most}")
                }
                _ => "integer".into(),
            },
        ),
        "string" => Some(
            match schema["pattern"]
                .as_str()
                .and_then(|pattern| pattern.strip_prefix('^'))
                .and_then(|pattern| pattern.split_once(':'))
            {
                Some((prefix, _))
                    if prefix.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') =>
                {
                    format!("text beginning `{prefix}:`")
                }
                _ => "text".into(),
            },
        ),
        "boolean" => Some("true or false".into()),
        "array" => Some(match kind(&schema["items"], definitions, depth + 1) {
            Some(item) => format!("list; each entry {item}"),
            None => "list".into(),
        }),
        "object" => {
            let fields: Vec<_> = schema["required"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            Some(format!("object with {}", fields.join(", ")))
        }
        _ => None,
    }
}
