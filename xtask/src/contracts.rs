//! Keep each operation's JSON capability stable (PRD §23.4) across a merge.

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const GOLDEN: &str = "crates/rtk-api/tests/golden/openapi.json";

pub fn check(root: &Path, base: &str) -> Result<Vec<String>, String> {
    let old = crate::supply::run(Command::new("git").current_dir(root).args([
        "show",
        "--no-textconv",
        "--end-of-options",
        &format!("{base}^{{commit}}:{GOLDEN}"),
    ]))?;
    let now = std::fs::read(root.join(GOLDEN)).map_err(|e| format!("{GOLDEN}: {e}"))?;
    let parse = |bytes: &[u8], source: &str| {
        serde_json::from_slice(bytes).map_err(|e| format!("{source}:{GOLDEN}: {e}"))
    };
    compare(parse(&old.stdout, base)?, parse(&now, "worktree")?)
}

fn strip_docs(value: &mut Value) {
    match value {
        Value::Object(map) => {
            // A property named "description" has a schema, not a string annotation.
            map.retain(|key, v| key != "description" || !v.is_string());
            map.values_mut().for_each(strip_docs);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_docs),
        _ => {}
    }
}

// Keep the root and every reachable definition once, including through cycles.
fn collect<'a>(
    doc: &'a Value,
    value: &'a Value,
    refs: &mut BTreeMap<&'a str, &'a Value>,
) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                let target = reference
                    .strip_prefix('#')
                    .and_then(|p| doc.pointer(p))
                    .ok_or_else(|| format!("unresolved schema {reference}"))?;
                if refs.insert(reference, target).is_none() {
                    collect(doc, target, refs)?;
                }
            }
            for (key, child) in map {
                // Reply::Reported uses the declared families below. Every other
                // Outcome reference (including one in result) is ordinary data.
                if key == "outcome"
                    && value["status"]["const"] == "reported"
                    && child["$ref"] == "#/components/schemas/Outcome"
                {
                    continue;
                }
                collect(doc, child, refs)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                collect(doc, child, refs)?;
            }
        }
        _ => {}
    }
    Ok(())
}

struct Contract<'a> {
    revision: u64,
    request: BTreeMap<&'a str, &'a Value>,
    response: BTreeMap<&'a str, &'a Value>,
    outcomes: (&'a [Value], Value),
}

// rtk-api::outcomes::schema emits exact strings and anchored patterns.
// Both start with the family name followed by an optional colon and detail.
fn declared_outcomes<'a>(doc: &Value, families: &'a [Value]) -> (&'a [Value], Value) {
    let declared = |text: &str| {
        let name = text
            .trim_start_matches('^')
            .split(':')
            .next()
            .unwrap_or_default();
        families.iter().any(|family| family == name)
    };
    let mut details = doc["components"]["schemas"]["Outcome"].clone();
    if let Some(variants) = details.get_mut("anyOf").and_then(Value::as_array_mut) {
        variants.retain_mut(|variant| {
            if let Some(values) = variant.get_mut("enum").and_then(Value::as_array_mut) {
                values.retain(|v| v.as_str().is_none_or(declared));
            }
            variant["pattern"].as_str().is_none_or(declared)
        });
    }
    (families, details)
}

fn operations(doc: &Value) -> Result<BTreeMap<&str, Contract<'_>>, String> {
    let mut ops = BTreeMap::new();
    for path in doc["paths"].as_object().ok_or("missing paths")?.values() {
        let Some(post) = path.get("post") else {
            continue;
        };
        let id = post["operationId"].as_str().ok_or("missing operationId")?;
        let revision = post["x-rtk-json-capability"]
            .as_str()
            .and_then(|s| s.strip_prefix(&format!("cli.json.{id}/")))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("{id}: invalid revision"))?;
        let schema = |pointer: &str| {
            let root = post
                .pointer(pointer)
                .ok_or_else(|| format!("{id}: missing {pointer}"))?;
            let mut refs = BTreeMap::from([("", root)]);
            collect(doc, root, &mut refs)?;
            Ok::<_, String>(refs)
        };
        let contract = Contract {
            revision,
            request: schema("/requestBody/content")?,
            response: schema("/responses/200/content")?,
            outcomes: declared_outcomes(
                doc,
                post["x-rtk-outcome-families"]
                    .as_array()
                    .ok_or_else(|| format!("{id}: missing outcomes"))?,
            ),
        };
        if ops.insert(id, contract).is_some() {
            return Err(format!("{id}: duplicate operation"));
        }
    }
    if ops.is_empty() {
        return Err("no operations in OpenAPI document".into());
    }
    Ok(ops)
}

pub fn compare(mut old: Value, mut now: Value) -> Result<Vec<String>, String> {
    strip_docs(&mut old);
    strip_docs(&mut now);
    let current = operations(&now)?;
    let mut problems = Vec::new();
    for (id, before) in operations(&old)? {
        let Some(after) = current.get(id) else {
            problems.push(format!("{id}: operation removed"));
            continue;
        };
        let revision = before.revision;
        if after.revision < revision {
            problems.push(format!(
                "{id}: revision decreased from {revision} to {}",
                after.revision
            ));
        } else if after.revision == revision {
            let mut changed = Vec::new();
            if before.request != after.request {
                changed.push("request");
            }
            if before.response != after.response {
                changed.push("response");
            }
            if before.outcomes != after.outcomes {
                changed.push("outcomes");
            }
            if !changed.is_empty() {
                problems.push(format!(
                    "{id}: {} changed at revision {revision}, raise the revision",
                    changed.join(", ")
                ));
            }
        }
    }
    Ok(problems)
}
