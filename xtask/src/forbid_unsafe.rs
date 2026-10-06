//! `#![forbid(unsafe_code)]` in every first-party crate except `rtk-ffi` (PRD §22.8,
//! docs/ARCHITECTURE.md §3.1 rule 1).
//!
//! Two checks: each package's `lib.rs` and `main.rs` crate roots open with the attribute, and
//! each package inherits the workspace lints (`[lints] workspace = true`, which forbid
//! `unsafe_code`), so every other target — `src/bin/*.rs`, tests, examples — is covered too.

use std::path::Path;

use crate::workspace::Package;

/// The one crate allowed `unsafe` (the C ABI; it has its own `[lints]` table).
pub const EXEMPT: &str = "rtk-ffi";

/// Every violation among workspace `packages`, as human-readable lines.
pub fn check(packages: &[Package]) -> Vec<String> {
    let mut violations = Vec::new();
    for package in packages.iter().filter(|p| p.name != EXEMPT) {
        for root in &package.roots {
            let file_name = root.file_name().and_then(|n| n.to_str());
            if !matches!(file_name, Some("lib.rs" | "main.rs")) {
                continue;
            }
            match std::fs::read_to_string(root) {
                Ok(source) if root_forbids_unsafe(&source) => {}
                Ok(_) => violations.push(format!(
                    "{}: crate root does not open with #![forbid(unsafe_code)]",
                    root.display()
                )),
                Err(e) => violations.push(format!("{}: unreadable: {e}", root.display())),
            }
        }
        if let Err(problem) = inherits_workspace_lints(&package.manifest_path) {
            violations.push(format!("{}: {problem}", package.manifest_path.display()));
        }
    }
    violations
}

/// Whether the crate-root `source` carries `#![forbid(unsafe_code)]` among its leading inner
/// attributes (after any comments and doc comments, before the first item).
pub fn root_forbids_unsafe(source: &str) -> bool {
    let mut rest = source.strip_prefix('\u{feff}').unwrap_or(source);
    loop {
        rest = rest.trim_start();
        if rest.starts_with("//") || (rest.starts_with("#!") && !rest.starts_with("#![")) {
            // Line comment, doc comment, or shebang.
            rest = rest.split_once('\n').map_or("", |(_, tail)| tail);
        } else if let Some(tail) = rest.strip_prefix("/*") {
            rest = tail.split_once("*/").map_or("", |(_, tail)| tail);
        } else if let Some(tail) = rest.strip_prefix("#![") {
            let Some(end) = closing_bracket(tail) else {
                return false;
            };
            let attr: String = tail[..end].chars().filter(|c| !c.is_whitespace()).collect();
            if is_forbid_unsafe(&attr) {
                return true;
            }
            rest = &tail[end + 1..];
        } else {
            return false;
        }
    }
}

/// `forbid(unsafe_code)` or `forbid(…, unsafe_code, …)`, whitespace removed.
fn is_forbid_unsafe(attr: &str) -> bool {
    attr.strip_prefix("forbid(")
        .and_then(|a| a.strip_suffix(')'))
        .is_some_and(|lints| lints.split(',').any(|lint| lint == "unsafe_code"))
}

/// Byte index of the `]` closing an attribute whose `#![` was just consumed, skipping string
/// literals.
fn closing_bracket(s: &str) -> Option<usize> {
    let mut depth = 1usize;
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            '"' => {
                while let Some((_, c)) = chars.next() {
                    match c {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn inherits_workspace_lints(manifest: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(manifest).map_err(|e| format!("unreadable: {e}"))?;
    let table: toml::Table = text.parse().map_err(|e| format!("invalid TOML: {e}"))?;
    let inherits = table
        .get("lints")
        .and_then(|lints| lints.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true);
    if inherits {
        Ok(())
    } else {
        Err("does not inherit the workspace lints ([lints] workspace = true)".to_owned())
    }
}
