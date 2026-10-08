//! No secret-shaped literal in any tracked file (PRD §22.8: secret values never enter source,
//! logs or artifacts).
//!
//! Hosted secret scanners treat these formats as live credentials, so even a fabricated canary
//! or a published test vector in one of them raises an alert. Tests that need such a value
//! assemble it at run time (for example `["gh", "p_", body].concat()`), and notes split the
//! prefix from the body.

use std::path::Path;
use std::process::Command;

/// Credential formats: the prefix, the shortest body that counts, and whether the body is
/// upper-case alphanumeric only (cloud access-key IDs) rather than the token alphabet.
const TOKEN_FORMATS: &[(&str, usize, bool)] = &[
    ("ghp_", 20, false),
    ("gho_", 20, false),
    ("ghu_", 20, false),
    ("ghs_", 20, false),
    ("ghr_", 20, false),
    ("github_pat_", 20, false),
    ("AKIA", 16, true),
    ("ASIA", 16, true),
    ("AIza", 35, false),
    ("xoxa-", 10, false),
    ("xoxb-", 10, false),
    ("xoxp-", 10, false),
    ("xoxs-", 10, false),
    ("sk_live_", 16, false),
    ("sk-ant-", 20, false),
    ("whsec_", 16, false),
    ("whsk_", 16, false),
    ("whpk_", 16, false),
    ("glpat-", 20, false),
    ("npm_", 36, false),
    ("pypi-", 50, false),
];

/// A PEM armor header opens with this; it names a private key when one of
/// [`PEM_PRIVATE_LABELS`] follows on the same line. The two halves are kept apart so this file
/// holds no header itself.
const PEM_OPEN: &str = "-----BEGIN ";
const PEM_PRIVATE_LABELS: &[&str] = &["PRIVATE KEY-----", "PRIVATE KEY BLOCK-----"];

/// Every secret-shaped literal in the tracked files under `root`, as `path:line: kind` lines.
pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git ls-files: {e}"))?;
    if !output.status.success() {
        return Err("git ls-files failed".to_owned());
    }
    let mut violations = Vec::new();
    for name in output.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let relative = String::from_utf8_lossy(name);
        let bytes = match std::fs::read(root.join(path_from_git(name))) {
            Ok(bytes) => bytes,
            // A tracked file deleted in the working tree has nothing to scan.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{relative}: unreadable: {e}")),
        };
        // Binary and large files are scanned too: a token inside them is just as exposed.
        let text = String::from_utf8_lossy(&bytes);
        for (line, kind) in scan(&text) {
            violations.push(format!("{relative}:{line}: {kind}"));
        }
    }
    Ok(violations)
}

/// The 1-based line number and kind of every secret-shaped literal in `text`.
pub fn scan(text: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        for (prefix, min_body, upper_only) in TOKEN_FORMATS {
            if has_token(line, prefix, *min_body, *upper_only) {
                found.push((index + 1, *prefix));
            }
        }
        if has_private_key_header(line) {
            found.push((index + 1, "PEM private key"));
        }
    }
    found
}

fn has_token(line: &str, prefix: &str, min_body: usize, upper_only: bool) -> bool {
    line.match_indices(prefix).any(|(start, _)| {
        let at_boundary = line[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let body = line[start + prefix.len()..]
            .chars()
            .take_while(|c| {
                if upper_only {
                    c.is_ascii_uppercase() || c.is_ascii_digit()
                } else {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '=')
                }
            })
            .count();
        at_boundary && body >= min_body
    })
}

/// A private-key armor header anywhere on the line, with or without key material after it:
/// scanners flag the header itself, and a key may sit in a raw or escaped string.
fn has_private_key_header(line: &str) -> bool {
    line.match_indices(PEM_OPEN).any(|(start, _)| {
        let rest = &line[start + PEM_OPEN.len()..];
        PEM_PRIVATE_LABELS.iter().any(|label| {
            rest.find(label)
                .is_some_and(|at| is_armor_words(&rest[..at]))
        })
    })
}

/// The words between the armor marker and its label (`RSA `, `OPENSSH `, `ENCRYPTED `, ...):
/// upper-case ASCII and spaces only, so a literal split across a string boundary is not a header.
fn is_armor_words(between: &str) -> bool {
    between.chars().all(|c| c.is_ascii_uppercase() || c == ' ')
}

/// The path git printed, as raw bytes where the platform allows, so a non-UTF-8 file name is
/// opened as itself rather than as a lossy look-alike that reads as missing.
#[cfg(unix)]
fn path_from_git(name: &[u8]) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::path::PathBuf::from(std::ffi::OsStr::from_bytes(name))
}

#[cfg(not(unix))]
fn path_from_git(name: &[u8]) -> std::path::PathBuf {
    std::path::PathBuf::from(String::from_utf8_lossy(name).into_owned())
}
