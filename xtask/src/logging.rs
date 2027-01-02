//! Source and release gates for architecture §3.1 rule 7 and PRD §§9.3, 16.2d.
//! Token trees include inactive platform branches and the insides of macro invocations.
use proc_macro2::{TokenStream, TokenTree};
use std::{fs, path::Path};

#[derive(Default, Debug)]
pub struct Inventory {
    pub foreign: Vec<usize>,
    pub notes: Vec<usize>,
    pub internal: Vec<usize>,
    pub detail: Vec<usize>,
    pub setups: Vec<usize>,
}

pub fn inventory(source: &str) -> Result<Inventory, String> {
    fn visit(tokens: TokenStream, found: &mut Inventory) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        for (i, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Group(group) => visit(group.stream(), found),
                TokenTree::Ident(name) => {
                    let at = name.span().start().line;
                    let next =
                        |ch| matches!(tokens.get(i+1),Some(TokenTree::Punct(p)) if p.as_char()==ch);
                    // The `!` in `event != other` is also a punctuation token.
                    let invocation =
                        next('!') && matches!(tokens.get(i + 2), Some(TokenTree::Group(_)));
                    match name.to_string().as_str() {
                        "tracing_subscriber"
                        | "env_logger"
                        | "set_global_default"
                        | "set_default_dispatch"
                        | "set_logger"
                        | "set_boxed_logger"
                        | "set_dispatcher"
                        | "set_global_subscriber" => found.setups.push(at),
                        "note" if invocation => found.notes.push(at),
                        "development_detail" => found.detail.push(at),
                        "__write_note" => found.internal.push(at),
                        "tracing"
                            if next(':')
                                || matches!(tokens.get(i.wrapping_sub(1)),Some(TokenTree::Ident(id)) if id=="use"||id=="crate") =>
                        {
                            found.foreign.push(at)
                        }
                        "info" | "error" | "warn" | "debug" | "trace" | "event" | "span"
                        | "info_span" | "debug_span" | "trace_span" | "error_span"
                        | "warn_span" | "log"
                            if invocation
                                && !matches!(tokens.get(i.wrapping_sub(3)),Some(TokenTree::Ident(id)) if id=="tracing") =>
                        {
                            found.foreign.push(at)
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
    let mut found = Inventory::default();
    let tokens = source.parse::<TokenStream>().map_err(|e| e.to_string())?;
    visit(tokens, &mut found);
    Ok(found)
}

pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut pending = vec![root.join("crates")];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_dir() {
                if dir == root.join("crates") {
                    pending.push(path.join("src"));
                } else {
                    pending.push(path);
                }
                continue;
            }
            if !kind.is_file() || path.extension().is_none_or(|s| s != "rs") {
                continue;
            }
            let name = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let source = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let found = inventory(&source).map_err(|error| format!("{name}: {error}"))?;
            // The macro owns the literal/field grammar. Calling its expansion
            // directly would admit arbitrary static strings.
            if !matches!(
                name.as_str(),
                "crates/rtk-env/src/log/fields.rs" | "crates/rtk-env/src/log/mod.rs"
            ) {
                for line in found.internal {
                    problems.push(format!("{name}:{line}: use note! for literal diagnostics"));
                }
            }
            for line in found.detail {
                if name != "crates/rtk-env/src/log/fields.rs" {
                    println!("{name}:{line}: development_detail");
                    if name.starts_with("crates/rtk-custodian/")
                        || name.starts_with("crates/rtk-crypto/")
                    {
                        problems.push(format!("{name}:{line}: typed errors only"));
                    }
                }
            }
            for line in found.setups {
                problems.push(format!("{name}:{line}: private diagnostics only"));
            }
            for line in found.foreign {
                problems.push(format!("{name}:{line}: use note! of rtk-env"));
            }
        }
    }
    Ok(problems)
}

/// The notice is emitted at every development startup. Inspect the bytes that will ship,
/// even when the staging directory came from a different build.
pub fn release_binary(bytes: &[u8]) -> Result<(), String> {
    const MARK: &[u8] = b"RTK DEV-LOGS:";
    if bytes.windows(MARK.len()).any(|window| window == MARK) {
        Err("cannot package dev-logs".into())
    } else {
        Ok(())
    }
}
