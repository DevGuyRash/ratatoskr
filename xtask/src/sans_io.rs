//! §15.4/§22.8 source gate: decision code takes time and entropy as inputs.
//! This checks direct source (including inactive platform branches), not transitive effects
//! inside dependencies. In particular it does not certify rtk-crypto's dependency graph.

use crate::{tiers::TIERS, workspace::Package};
use proc_macro2::TokenTree;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::Visit;

/// Parse and check a Rust compilation unit. Syntax errors fail closed.
pub fn check_source(source: &str) -> Result<Vec<String>, String> {
    let file = syn::parse_file(source).map_err(|e| format!("cannot parse Rust source: {e}"))?;
    let mut check = Checker::default();
    check.visit_file(&file);
    Ok(check.problems.into_iter().collect())
}

/// Check production Rust source in all eight tier-1 crates.
pub fn check(packages: &[Package]) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    for package in packages
        .iter()
        .filter(|p| TIERS[1].1.contains(&p.name.as_str()))
    {
        let root = package
            .manifest_path
            .parent()
            .ok_or("manifest has no parent")?;
        scan_dir(&root.join("src"), &mut problems)?;
    }
    Ok(problems)
}

fn scan_dir(dir: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        let path = entry.path();
        if kind.is_symlink() {
            return Err(format!("source scan refuses symlink {}", path.display()));
        }
        if kind.is_dir() {
            scan_dir(&path, problems)?;
        } else if path.extension().is_some_and(|s| s == "rs") {
            let source = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for problem in check_source(&source).map_err(|e| format!("{}: {e}", path.display()))? {
                problems.push(format!("{}: {problem}", path.display()));
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Checker {
    aliases: BTreeMap<String, Vec<String>>,
    problems: BTreeSet<String>,
}

impl Checker {
    fn path(&mut self, mut parts: Vec<String>) {
        // Resolve import chains; cycles cannot make the checker loop.
        let mut seen = BTreeSet::new();
        while let Some(first) = parts.first() {
            // Also check the spelling before alias expansion: an absolute ::std path
            // must not be hidden by a local import that happens to be named std.
            self.resolved_path(&parts);
            if !seen.insert(first.clone()) {
                break;
            }
            let Some(alias) = self.aliases.get(first) else {
                break;
            };
            parts = alias
                .iter()
                .cloned()
                .chain(parts.into_iter().skip(1))
                .collect();
        }
        self.resolved_path(&parts);
    }

    fn resolved_path(&mut self, parts: &[String]) {
        let path = parts.join("::");
        let blocked_module = [
            "std::fs",
            "std::net",
            "std::process",
            "std::thread",
            "std::env",
            "std::io",
            "tokio",
            "async_std",
            "getrandom",
            "rtk_env::failpoint",
        ]
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}::")));
        let ambient = parts
            .iter()
            .any(|p| matches!(p.as_str(), "OsRng" | "SystemClock"))
            || [
                "SystemTime::now",
                "SystemTime::elapsed",
                "Instant::now",
                "Instant::elapsed",
                "Utc::now",
                "Local::now",
                "OffsetDateTime::now_utc",
                "OffsetDateTime::now_local",
                "rand::random",
                "rand::random_range",
                "rand::random_bool",
                "rand::random_iter",
                "rand::rng",
                "rand::thread_rng",
                "from_entropy",
                "from_os_rng",
                "try_from_os_rng",
            ]
            .iter()
            .any(|p| path == *p || path.ends_with(&format!("::{p}")));
        if blocked_module || ambient {
            self.problems.insert(format!("sans-I/O violation: {path}"));
        }
    }

    fn imports(&mut self, tree: &syn::UseTree, prefix: Vec<String>) {
        match tree {
            syn::UseTree::Path(p) => {
                let mut prefix = prefix;
                prefix.push(p.ident.to_string());
                self.imports(&p.tree, prefix);
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.imports(item, prefix.clone());
                }
            }
            syn::UseTree::Name(n) => {
                let mut path = prefix;
                if n.ident != "self" {
                    path.push(n.ident.to_string());
                }
                if let Some(name) = path.last() {
                    self.aliases.insert(name.clone(), path);
                }
            }
            syn::UseTree::Rename(r) => {
                let mut path = prefix;
                if r.ident != "self" {
                    path.push(r.ident.to_string());
                }
                self.aliases.insert(r.rename.to_string(), path);
            }
            syn::UseTree::Glob(_) => {
                if matches!(
                    prefix.first().map(String::as_str),
                    Some("std" | "rand" | "rtk_crypto" | "rtk_env" | "tokio" | "time" | "chrono")
                ) {
                    self.problems.insert(format!(
                        "sans-I/O: wildcard import {} hides ambient effects; use explicit imports",
                        prefix.join("::")
                    ));
                }
            }
        }
    }

    fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let mut path = Vec::new();
        for token in tokens {
            match token {
                TokenTree::Ident(i) => path.push(i.to_string()),
                TokenTree::Punct(p) if p.as_char() == ':' => {}
                TokenTree::Group(g) => {
                    self.path(std::mem::take(&mut path));
                    self.tokens(g.stream());
                }
                _ => self.path(std::mem::take(&mut path)),
            }
        }
        self.path(path);
    }
}

fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.parse_args::<syn::Path>()
                .is_ok_and(|p| p.is_ident("test"))
    })
}

impl<'ast> Visit<'ast> for Checker {
    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if test_only(&node.attrs) {
            return;
        }
        if let Some((_, alias)) = &node.rename {
            self.aliases
                .insert(alias.to_string(), vec![node.ident.to_string()]);
        }
    }
    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        if test_only(&node.attrs) {
            return;
        }
        if let syn::Type::Path(path) = &*node.ty {
            self.aliases.insert(
                node.ident.to_string(),
                path.path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect(),
            );
        }
        syn::visit::visit_item_type(self, node);
    }
    fn visit_file(&mut self, node: &'ast syn::File) {
        for item in &node.items {
            if let syn::Item::Use(u) = item
                && !test_only(&u.attrs)
            {
                self.imports(&u.tree, Vec::new());
            }
        }
        syn::visit::visit_file(self, node);
    }
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_only(&node.attrs) {
            let aliases = self.aliases.clone();
            if let Some((_, items)) = &node.content {
                for item in items {
                    if let syn::Item::Use(u) = item
                        && !test_only(&u.attrs)
                    {
                        self.imports(&u.tree, Vec::new());
                    }
                }
            }
            syn::visit::visit_item_mod(self, node);
            self.aliases = aliases;
        }
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !test_only(&node.attrs) && !node.attrs.iter().any(|a| a.path().is_ident("test")) {
            syn::visit::visit_item_fn(self, node);
        }
    }
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if !test_only(&node.attrs) {
            self.imports(&node.tree, Vec::new());
        }
    }
    fn visit_path(&mut self, node: &'ast syn::Path) {
        self.path(node.segments.iter().map(|s| s.ident.to_string()).collect());
        syn::visit::visit_path(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if matches!(node.method.to_string().as_str(), "now" | "elapsed") {
            self.problems
                .insert(format!("sans-I/O clock read: .{}()", node.method));
        }
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.path(
            node.path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect(),
        );
        if node.path.segments.last().is_some_and(|s| {
            matches!(
                s.ident.to_string().as_str(),
                "print" | "println" | "eprint" | "eprintln" | "dbg" | "include"
            )
        }) {
            self.problems
                .insert("sans-I/O: output or source-inclusion macro".into());
        }
        self.tokens(node.tokens.clone());
    }
}
