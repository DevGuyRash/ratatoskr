//! §15.4/§22.8 source gate: decision code takes time and entropy as inputs.
//! This checks direct source (including inactive platform branches), not transitive effects
//! inside dependencies. In particular it does not certify rtk-crypto's dependency graph.

use crate::{tiers::TIERS, workspace::Package};
use proc_macro2::{Delimiter, TokenTree};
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

/// Check tier-1 source/dependencies and each service's pure machine module.
pub fn check(packages: &[Package]) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    for package in packages {
        let root = package
            .manifest_path
            .parent()
            .ok_or("manifest has no parent")?;
        if TIERS[1].1.contains(&package.name.as_str()) {
            check_dependencies(&package.manifest_path, &mut problems)?;
            scan_path(&root.join("src"), &mut problems)?;
        } else if TIERS[3].1.contains(&package.name.as_str()) {
            for name in ["src/machine.rs", "src/machine"] {
                let path = root.join(name);
                match std::fs::symlink_metadata(&path) {
                    Ok(_) => scan_path(&path, &mut problems)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("{}: {e}", path.display())),
                }
            }
        }
    }
    Ok(problems)
}

fn scan_path(path: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let kind = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if kind.is_symlink() {
        return Err(format!("source scan refuses symlink {}", path.display()));
    }
    if kind.is_dir() {
        for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
            scan_path(&entry.map_err(|e| e.to_string())?.path(), problems)?;
        }
    } else if path.extension().is_some_and(|s| s == "rs") {
        let source = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        for problem in check_source(&source).map_err(|e| format!("{}: {e}", path.display()))? {
            problems.push(format!("{}:{problem}", path.display()));
        }
    }
    Ok(())
}

fn check_dependencies(path: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let manifest: toml::Value =
        toml::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut workspace = toml::Value::Table(Default::default());
    for dir in path.parent().into_iter().flat_map(Path::ancestors) {
        let candidate = dir.join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(candidate) {
            let value: toml::Value = toml::from_str(&text).map_err(|e| e.to_string())?;
            if let Some(deps) = value.get("workspace").and_then(|w| w.get("dependencies")) {
                workspace = deps.clone();
                break;
            }
        }
    }
    let mut tables = vec![&manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        tables.extend(targets.values());
    }
    for table in tables {
        let Some(deps) = table.get("dependencies").and_then(toml::Value::as_table) else {
            continue;
        };
        for (alias, local) in deps {
            let inherited = local.get("workspace").and_then(toml::Value::as_bool) == Some(true);
            let dep = if inherited {
                workspace
                    .get(alias)
                    .ok_or_else(|| format!("missing workspace dependency {alias}"))?
            } else {
                local
            };
            let name = dep
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(alias);
            let feature = |wanted: &str| {
                [local, dep].iter().any(|value| {
                    value
                        .get("features")
                        .and_then(toml::Value::as_array)
                        .is_some_and(|fs| fs.iter().any(|f| f.as_str() == Some(wanted)))
                })
            };
            let blocked = matches!(
                name,
                "tokio"
                    | "async-std"
                    | "getrandom"
                    | "uuid"
                    | "chrono"
                    | "reqwest"
                    | "hyper"
                    | "fastrand"
            ) || (name == "rand"
                && (dep.get("default-features").and_then(toml::Value::as_bool) != Some(false)
                    || local.get("default-features").and_then(toml::Value::as_bool) == Some(true)
                    || ["os_rng", "thread_rng", "getrandom"]
                        .iter()
                        .any(|f| feature(f))))
                || (name == "rand_core" && ["os_rng", "getrandom"].iter().any(|f| feature(f)));
            if blocked {
                problems.push(format!(
                    "{}: sans-I/O dependency {name} provides ambient I/O, clock, or entropy",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Checker {
    line: usize,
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
            "std::os::unix::net",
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
        let pure_io_type = ["std::io::Error", "std::io::ErrorKind", "std::io::Result"]
            .iter()
            .any(|p| path == *p || path.starts_with(&format!("{p}::")));
        if (blocked_module && !pure_io_type) || ambient {
            self.problems
                .insert(format!("{}: sans-I/O violation: {path}", self.line));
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
                self.line = n.ident.span().start().line;
                let mut path = prefix;
                if n.ident != "self" {
                    path.push(n.ident.to_string());
                }
                if let Some(name) = path.last() {
                    self.path(path.clone());
                    self.aliases.insert(name.clone(), path);
                }
            }
            syn::UseTree::Rename(r) => {
                self.line = r.ident.span().start().line;
                let mut path = prefix;
                if r.ident != "self" {
                    path.push(r.ident.to_string());
                }
                self.path(path.clone());
                self.aliases.insert(r.rename.to_string(), path);
            }
            syn::UseTree::Glob(glob) => {
                self.line = glob.star_token.span.start().line;
                if matches!(
                    prefix.first().map(String::as_str),
                    Some("std" | "rand" | "rtk_crypto" | "rtk_env" | "tokio" | "time" | "chrono")
                ) {
                    self.problems.insert(format!(
                        "{}: sans-I/O: wildcard import {} hides ambient effects; use explicit imports",
                        self.line, prefix.join("::")
                    ));
                }
            }
        }
    }

    fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        let mut path = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Ident(i) => {
                    self.line = i.span().start().line;
                    if index > 0
                        && matches!(&tokens[index - 1], TokenTree::Punct(p) if p.as_char() == '.')
                        && matches!(tokens.get(index + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                        && matches!(i.to_string().as_str(), "now" | "elapsed")
                    {
                        self.problems
                            .insert(format!("{}: sans-I/O clock read: .{i}()", self.line));
                    }
                    path.push(i.to_string());
                }
                TokenTree::Punct(p) if p.as_char() == ':' => {}
                TokenTree::Punct(p) if p.as_char() == '!' => {
                    if path.last().is_some_and(|name| output_macro(name)) {
                        self.problems.insert(format!(
                            "{}: sans-I/O: output or source-inclusion macro",
                            self.line
                        ));
                    }
                    self.path(std::mem::take(&mut path));
                }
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

fn output_macro(name: &str) -> bool {
    matches!(
        name,
        "print" | "println" | "eprint" | "eprintln" | "dbg" | "include"
    )
}

pub(crate) fn test_only(attrs: &[syn::Attribute]) -> bool {
    fn requires_test(meta: &syn::Meta) -> bool {
        match meta {
            syn::Meta::Path(path) => path.is_ident("test"),
            syn::Meta::List(list) => {
                let Ok(items) = list.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                ) else {
                    return false;
                };
                (list.path.is_ident("all") && items.iter().any(requires_test))
                    || (list.path.is_ident("any")
                        && !items.is_empty()
                        && items.iter().all(requires_test))
            }
            _ => false,
        }
    }
    attrs.iter().any(|a| {
        a.path().segments.last().is_some_and(|s| s.ident == "test")
            || (a.path().is_ident("cfg")
                && a.parse_args::<syn::Meta>().is_ok_and(|m| requires_test(&m)))
    })
}

impl<'ast> Visit<'ast> for Checker {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let attrs = match node {
            syn::Item::Const(n) => &n.attrs,
            syn::Item::Enum(n) => &n.attrs,
            syn::Item::ExternCrate(n) => &n.attrs,
            syn::Item::Fn(n) => &n.attrs,
            syn::Item::ForeignMod(n) => &n.attrs,
            syn::Item::Impl(n) => &n.attrs,
            syn::Item::Macro(n) => &n.attrs,
            syn::Item::Mod(n) => &n.attrs,
            syn::Item::Static(n) => &n.attrs,
            syn::Item::Struct(n) => &n.attrs,
            syn::Item::Trait(n) => &n.attrs,
            syn::Item::TraitAlias(n) => &n.attrs,
            syn::Item::Type(n) => &n.attrs,
            syn::Item::Union(n) => &n.attrs,
            syn::Item::Use(n) => &n.attrs,
            _ => return syn::visit::visit_item(self, node),
        };
        if !test_only(attrs) {
            syn::visit::visit_item(self, node);
        }
    }
    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        let attrs = match node {
            syn::ImplItem::Const(n) => &n.attrs,
            syn::ImplItem::Fn(n) => &n.attrs,
            syn::ImplItem::Type(n) => &n.attrs,
            syn::ImplItem::Macro(n) => &n.attrs,
            _ => return syn::visit::visit_impl_item(self, node),
        };
        if !test_only(attrs) {
            syn::visit::visit_impl_item(self, node);
        }
    }
    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        let attrs = match node {
            syn::TraitItem::Const(n) => &n.attrs,
            syn::TraitItem::Fn(n) => &n.attrs,
            syn::TraitItem::Type(n) => &n.attrs,
            syn::TraitItem::Macro(n) => &n.attrs,
            _ => return syn::visit::visit_trait_item(self, node),
        };
        if !test_only(attrs) {
            syn::visit::visit_trait_item(self, node);
        }
    }
    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        let attrs = match node {
            syn::ForeignItem::Fn(n) => &n.attrs,
            syn::ForeignItem::Static(n) => &n.attrs,
            syn::ForeignItem::Type(n) => &n.attrs,
            syn::ForeignItem::Macro(n) => &n.attrs,
            _ => return syn::visit::visit_foreign_item(self, node),
        };
        if !test_only(attrs) {
            syn::visit::visit_foreign_item(self, node);
        }
    }
    fn visit_block(&mut self, node: &'ast syn::Block) {
        let aliases = self.aliases.clone();
        for stmt in &node.stmts {
            if let syn::Stmt::Item(syn::Item::Use(u)) = stmt
                && !test_only(&u.attrs)
            {
                self.imports(&u.tree, Vec::new());
            }
        }
        syn::visit::visit_block(self, node);
        self.aliases = aliases;
    }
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
        self.line = node
            .segments
            .first()
            .map_or(1, |s| s.ident.span().start().line);
        self.path(node.segments.iter().map(|s| s.ident.to_string()).collect());
        syn::visit::visit_path(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if matches!(node.method.to_string().as_str(), "now" | "elapsed") {
            self.problems.insert(format!(
                "{}: sans-I/O clock read: .{}()",
                node.method.span().start().line,
                node.method
            ));
        }
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.line = node
            .path
            .segments
            .first()
            .map_or(1, |s| s.ident.span().start().line);
        self.path(
            node.path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect(),
        );
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| output_macro(&s.ident.to_string()))
        {
            self.problems.insert(format!(
                "{}: sans-I/O: output or source-inclusion macro",
                self.line
            ));
        }
        self.tokens(node.tokens.clone());
    }
}
