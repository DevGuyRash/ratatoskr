//! §22.3 SRC-01..SRC-32 and §24 T10. The register checks adoption boundaries and names
//! missing implementations honestly. It is not a substitute for an independent review.
use crate::inventory::Metadata;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::Visit;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub component: Vec<Component>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub id: String,
    pub name: String,
    pub decision: String,
    pub review: String,
    pub providers: Vec<String>,
    pub sources: Vec<String>,
    pub gap: Option<String>,
}

pub fn parse(text: &str) -> Result<Register, String> {
    toml::from_str(text).map_err(|e| format!("security component register: {e}"))
}

/// Verify exact coverage/decisions, concrete adopted dependencies and source paths. A known
/// unavailable component stays in the register with its owning crate and required seam.
pub fn check(root: &Path, register: &Register, metadata: &Metadata) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for row in &register.component {
        let number = row
            .id
            .strip_prefix("SRC-")
            .and_then(|n| n.parse::<usize>().ok());
        let Some(number @ 1..=32) = number else {
            problems.push(format!("unknown SRC id {}", row.id));
            continue;
        };
        if row.id != format!("SRC-{number:02}") || !seen.insert(number) {
            problems.push(format!("duplicate/noncanonical SRC id {}", row.id));
        }
        let decision = match number {
            10 | 12 | 22 | 25 | 26 => "design",
            31 => "build",
            _ => "adopt",
        };
        if row.decision != decision {
            problems.push(format!("{} must {decision} per PRD §22.3", row.id));
        }
        let review_required = matches!(
            number,
            3 | 4 | 5 | 7 | 8 | 10 | 11 | 12 | 13 | 14 | 17 | 18 | 19 | 21 | 22 | 25 | 26 | 32
        );
        let expected_review = if review_required {
            "unreviewed"
        } else {
            "not-a-first-party-protocol-review"
        };
        if row.review != expected_review {
            problems.push(format!(
                "{}: provenance cannot grant reviewed status; use authenticated evidence records",
                row.id
            ));
        }
        if row.name.trim().is_empty() || row.sources.is_empty() {
            problems.push(format!("{} lacks a named source boundary", row.id));
        }
        for source in &row.sources {
            let relative = Path::new(source);
            if !relative
                .components()
                .all(|p| matches!(p, std::path::Component::Normal(_)))
                || !root.join(source).is_file()
            {
                problems.push(format!("{}: missing/invalid source {source}", row.id));
            }
        }
        if let Some(gap) = &row.gap {
            if !gap.starts_with("depends-on-rtk-") && !gap.starts_with("capability-absent:") {
                problems.push(format!(
                    "{}: unavailable adoption must name its owner or typed refusal",
                    row.id
                ));
            }
        } else if decision == "adopt" && row.providers.is_empty() {
            problems.push(format!("{}: adopted component has no provider", row.id));
        }
        for provider in &row.providers {
            let Some((owner, dependency)) = provider.split_once(':') else {
                problems.push(format!("{}: invalid provider {provider}", row.id));
                continue;
            };
            let Some(package) = metadata.packages.iter().find(|p| p.name == owner) else {
                problems.push(format!("{}: missing owner {owner}", row.id));
                continue;
            };
            if !package.dependencies.iter().any(|d| d.name == dependency)
                || !metadata.packages.iter().any(|p| p.name == dependency)
            {
                problems.push(format!("{}: {owner} no longer adopts {dependency}", row.id));
            }
        }
    }
    for number in 1..=32 {
        if !seen.contains(&number) {
            problems.push(format!("missing SRC-{number:02}"));
        }
    }
    Ok(problems)
}

/// Reject first-party implementations of primitive-provider traits. The checked register
/// binds wrappers to adopted providers; source review must still catch ad hoc algorithms
/// that intentionally avoid those traits. This lint never claims a cryptographic review.
pub fn primitives(source: &str) -> Result<Vec<String>, String> {
    struct Aliases(BTreeMap<String, String>);
    impl<'ast> Visit<'ast> for Aliases {
        fn visit_use_rename(&mut self, alias: &'ast syn::UseRename) {
            self.0
                .insert(alias.rename.to_string(), alias.ident.to_string());
        }
    }
    struct PrimitiveCheck(Vec<String>, BTreeMap<String, String>);
    impl<'ast> Visit<'ast> for PrimitiveCheck {
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if let Some((_, path, _)) = &item.trait_ {
                let mut name = path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_default();
                let mut seen = BTreeSet::new();
                while seen.insert(name.clone()) {
                    let Some(original) = self.1.get(&name) else {
                        break;
                    };
                    name = original.clone();
                }
                if let Some(name) = seen.into_iter().find(|name| {
                    matches!(
                        name.as_str(),
                        "Digest"
                            | "FixedOutput"
                            | "FixedOutputCore"
                            | "BlockEncrypt"
                            | "BlockDecrypt"
                            | "BlockCipherEncrypt"
                            | "BlockCipherDecrypt"
                            | "StreamCipher"
                            | "StreamCipherCore"
                            | "Aead"
                            | "AeadInPlace"
                            | "AeadInOut"
                            | "Mac"
                            | "MacMarker"
                    )
                }) {
                    self.0.push(format!("first-party implementation of primitive trait {name}; adopt the implementation"));
                }
            }
            syn::visit::visit_item_impl(self, item);
        }
    }
    let file = syn::parse_file(source).map_err(|e| format!("Rust source: {e}"))?;
    let mut aliases = Aliases(BTreeMap::new());
    aliases.visit_file(&file);
    let mut check = PrimitiveCheck(Vec::new(), aliases.0);
    check.visit_file(&file);
    Ok(check.0)
}

pub fn workspace(root: &Path, metadata: &Metadata) -> Result<Vec<String>, String> {
    let register = parse(
        &std::fs::read_to_string(root.join("xtask/security-components.toml"))
            .map_err(|e| e.to_string())?,
    )?;
    let mut problems = check(root, &register, metadata)?;
    fn scan(path: &Path, problems: &mut Vec<String>) -> Result<(), String> {
        for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            let path = entry.path();
            if kind.is_symlink() {
                return Err(format!("source scan refuses symlink {}", path.display()));
            }
            if kind.is_dir() {
                scan(&path, problems)?;
            } else if path.extension().is_some_and(|s| s == "rs") {
                for problem in
                    primitives(&std::fs::read_to_string(&path).map_err(|e| e.to_string())?)?
                {
                    problems.push(format!("{}: {problem}", path.display()));
                }
            }
        }
        Ok(())
    }
    scan(&root.join("crates"), &mut problems)?;
    for row in &register.component {
        if let Some(gap) = &row.gap {
            println!("{}: {gap}", row.id);
        }
    }
    Ok(problems)
}

/// §22.4. Check a committed record against the release builder's resolved Cargo graph.
/// Ambiguous package instances cannot establish a feature set.
pub fn vetting(graph: &Path, record: &Path) -> Result<(), String> {
    use rtk_labels::evidence::VettingRecord;
    #[derive(Deserialize)]
    struct Graph {
        packages: Vec<Package>,
        resolve: Resolve,
    }
    #[derive(Deserialize)]
    struct Package {
        id: String,
        name: String,
        version: String,
    }
    #[derive(Deserialize)]
    struct Resolve {
        nodes: Vec<Node>,
    }
    #[derive(Deserialize)]
    struct Node {
        id: String,
        features: BTreeSet<String>,
    }
    let read = |path| std::fs::read(path).map_err(|e| format!("vetting input: {e}"));
    let graph: Graph = serde_json::from_slice(&read(graph)?).map_err(|e| e.to_string())?;
    let record: VettingRecord =
        serde_json::from_slice(&read(record)?).map_err(|e| e.to_string())?;
    let mut matches = graph
        .packages
        .iter()
        .filter(|p| p.name == record.component && p.version == record.release);
    let missing = || format!("no-vetting-record:{}", record.component);
    let package = matches.next().ok_or_else(missing)?;
    let mut nodes = graph
        .resolve
        .nodes
        .iter()
        .filter(|node| node.id == package.id);
    let node = nodes.next().ok_or_else(missing)?;
    if matches.next().is_some() || nodes.next().is_some() {
        return Err(missing());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    VettingRecord::require(
        &package.name,
        &package.version,
        &node.features,
        rtk_types::Timestamp::from_millis(now.as_millis() as u64),
        Some(&record),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "vetted {} {} with {} open findings",
        package.name,
        package.version,
        record.open_findings.len()
    );
    Ok(())
}
