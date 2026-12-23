//! PRD §23.5: a build claims a capability only when all seven parts of its definition of done
//! hold. `xtask/claims.toml` records the parts for each capability a release may claim; this check
//! compares them with the build's own evidence manifest, in both directions. A capability that is
//! not listed ships as "unproven in this build" (§23.2).

use rtk_labels::evidence::{EvidenceManifest, RunOutcome};
use rtk_types::{CapabilityId, Outcome};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What `rtk explain` can account for (§21.1).
const EXPLAINED: &[&str] = &[
    "request",
    "message",
    "wake",
    "revocation",
    "device",
    "controller",
    "key",
    "link",
    "webhook",
    "bridge",
    "notify",
    "secret",
    "locator",
    "join-request",
    "consent",
    "disclosure",
    "bound",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    #[serde(default)]
    claim: Vec<Claim>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    capability: CapabilityId,
    /// Part 1, in the terms of §3.2.
    label: String,
    scope: String,
    issuer: String,
    failure_mode: String,
    /// The §3.9 bounds it depends on; empty when it depends on none.
    bounds: Vec<String>,
    /// Part 2: the source of its state machine, and every refusal.
    states: PathBuf,
    refusals: Vec<Outcome>,
    /// Part 4: the canonical-scenario case (§21.3) that ran with it enabled.
    canonical_case: String,
    /// Part 5: the `rtk explain` subject.
    explain: String,
    /// Part 6: its operations, which the CLI, the local API and the library share.
    operations: Vec<String>,
    /// Part 7: the security components it relies on, by their id in `security-components.toml`.
    components: Vec<String>,
}

/// Part 3 and the build's side of part 4 come from `manifest`; the rest from the repository.
pub fn check(
    root: &Path,
    claims: &str,
    manifest: &EvidenceManifest,
) -> Result<Vec<String>, String> {
    let claims: Claims = toml::from_str(claims).map_err(|e| format!("xtask/claims.toml: {e}"))?;
    let mut problems = Vec::new();
    let listed: BTreeSet<_> = claims.claim.iter().map(|claim| &claim.capability).collect();
    for (id, evidence) in &manifest.capabilities {
        if evidence.meets_requirement() && !listed.contains(id) {
            problems.push(format!(
                "{id}: this build would claim it, but xtask/claims.toml has no definition of done"
            ));
        }
    }
    if claims.claim.is_empty() {
        return Ok(problems);
    }

    let api = std::fs::read_to_string(root.join("crates/rtk-api/tests/golden/openapi.json"))
        .map_err(|e| format!("local API contract: {e}"))?;
    let api: serde_json::Value = serde_json::from_str(&api).map_err(|e| e.to_string())?;
    let register = std::fs::read_to_string(root.join("xtask/security-components.toml"))
        .map_err(|e| format!("security components: {e}"))?;
    let register: toml::Value = toml::from_str(&register).map_err(|e| e.to_string())?;
    for claim in &claims.claim {
        let mut missing = |part: u8, what: String| {
            problems.push(format!("{}: part {part}: {what}", claim.capability));
        };
        for (name, text) in [
            ("label", &claim.label),
            ("scope", &claim.scope),
            ("issuer", &claim.issuer),
            ("failure mode", &claim.failure_mode),
        ] {
            if text.trim().is_empty() {
                missing(1, format!("no {name}"));
            }
        }
        for bound in &claim.bounds {
            if !rtk_types::defaults::all().any(|spec| spec.param.to_string() == *bound) {
                missing(1, format!("{bound} is not a §3.9 bound"));
            }
        }
        if !root.join(&claim.states).is_file() {
            missing(2, format!("no state machine at {}", claim.states.display()));
        }
        if claim.refusals.is_empty() {
            missing(2, "no failure outcomes".into());
        }
        if !manifest
            .capabilities
            .get(&claim.capability)
            .is_some_and(|evidence| evidence.meets_requirement())
        {
            missing(
                3,
                "this build's manifest lacks the required evidence".into(),
            );
        }
        if !manifest.results.iter().any(|result| {
            result.run().case == claim.canonical_case && result.run().outcome == RunOutcome::Passed
        }) {
            missing(
                4,
                format!("{} did not pass in this build", claim.canonical_case),
            );
        }
        let uncovered = manifest
            .pairs
            .iter()
            .filter(|pair| pair.first == claim.capability || pair.second == claim.capability)
            .filter(|pair| !pair.covered)
            .count();
        if uncovered > 0 {
            missing(
                4,
                format!("{uncovered} of its combinations are not covered"),
            );
        }
        if !EXPLAINED.contains(&claim.explain.as_str()) {
            missing(5, format!("`rtk explain {}` does not exist", claim.explain));
        }
        if claim.operations.is_empty() {
            missing(6, "no operation reaches it".into());
        }
        for operation in &claim.operations {
            if api["paths"]
                .get(format!("/v1/operations/{operation}"))
                .is_none()
            {
                missing(6, format!("{operation} is not an operation"));
            }
        }
        for component in &claim.components {
            let review = register["component"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| entry["id"].as_str() == Some(component))
                .and_then(|entry| entry["review"].as_str());
            match review {
                None => missing(7, format!("{component} is not a security component")),
                Some("unreviewed") => missing(7, format!("{component} is unreviewed")),
                Some(_) => {}
            }
        }
    }
    Ok(problems)
}

/// Check the manifest `evidence` published for each shipped program.
pub fn check_published(
    root: &Path,
    results: &Path,
    programs: &[PathBuf],
) -> Result<Vec<String>, String> {
    #[derive(Deserialize)]
    struct Published {
        manifest: EvidenceManifest,
    }
    let claims = std::fs::read_to_string(root.join("xtask/claims.toml"))
        .map_err(|e| format!("xtask/claims.toml: {e}"))?;
    let mut problems = Vec::new();
    for program in programs {
        let name = program.file_name().unwrap_or_default().to_string_lossy();
        let path = results.join(format!("{name}-evidence.json"));
        let published: Published = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        problems.extend(
            check(root, &claims, &published.manifest)?
                .into_iter()
                .map(|problem| format!("{name}: {problem}")),
        );
    }
    Ok(problems)
}
