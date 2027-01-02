//! PRD §23.5: a build claims a capability only when all seven parts of its definition of done
//! hold. `xtask/claims.toml` records the parts for each capability a release may claim; this check
//! compares them with the build's own evidence manifest, in both directions. A capability that is
//! not listed ships as "unproven in this build" (§23.2).

use crate::evidence::{release_configuration, release_envelope};
use rtk_labels::evidence::{EvidenceKind, EvidenceManifest, ResultTarget, RunOutcome};
use rtk_types::{CapabilityId, Outcome};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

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
    // Bind the independent review to the actual declarations, including the operation set,
    // ceremony obligations, explanation, state machine, bounds and security dependencies.
    let scope = format!(
        "claims.toml:sha256:{}",
        crate::supply::digest(claims.as_bytes())
    );
    let claims: Claims = toml::from_str(claims).map_err(|e| format!("xtask/claims.toml: {e}"))?;
    let mut problems = Vec::new();
    let listed: BTreeSet<_> = claims.claim.iter().map(|claim| &claim.capability).collect();
    if listed.len() != claims.claim.len() {
        problems.push("duplicate capability in claims.toml".into());
    }
    let derived = EvidenceManifest::from_results(
        manifest.build_hash,
        &manifest.configuration,
        manifest.results.clone(),
    )
    .map_err(|e| format!("invalid claim evidence: {e}"))?;
    if derived.capabilities != manifest.capabilities
        || derived.groups != manifest.groups
        || derived.pairs != manifest.pairs
    {
        problems.push("statuses or combinations are not supported by the recorded results".into());
    }
    let manifest = &derived;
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
    // The subjects of `rtk explain` (§21.1) are the kinds its request takes.
    let explained: BTreeSet<_> = api["components"]["schemas"]["ExplainTarget"]["oneOf"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|subject| subject["properties"]["kind"]["const"].as_str())
        .collect();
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
            if !manifest
                .bound_parameters
                .iter()
                .any(|param| param.to_string() == *bound)
            {
                missing(1, format!("{bound} is not a §3.9 bound"));
            }
        }
        if let Ok(definition) = rtk_types::capabilities::check_required(&claim.capability) {
            for param in definition.bounds() {
                if manifest.bound_parameters.contains(param)
                    && !claim.bounds.contains(&param.to_string())
                {
                    missing(1, format!("missing security bound {param}"));
                }
            }
        }
        if !claim
            .states
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
            || !root.join(&claim.states).is_file()
        {
            missing(2, format!("no state machine at {}", claim.states.display()));
        }
        if claim.refusals.is_empty() {
            missing(2, "no failure outcomes".into());
        }
        if !manifest.supports_label(&claim.capability, &claim.label) {
            missing(
                3,
                "this build's manifest lacks the required evidence".into(),
            );
        }
        let target = ResultTarget::Capability(claim.capability.clone());
        let passed = |case: &str, kind: EvidenceKind| {
            let mut runs = manifest
                .results
                .iter()
                .map(|record| record.run())
                .filter(|run| run.target == target && run.case == case && run.kind == kind)
                .peekable();
            runs.peek().is_some() && runs.all(|run| run.outcome == RunOutcome::Passed)
        };
        if !manifest.results.iter().any(|result| {
            let run = result.run();
            run.target == target && run.outcome == RunOutcome::Passed &&
                matches!(&run.kind, EvidenceKind::IndependentReview { scope: reviewed, .. } if reviewed == &scope)
        }) {
            missing(3, format!("no independent review of {scope}"));
        }
        if claim.canonical_case != "canonical scenario"
            || !passed(
                &claim.canonical_case,
                EvidenceKind::RuntimeFaultInjectionAndTrace,
            )
            || !passed(&claim.canonical_case, EvidenceKind::Rehearsal)
        {
            missing(
                4,
                "canonical scenario needs rehearsal and runtime evidence".into(),
            );
        }
        let uncovered = manifest.pairs.iter().filter(|pair| !pair.covered).count()
            + manifest
                .groups
                .iter()
                .filter(|group| !group.covered)
                .count();
        if uncovered > 0 {
            missing(
                4,
                format!("{uncovered} of its combinations are not covered"),
            );
        }
        if !explained.contains(claim.explain.as_str())
            || !passed(
                &format!("explain/{}", claim.explain),
                EvidenceKind::Implementation,
            )
        {
            missing(
                5,
                format!("`rtk explain {}` lacks execution evidence", claim.explain),
            );
        }
        if claim.operations.is_empty() {
            missing(6, "no operation reaches it".into());
        }
        for operation in &claim.operations {
            if api["paths"]
                .get(format!("/v1/operations/{operation}"))
                .is_none()
                || !passed(&format!("parity/{operation}"), EvidenceKind::Implementation)
            {
                missing(
                    6,
                    format!("{operation} lacks CLI/API/library parity evidence"),
                );
            }
        }
        if claim.refusals.contains(&Outcome::CeremonyRequired)
            && !passed("ceremony", EvidenceKind::Implementation)
        {
            missing(6, "no machine refusal and ceremony completion proof".into());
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
        verification_key: rtk_crypto::VerifyingKey,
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
        let hash = rtk_crypto::sha256(&std::fs::read(program).map_err(|e| e.to_string())?);
        let configuration = release_configuration(&release_envelope(), program)?;
        published
            .manifest
            .verify(&published.verification_key, &hash, &configuration)
            .map_err(|e| format!("{name}: {e}"))?;
        problems.extend(
            check(root, &claims, &published.manifest)?
                .into_iter()
                .map(|problem| format!("{name}: {problem}")),
        );
    }
    Ok(problems)
}
