//! §21.4/§23.2: collect actual result artifacts into the existing rtk-labels manifest.
//! Ordinary test success is only implementation evidence. Statuses and combination coverage
//! are derived by rtk-labels; xtask never accepts an edited status or a forged review claim.
use rtk_crypto::{KeyClass, SigningKey, StatementClass};
use rtk_labels::evidence::{EvidenceKind, EvidenceManifest, EvidenceRun, ResultRecord, RunOutcome};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Run a collector's concrete test/harness/drill command, replacing the supplied outcome
/// with its actual exit status, and write canonical RCE even if the test fails. Independent
/// reviews are not executable tests and cannot be minted through this interface.
pub fn record(
    command: &mut Command,
    mut context: EvidenceRun,
    output: &Path,
) -> Result<bool, String> {
    if matches!(context.kind, EvidenceKind::IndependentReview { .. }) {
        return Err(
            "independent review requires an authenticated review collector, not a test command"
                .into(),
        );
    }
    let result = command
        .output()
        .map_err(|e| format!("cannot run evidence collector: {e}"))?;
    context.outcome = match result.status.code() {
        Some(0) => RunOutcome::Passed,
        Some(77) => RunOutcome::Skipped,
        _ => RunOutcome::Failed,
    };
    let bytes = rtk_codec::to_vec(&context).map_err(|e| e.to_string())?;
    // Validate the same bounds the consumer enforces before persisting a result.
    ResultRecord::from_artifact("collector", &bytes).map_err(|e| e.to_string())?;
    std::fs::write(output, bytes).map_err(|e| format!("{}: {e}", output.display()))?;
    Ok(result.status.success())
}

/// Generate and sign evidence for the exact executable bytes and configuration. Only RCE
/// `EvidenceRun` files are admitted; the trusted pipeline owns this fresh result directory.
/// Reviews deliberately cannot come from that writable test directory.
pub fn generate(
    artifact: &Path,
    configuration: &str,
    results: &Path,
    signer: &SigningKey,
) -> Result<EvidenceManifest, String> {
    if configuration.trim().is_empty() {
        return Err("evidence configuration must not be empty".into());
    }
    let build_hash = rtk_crypto::sha256(
        &std::fs::read(artifact)
            .map_err(|e| format!("build artifact {}: {e}", artifact.display()))?,
    );
    let mut records = Vec::new();
    let skipped = crate::results::unproven(results)?;
    for entry in std::fs::read_dir(results).map_err(|e| format!("result directory: {e}"))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if entry.file_name() == crate::results::POSTGRES_SKIPPED {
            continue;
        }
        if !entry.file_type().map_err(|e| e.to_string())?.is_file()
            || path.extension().is_none_or(|ext| ext != "rce")
        {
            return Err(format!(
                "unrecognized result artifact {} (expected a regular .rce file)",
                path.display()
            ));
        }
        if entry.metadata().map_err(|e| e.to_string())?.len() > 64 * 1024 {
            return Err(format!("result artifact too large: {}", path.display()));
        }
        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        let record = ResultRecord::from_artifact(entry.file_name().to_string_lossy(), &bytes)
            .map_err(|e| e.to_string())?;
        if matches!(record.run().kind, EvidenceKind::IndependentReview { .. }) {
            return Err("test results cannot grant independent reviewed status".into());
        }
        records.push(record);
    }
    if !skipped.is_empty() {
        // Backend skips must not be hidden by a passing suite exit code. Preserve each
        // original result and append the actual skip as a separate failed coverage input.
        let originals = records.clone();
        for (index, original) in originals.iter().enumerate() {
            let mut run = original.run().clone();
            run.case = "PostgreSQL backend skipped; unproven in this build".into();
            run.outcome = RunOutcome::Skipped;
            let bytes = rtk_codec::to_vec(&run).map_err(|e| e.to_string())?;
            records.push(
                ResultRecord::from_artifact(format!("postgres-skipped-{index}"), &bytes)
                    .map_err(|e| e.to_string())?,
            );
        }
    }
    let mut manifest = EvidenceManifest::from_results(build_hash, configuration, records)
        .map_err(|e| e.to_string())?;
    manifest.signature = Some(
        signer
            .sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &manifest,
            )
            .map_err(|e| e.to_string())?,
    );
    manifest
        .verify(&signer.verifying_key(), &build_hash, configuration)
        .map_err(|e| e.to_string())?;
    Ok(manifest)
}

/// Publish CI evidence using a fresh collector key, never a fabricated release-authority
/// identity. The public key accompanies the artifact; trust in it comes from the CI job.
/// Release authorities call `generate` with their established signer instead.
pub fn publish(
    artifact: &Path,
    configuration: &str,
    results: &Path,
    output: &Path,
) -> Result<(), String> {
    let signer = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::ReleaseSigner);
    let manifest = generate(artifact, configuration, results, &signer)?;
    #[derive(Serialize)]
    struct Published<'a> {
        manifest: &'a EvidenceManifest,
        verification_key: rtk_crypto::VerifyingKey,
        signer_scope: &'static str,
        unproven: Vec<String>,
        backend_gaps: Vec<String>,
    }
    let unproven = manifest
        .capabilities
        .iter()
        .filter(|(_, e)| !e.meets_requirement())
        .map(|(id, _)| id.to_string())
        .collect();
    let published = Published {
        manifest: &manifest,
        verification_key: signer.verifying_key(),
        signer_scope: "CI collector key; not a registered release-authority key",
        unproven,
        backend_gaps: crate::results::unproven(results)?,
    };
    std::fs::write(
        output,
        serde_json::to_vec_pretty(&published).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

/// Publish each binary's own collector records. Legacy workspace-level PostgreSQL skips
/// remain a separate backend report; they cannot suppress an unrelated binary's evidence.
/// Collectors record capability-specific skips via `record` (exit 77), or put a backend skip
/// marker only in the result directory whose configuration actually depends on that backend.
pub fn publish_builds(
    binaries: &[PathBuf],
    configuration: &str,
    results: &Path,
) -> Result<(), String> {
    let gaps = crate::results::unproven(results)?;
    std::fs::write(
        results.join("backend-gaps.json"),
        serde_json::to_vec_pretty(&gaps).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    for binary in binaries {
        let name = binary
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non UTF-8 binary name")?;
        publish(
            binary,
            configuration,
            &results.join(name),
            &results.join(format!("{name}-evidence.json")),
        )?;
    }
    Ok(())
}
