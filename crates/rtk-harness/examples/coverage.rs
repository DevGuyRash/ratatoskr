//! §23.3. Export the unsigned coverage evidence for this exact rehearsal executable.
#![forbid(unsafe_code)]
#[path = "../../rtk-sdk/tests/common/archive.rs"]
mod archive;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
mod support;
use rtk_labels::evidence::{EvidenceManifest, RunOutcome};
use std::{env, fs, io};

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let binary = fs::read(env::current_exe()?)?;
    let (run, _) = support::run(rtk_crypto::sha256(&binary), 17)?;
    write_report(&run.manifest, io::stdout().lock())
}

fn write_report(
    m: &EvidenceManifest,
    output: impl io::Write,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    eprintln!(
        "{} of {} pairs, {} of {} groups",
        m.pairs.iter().filter(|p| p.covered).count(),
        m.pairs.len(),
        m.groups.iter().filter(|g| g.covered).count(),
        m.groups.len()
    );
    serde_json::to_writer_pretty(output, m)?;
    if m.results
        .iter()
        .any(|r| r.run().outcome != RunOutcome::Passed)
    {
        return Err("a rehearsal observation failed".into());
    }
    Ok(())
}

#[test]
fn failed_observations_keep_their_evidence_and_fail_the_command() {
    use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultRecord, ResultTarget};
    for outcome in [RunOutcome::Passed, RunOutcome::Failed, RunOutcome::Skipped] {
        let run = EvidenceRun {
            build_hash: [3; 32],
            configuration: "test".into(),
            case: "cached redirect".into(),
            completed_at: rtk_types::Timestamp::UNIX_EPOCH,
            target: ResultTarget::Group("NG-06".into()),
            kind: EvidenceKind::Rehearsal,
            outcome,
        };
        let record =
            ResultRecord::from_artifact("redirect", &rtk_codec::to_vec(&run).unwrap()).unwrap();
        let manifest = EvidenceManifest::from_results([3; 32], "test", vec![record]).unwrap();
        let mut written = Vec::new();
        assert_eq!(
            write_report(&manifest, &mut written).is_ok(),
            outcome == RunOutcome::Passed
        );
        let saved: EvidenceManifest = serde_json::from_slice(&written).unwrap();
        assert_eq!(saved, manifest);
    }
}
