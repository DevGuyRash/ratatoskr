//! A release-transparency fixture: a release signed by a 2-of-2 release signer set and logged
//! in a one-leaf release log whose checkpoint two independent witnesses co-signed, so a
//! frontend's release verifies through `rtk-kt` the way decision B3 requires.

use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::{
    CheckpointNote, Cosignature, IndependenceStatement, LogHead, NoteRole, ReleaseArtifact,
    ReleaseLogLeaf, ReleaseSignerSet, ReleaseUpdate, TransparencySigningKey, WitnessPolicy,
    WitnessRecord, sign_release,
};
use rtk_sdk::ReleaseTrust;
use rtk_types::{DurationMs, Timestamp};

const ORIGIN: &str = "release.test/log";

pub fn signer(seed: u8, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), class)
}

pub fn log_key() -> TransparencySigningKey {
    TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[100; 32]).unwrap()
}

pub fn witness_key(seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(format!("w{seed}"), NoteRole::Witness, &[seed; 32]).unwrap()
}

fn record(seed: u8) -> WitnessRecord {
    let declaration_key = signer(seed, KeyClass::Witness);
    WitnessRecord {
        name: format!("w{seed}"),
        public_key: witness_key(seed).public_key(),
        declared_operator: format!("op{seed}"),
        declared_infrastructure: format!("infra{seed}"),
        cosigning_endpoint: format!("https://w{seed}.example"),
        independence: IndependenceStatement {
            controlling_entity: format!("op{seed}"),
            administrators: vec![format!("admin{seed}")],
            hosting_account: format!("host{seed}"),
            state_backend: format!("state{seed}"),
            infrastructure: vec![format!("infra{seed}")],
        },
        declaration_key: declaration_key.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration_key)
    .unwrap()
}

/// The release trust an installer pinned.
pub fn trust() -> ReleaseTrust {
    ReleaseTrust {
        signers: ReleaseSignerSet::new(
            vec![
                signer(80, KeyClass::ReleaseSigner).verifying_key(),
                signer(81, KeyClass::ReleaseSigner).verifying_key(),
            ],
            2,
        )
        .unwrap(),
        ceremony: None,
        origin: ORIGIN.into(),
        log_key: log_key().public_key(),
        witnesses: WitnessPolicy::new(
            2,
            vec![record(1), record(2), record(3)],
            record(90).independence,
        )
        .unwrap(),
        max_staleness: DurationMs::from_hours(1),
    }
}

/// Release `version`, logged at `now` and co-signed by `witnesses` (two make a quorum).
pub fn update(version: u64, now: Timestamp, witnesses: &[u8]) -> ReleaseUpdate {
    let artifact = ReleaseArtifact {
        version,
        digest: [version as u8; 32],
    };
    let leaf = ReleaseLogLeaf {
        artifact: artifact.clone(),
        logged_at: now,
    }
    .encode()
    .unwrap();
    // A one-leaf RFC 6962 tree: the root is the leaf hash and the inclusion proof is empty.
    let mut input = vec![0u8];
    input.extend_from_slice(&leaf);
    let root = rtk_crypto::sha256(&input);
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: ORIGIN.into(),
            size: 1,
            root,
        },
        &log_key(),
    )
    .unwrap();
    for seed in witnesses {
        let key = witness_key(*seed);
        let cosig = Cosignature::sign(&key, &note, now)
            .unwrap()
            .to_note_signature(&key.public_key());
        note = note.with_signature(cosig).unwrap();
    }
    ReleaseUpdate {
        signatures: vec![
            sign_release(&signer(80, KeyClass::ReleaseSigner), ORIGIN, 0, &artifact).unwrap(),
            sign_release(&signer(81, KeyClass::ReleaseSigner), ORIGIN, 0, &artifact).unwrap(),
        ],
        artifact,
        log_leaf: leaf,
        log_index: 0,
        inclusion_proof: Vec::new(),
        checkpoint: note,
        consistency_proof: Vec::new(),
        downgrade: None,
    }
}

pub fn reviewed(version: u8) -> ReleaseTrust {
    use rtk_sdk::build_evidence::{
        EvidenceKind, EvidenceManifest, EvidenceRun, ResultRecord, ResultTarget, RunOutcome,
    };
    let run = EvidenceRun {
        build_hash: [version; 32],
        configuration: "frontend".into(),
        case: "confirmation".into(),
        completed_at: Timestamp::UNIX_EPOCH,
        target: ResultTarget::Capability("ceremony.frontend".parse().unwrap()),
        kind: EvidenceKind::IndependentReview {
            reviewer: "external".into(),
            scope: "frontend".into(),
            usability_record: Some("wording-and-flows".into()),
        },
        outcome: RunOutcome::Passed,
    };
    let record = ResultRecord::from_artifact("review", &rtk_codec::to_vec(&run).unwrap()).unwrap();
    let mut manifest =
        EvidenceManifest::from_results(run.build_hash, run.configuration, vec![record]).unwrap();
    // The trust above asks for both of its signers.
    let [first, second] = [80, 81].map(|seed| {
        signer(seed, KeyClass::ReleaseSigner)
            .sign(
                rtk_crypto::StatementClass::new(
                    "ratatoskr.evidence-manifest",
                    KeyClass::ReleaseSigner,
                ),
                &manifest,
            )
            .unwrap()
    });
    manifest.signature = Some(first);
    manifest.cosignatures.push(second);
    let mut pinned = trust();
    pinned.ceremony = Some(("frontend".into(), manifest));
    pinned
}
