//! A release authority for tests: two signers, a transparency log and two witnesses (PRD §7.8).
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::Clock;
use rtk_kt::*;
use rtk_types::DurationMs;
use rtkd_core::release::ReleasePackage;

/// The one line this authority releases.
pub const ORIGIN: &str = "release.example/log";

pub fn key(seed: u8, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), class)
}
pub fn witness(seed: u8) -> WitnessRecord {
    let name = format!("release-w{seed}");
    let declaration = key(seed, KeyClass::Witness);
    WitnessRecord {
        name: name.clone(),
        public_key: TransparencySigningKey::from_seed(name, NoteRole::Witness, &[seed; 32])
            .unwrap()
            .public_key(),
        declared_operator: format!("operator-{seed}"),
        declared_infrastructure: format!("infra-{seed}"),
        cosigning_endpoint: format!("https://w{seed}.example"),
        independence: IndependenceStatement {
            controlling_entity: format!("operator-{seed}"),
            administrators: vec![format!("admin-{seed}")],
            hosting_account: format!("account-{seed}"),
            state_backend: format!("state-{seed}"),
            infrastructure: vec![format!("infra-{seed}")],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap()
}
/// The log's head as both witnesses confirmed it at `now`.
pub fn witnessed(log: &RecordLog<MemoryStore>, now: rtk_types::Timestamp) -> CheckpointNote {
    let log_key =
        TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[9; 32]).unwrap();
    let mut checkpoint = log.checkpoint(&log_key).unwrap();
    for seed in [1, 2] {
        let key = TransparencySigningKey::from_seed(
            format!("release-w{seed}"),
            NoteRole::Witness,
            &[seed; 32],
        )
        .unwrap();
        let sig = Cosignature::sign(&key, &checkpoint, now)
            .unwrap()
            .to_note_signature(&key.public_key());
        checkpoint = checkpoint.with_signature(sig).unwrap();
    }
    checkpoint
}
pub fn package(
    log: &mut RecordLog<MemoryStore>,
    version: u64,
    bytes: &[u8],
    previous: Option<&LogHead>,
) -> ReleasePackage {
    let now = rtk_env::SystemClock.now();
    let artifact = ReleaseArtifact {
        version,
        digest: rtk_crypto::sha256(bytes),
    };
    let leaf = ReleaseLogLeaf {
        artifact: artifact.clone(),
        logged_at: now,
    }
    .encode()
    .unwrap();
    let index = log.append(leaf.clone()).unwrap();
    let checkpoint = witnessed(log, now);
    ReleasePackage {
        conformance: None,
        update: ReleaseUpdate {
            signatures: vec![
                sign_release(&key(7, KeyClass::ReleaseSigner), ORIGIN, 0, &artifact).unwrap(),
                sign_release(&key(8, KeyClass::ReleaseSigner), ORIGIN, 0, &artifact).unwrap(),
            ],
            artifact,
            log_leaf: leaf,
            log_index: index,
            inclusion_proof: log.inclusion(index).unwrap(),
            checkpoint,
            consistency_proof: previous
                .map_or_else(Vec::new, |head| log.consistency(head).unwrap()),
            downgrade: None,
        },
        rotations: vec![],
        trust_changes: vec![],
        consistency: Default::default(),
        artifact: bytes.to_vec(),
    }
}

/// What an installer pins of this authority.
pub fn trust() -> ReleaseTrust {
    ReleaseTrust {
        signers: ReleaseSignerSet::new(
            vec![
                key(7, KeyClass::ReleaseSigner).verifying_key(),
                key(8, KeyClass::ReleaseSigner).verifying_key(),
            ],
            2,
        )
        .unwrap(),
        witnesses: WitnessPolicy::new(2, vec![witness(1), witness(2)], witness(3).independence)
            .unwrap(),
        origin: ORIGIN.into(),
        log_key: TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[9; 32])
            .unwrap()
            .public_key(),
        max_staleness: DurationMs::from_hours(1),
    }
}
