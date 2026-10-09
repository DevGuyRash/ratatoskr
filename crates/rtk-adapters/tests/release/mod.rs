use ct_merkle::mem_backed_tree::MemoryBackedTree;
use rtk_adapters::pty::TierCListing;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::*;
use rtk_types::Timestamp;

pub const ORIGIN: &str = "release.test/log";
pub const NOW: Timestamp = Timestamp::from_millis(2000);

pub fn signer(seed: u64) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::ReleaseSigner)
}

pub fn signers() -> ReleaseSignerSet {
    ReleaseSignerSet::new(
        vec![signer(80).verifying_key(), signer(81).verifying_key()],
        2,
    )
    .unwrap()
}

pub fn log_key() -> TransparencySigningKey {
    TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[99; 32]).unwrap()
}

fn witness_key(seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(format!("w{seed}"), NoteRole::Witness, &[seed; 32]).unwrap()
}

fn record(seed: u8) -> WitnessRecord {
    let key = SigningKey::generate(&mut SeededRng::from_u64(seed.into()), KeyClass::Witness);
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
        declaration_key: key.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&key)
    .unwrap()
}

pub fn witnesses() -> WitnessPolicy {
    WitnessPolicy::new(2, vec![record(1), record(2)], record(90).independence).unwrap()
}

pub fn logged(leaf: Vec<u8>, at: Timestamp, witnesses: &[u8]) -> (CheckpointNote, Vec<u8>) {
    let mut tree = MemoryBackedTree::<sha2::Sha256, Vec<u8>>::new();
    tree.push(leaf);
    tree.push(b"another release record".to_vec());
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: ORIGIN.to_owned(),
            size: 2,
            root: tree.root().as_bytes().as_slice().try_into().unwrap(),
        },
        &log_key(),
    )
    .unwrap();
    for seed in witnesses {
        let key = witness_key(*seed);
        note = note
            .with_signature(
                Cosignature::sign(&key, &note, at)
                    .unwrap()
                    .to_note_signature(&key.public_key()),
            )
            .unwrap();
    }
    (note, tree.prove_inclusion(0).as_bytes().to_vec())
}

pub fn qualification(listing: &TierCListing) -> TestedListing {
    let (checkpoint, _) = logged(Vec::new(), NOW, &[1, 2]);
    let mut release = TestedListing {
        component: listing.harness.clone(),
        build_digest: listing.build_digest,
        envelope_digest: listing.release_envelope_digest().unwrap(),
        hosted: false,
        last_pass: listing.signed_at,
        signatures: Vec::new(),
        log_leaf: Vec::new(),
        log_index: 0,
        inclusion_proof: Vec::new(),
        checkpoint,
    };
    release.signatures = vec![
        sign_tested_listing(&signer(80), &release).unwrap(),
        sign_tested_listing(&signer(81), &release).unwrap(),
    ];
    release.log_leaf = release.digest().unwrap().to_vec();
    (release.checkpoint, release.inclusion_proof) = logged(release.log_leaf.clone(), NOW, &[1, 2]);
    release
}
