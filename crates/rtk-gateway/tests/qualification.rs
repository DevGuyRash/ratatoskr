//! A1/E2: only a dated, release-verified requalification can remove a recorded demotion.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock, ManualClock};
use rtk_gateway::{
    AuthStore, DelegateRegistration,
    classification::{Assistant, Classification},
};
use rtk_kt::*;
use rtk_policy::{CapabilityToken, Right, SpaceTemplate};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, ReachClass, Timestamp};
use std::sync::Arc;

fn release(record: &Classification, at: Timestamp, version: u64) -> (ReleaseTrust, ReleaseUpdate) {
    let mut rng = SeededRng::from_u64(950);
    let signers = [
        SigningKey::generate(&mut rng, KeyClass::ReleaseSigner),
        SigningKey::generate(&mut rng, KeyClass::ReleaseSigner),
    ];
    let log =
        TransparencySigningKey::from_seed("qualification-log", NoteRole::Log, &[95; 32]).unwrap();
    let witnesses = [96, 97].map(|seed| {
        TransparencySigningKey::from_seed(
            format!("qualification-witness-{seed}"),
            NoteRole::Witness,
            &[seed; 32],
        )
        .unwrap()
    });
    let independence = |name: &str| IndependenceStatement {
        controlling_entity: name.into(),
        administrators: vec![name.into()],
        hosting_account: name.into(),
        state_backend: name.into(),
        infrastructure: vec![name.into()],
    };
    let policy = WitnessPolicy::new(
        2,
        witnesses
            .iter()
            .enumerate()
            .map(|(index, witness)| {
                let declaration = SigningKey::generate(&mut rng, KeyClass::Witness);
                WitnessRecord {
                    name: witness.public_key().name().into(),
                    public_key: witness.public_key(),
                    declared_operator: format!("witness-operator-{index}"),
                    declared_infrastructure: format!("witness-account-{index}"),
                    cosigning_endpoint: format!("https://witness-{index}.example"),
                    independence: independence(&format!("witness-{index}")),
                    declaration_key: declaration.verifying_key(),
                    declaration_signature: None,
                }
                .sign_declaration(&declaration)
                .unwrap()
            })
            .collect(),
        independence("log"),
    )
    .unwrap();
    let artifact = ReleaseArtifact {
        version,
        digest: rtk_crypto::sha256(&rtk_codec::to_vec(record).unwrap()),
    };
    let leaf = ReleaseLogLeaf {
        artifact: artifact.clone(),
        logged_at: at,
    }
    .encode()
    .unwrap();
    let mut tree = ct_merkle::mem_backed_tree::MemoryBackedTree::<sha2::Sha256, Vec<u8>>::new();
    tree.push(leaf.clone());
    let mut root = [0; 32];
    root.copy_from_slice(tree.root().as_bytes());
    let mut checkpoint = CheckpointNote::sign(
        LogHead {
            origin: "gateway.test/releases".into(),
            size: 1,
            root,
        },
        &log,
    )
    .unwrap();
    for witness in &witnesses {
        let cosignature = Cosignature::sign(witness, &checkpoint, at)
            .unwrap()
            .to_note_signature(&witness.public_key());
        checkpoint = checkpoint.with_signature(cosignature).unwrap();
    }
    let trust = ReleaseTrust {
        signers: ReleaseSignerSet::new(signers.iter().map(|s| s.verifying_key()).collect(), 2)
            .unwrap(),
        origin: "gateway.test/releases".into(),
        log_key: log.public_key(),
        witnesses: policy,
        max_staleness: DurationMs::from_hours(1),
    };
    let update = ReleaseUpdate {
        signatures: signers
            .iter()
            .map(|s| sign_release(s, "gateway.test/releases", 0, &artifact).unwrap())
            .collect(),
        artifact,
        log_leaf: leaf,
        log_index: 0,
        inclusion_proof: tree.prove_inclusion(0).as_bytes().to_vec(),
        checkpoint,
        consistency_proof: Vec::new(),
        downgrade: None,
    };
    (trust, update)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demotion_requires_a_new_verified_pass_and_a_new_credential() {
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(1_800_000_000_000)));
    let pki = common::Pki::new(clock.clone());
    let member = common::Member::enroll(&pki, 950, rtk_proto::PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let dir = tempfile::tempdir().unwrap();
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(dir.path().join("auth.db")).unwrap(),
        pki.pool.clone(),
        member.endpoint.clone(),
    );
    let mut classification = Classification::unexamined(Assistant::Muse);
    classification
        .record(
            ReachClass::R1,
            Timestamp::from_millis(
                clock.now().as_millis() - DurationMs::from_days(30).as_millis() + 5000,
            ),
            [1; 32],
            "synthetic envelope".into(),
            "synthetic complete suite result".into(),
            "synthetic wake probe".into(),
            true,
        )
        .unwrap();
    let (trust, update) = release(&classification, clock.now(), 1);
    let mut bad = update.clone();
    bad.signatures.pop();
    assert!(
        auth.record_classification(classification.clone(), trust.clone(), bad)
            .await
            .is_err()
    );
    assert!(
        !auth
            .classification(Assistant::Muse)
            .await
            .unwrap()
            .permits_delegate(clock.now())
    );
    auth.record_classification(classification.clone(), trust.clone(), update.clone())
        .await
        .unwrap();
    let principal = PrincipalId::from_bytes([97; 16]);
    let registration = DelegateRegistration {
        gifts: Vec::new(),
        principal,
        holder: member.endpoint.device_key(),
        signature_key: None,
        space,
        threads: [thread].into(),
        rights: Default::default(),
        assistant: Some(Assistant::Muse),
        services: vec!["synthetic test client".into()],
        expires: None,
    };
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    auth.register(
        registration.clone(),
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        auth.registrations().await.unwrap(),
        std::slice::from_ref(&registration)
    );
    let passed = clock.now();
    clock.set(passed.saturating_add(DurationMs::from_secs(5)));
    // A lapsed listing cannot advertise a still-live credential.
    assert!(auth.registrations().await.unwrap().is_empty());
    clock.set(passed);
    let old_header = format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0));
    clock.advance(DurationMs::from_secs(1));
    assert!(
        auth.reject_url_credentials(
            &format!("/l0/{old_header}")
                .replace("Bearer ", "Bearer%20")
                .parse()
                .unwrap()
        )
        .await
        .unwrap()
    );
    assert!(
        !auth
            .classification(Assistant::Muse)
            .await
            .unwrap()
            .permits_delegate(clock.now())
    );
    auth.record_classification(classification.clone(), trust, update)
        .await
        .unwrap();
    assert!(
        !auth
            .classification(Assistant::Muse)
            .await
            .unwrap()
            .permits_delegate(clock.now()),
        "replaying a pre-violation pass cannot requalify an assistant"
    );
    clock.advance(DurationMs::from_secs(1));
    classification
        .record(
            ReachClass::R1,
            clock.now(),
            [1; 32],
            "synthetic envelope".into(),
            "synthetic new complete suite result".into(),
            "synthetic new wake probe".into(),
            true,
        )
        .unwrap();
    let (trust, update) = release(&classification, clock.now(), 2);
    auth.record_classification(classification.clone(), trust, update)
        .await
        .unwrap();
    let replacement = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    auth.register(
        registration,
        CapabilityToken::from_bytes(replacement.0).unwrap(),
    )
    .await
    .unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", old_header.parse().unwrap());
    assert_eq!(
        auth.authenticate(
            http::Method::POST,
            "https://gateway.invalid/mcp".parse().unwrap(),
            headers,
            zeroize::Zeroizing::new(Vec::new())
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );

    let operator_revoked = PrincipalId::from_bytes([98; 16]);
    let operator_registration = DelegateRegistration {
        gifts: Vec::new(),
        principal: operator_revoked,
        holder: member.endpoint.device_key(),
        signature_key: None,
        space,
        threads: [thread].into(),
        rights: Default::default(),
        assistant: Some(Assistant::Muse),
        services: vec!["operator revocation test client".into()],
        expires: None,
    };
    let operator_token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap(), Right::new("send").unwrap()].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    auth.register(
        operator_registration.clone(),
        CapabilityToken::from_bytes(operator_token.0.clone()).unwrap(),
    )
    .await
    .unwrap();
    let delegate_endpoint = member.endpoint.delegate(rtk_sdk::DelegateContext::new(
        operator_revoked,
        CapabilityToken::from_bytes(operator_token.0).unwrap(),
        member.endpoint.device_key(),
        true,
        rtk_types::RequestId::from_bytes([99; 16]),
    ));
    let queued = delegate_endpoint
        .send_text(space, thread, "queued before operator revocation".into())
        .await
        .unwrap();
    auth.revoke(operator_revoked).await.unwrap();
    clock.advance(DurationMs::from_secs(1));
    classification
        .record(
            ReachClass::R1,
            clock.now(),
            [1; 32],
            "synthetic envelope".into(),
            "synthetic operator-revocation suite result".into(),
            "synthetic wake probe".into(),
            true,
        )
        .unwrap();
    let (trust, update) = release(&classification, clock.now(), 3);
    auth.record_classification(classification, trust, update)
        .await
        .unwrap();
    assert_eq!(
        delegate_endpoint
            .send_text(space, thread, "queued before operator revocation".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        !member
            .endpoint
            .outbox_batch(128)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| *id == queued)
    );
    let replacement = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    assert_eq!(
        auth.register(
            DelegateRegistration {
                gifts: Vec::new(),
                principal: operator_revoked,
                holder: member.endpoint.device_key(),
                signature_key: None,
                space,
                threads: [thread].into(),
                rights: Default::default(),
                assistant: Some(Assistant::Muse),
                services: vec!["replacement".into()],
                expires: None,
            },
            CapabilityToken::from_bytes(replacement.0).unwrap(),
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
}
