//! Direct witness paths and sticky owner alerts through the public endpoint API (PRD §7.6).
mod common;
use common::{Member, system_pki};
use rtk_kt::{
    CheckpointNote, Cosignature, KtEntry, LookupIdentifier, LookupResult, MemoryStore, NoteRole,
    TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_proto::PrincipalKind;
use rtk_sdk::MonitorState;
use rtk_types::{HasOutcome, Outcome};
fn witnessed(
    entry: KtEntry,
    now: rtk_types::Timestamp,
) -> (CheckpointNote, rtk_kt::LookupResponse) {
    let principal = entry.principal;
    let mut log = TransparencyLog::open(
        "sdk.test/kt",
        VrfKey::from_secret(&[102; 32]),
        MemoryStore::new(),
    )
    .unwrap();
    log.append(LookupIdentifier::Principal(principal), entry, now)
        .unwrap();
    let key = TransparencySigningKey::from_seed("sdk-kt-log", NoteRole::Log, &[101; 32]).unwrap();
    let mut note = CheckpointNote::sign(log.head(), &key).unwrap();
    for seed in [1, 2] {
        let key =
            TransparencySigningKey::from_seed(format!("w{seed}"), NoteRole::Witness, &[seed; 32])
                .unwrap();
        let sig = Cosignature::sign(&key, &note, now)
            .unwrap()
            .to_note_signature(&key.public_key());
        note = note.with_signature(sig).unwrap();
    }
    let LookupResult::Found(lookup) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("recorded")
    };
    (note, *lookup)
}
#[tokio::test]
async fn broker_cosignatures_alone_never_substitute_for_reaching_the_pinned_witnesses() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19001, PrincipalKind::Human).await;
    let identity = alice.endpoint.identity().await.unwrap();
    let expected = KtEntry {
        principal: alice.principal,
        devices: vec![identity.certificate.statement],
        custodian_keys: vec![],
        credentials: vec![],
        controller_set: identity.credential.statement.controller_set,
        attributes: vec![],
    };
    alice
        .endpoint
        .expect_kt_entry(expected.clone())
        .await
        .unwrap();
    let (note, lookup) = witnessed(expected, pki.now());
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(note.clone(), vec![], lookup.clone(), vec![])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let direct = vec![("w1".into(), note.clone()), ("w2".into(), note.clone())];
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(note.clone(), vec![], lookup.clone(), direct)
            .await
            .unwrap()
            .state,
        MonitorState::Fresh
    );
    alice.endpoint.monitoring_unavailable().await.unwrap();
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Stale
    );
    let forged = vec![("w1".into(), note.clone()), ("w1".into(), note.clone())];
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(note, vec![], lookup, forged)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}
#[tokio::test]
async fn unexpected_self_keys_raise_a_persistent_alert_and_observation_never_approves_them() {
    let pki = system_pki();
    let mut alice = Member::enroll(&pki, 19002, PrincipalKind::Human).await;
    let identity = alice.endpoint.identity().await.unwrap();
    let expected = KtEntry {
        principal: alice.principal,
        devices: vec![identity.certificate.statement.clone()],
        custodian_keys: vec![],
        credentials: vec![],
        controller_set: identity.credential.statement.controller_set,
        attributes: vec![],
    };
    alice
        .endpoint
        .expect_kt_entry(expected.clone())
        .await
        .unwrap();
    let mut unexpected = identity.certificate.statement;
    unexpected.device = rtk_types::DeviceId::from_bytes([198; 16]);
    let mut observed = expected;
    observed.devices.push(unexpected);
    let (note, lookup) = witnessed(observed, pki.now());
    let direct = vec![("w1".into(), note.clone()), ("w2".into(), note.clone())];
    let status = alice
        .endpoint
        .monitor_transparency(note.clone(), vec![], lookup.clone(), direct.clone())
        .await
        .unwrap();
    assert_eq!(status.state, MonitorState::Alert);
    assert_eq!(status.alerts.len(), 1);
    alice.reopen(&pki).await;
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().alerts,
        status.alerts
    );
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(note, vec![], lookup, direct)
            .await
            .unwrap()
            .state,
        MonitorState::Alert
    );
}
